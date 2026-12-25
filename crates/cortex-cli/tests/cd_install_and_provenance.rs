//! Continuous Delivery verification tests for `scripts/install.sh` and `build.rs` provenance.
//!
//! Exercises the verified prebuilt release installer offline across all supported release targets
//! (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`), checksum failure
//! modes, symlink guards, atomic upgrades, `DOC-11` `PATH` shadowing diagnostics, `wget` fallback,
//! and `build.rs` release-tag provenance filtering.

#![forbid(unsafe_code)]

use cortex_cli::{CORTEX_BUILD_VERSION, CORTEX_CLI_VERSION, CORTEX_GIT_DESCRIBE};
use cortex_core::sha256_verify::sha256_file_hex_nofollow;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("cortex-cd-test-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn install_script_path() -> PathBuf {
    repo_root().join("scripts").join("install.sh")
}

fn write_executable(path: &Path, content: &str) {
    fs::write(path, content).expect("write executable script");
    let mut perms = fs::metadata(path).expect("stat script").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod 0755 script");
}

fn create_release_archive(
    release_dir: &Path,
    tag: &str,
    target: &str,
    binary_script: &str,
) -> (String, String) {
    let stage_root = release_dir.join(format!("stage-{tag}-{target}"));
    let inner = stage_root.join(format!("cortex-{tag}-{target}"));
    fs::create_dir_all(&inner).expect("create archive stage dir");
    write_executable(&inner.join("cortex"), binary_script);
    fs::write(inner.join("LICENSE"), "Apache-2.0\n").expect("write LICENSE");
    fs::write(inner.join("README.md"), "# CORTEX-OS\n").expect("write README.md");
    fs::write(inner.join("CHANGELOG.md"), "# Changelog\n").expect("write CHANGELOG.md");

    let archive_name = format!("cortex-{tag}-{target}.tar.gz");
    let archive_path = release_dir.join(&archive_name);
    let status = Command::new("tar")
        .arg("-C")
        .arg(&stage_root)
        .arg("-czf")
        .arg(&archive_path)
        .arg(format!("cortex-{tag}-{target}"))
        .env("COPYFILE_DISABLE", "1")
        .status()
        .expect("run tar");
    assert!(status.success(), "tar packaging failed for {archive_name}");
    fs::remove_dir_all(&stage_root).expect("clean stage root");

    let digest = sha256_file_hex_nofollow(&archive_path).expect("compute archive sha256");
    (archive_name, digest)
}

fn stage_standard_release(release_dir: &Path, tag: &str, binary_script: &str) -> String {
    let targets = [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
    ];
    let mut sums = String::new();
    for target in targets {
        let (name, digest) = create_release_archive(release_dir, tag, target, binary_script);
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    fs::write(release_dir.join("SHA256SUMS.txt"), &sums).expect("write SHA256SUMS.txt");
    sums
}

fn write_mock_curl(shim_dir: &Path, release_dir: &Path, expected_tag: &str) {
    let script = format!(
        r#"#!/bin/sh
set -eu
out=""
url=""
saw_proto=0
saw_proto_redir=0
saw_tls=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --proto)
            [ "$2" = "=https" ] && saw_proto=1
            shift 2
            ;;
        --proto-redir)
            [ "$2" = "=https" ] && saw_proto_redir=1
            shift 2
            ;;
        --tlsv1.2)
            saw_tls=1
            shift
            ;;
        --connect-timeout|--retry|--retry-delay)
            shift 2
            ;;
        -o)
            out="$2"
            shift 2
            ;;
        -*)
            shift
            ;;
        *)
            url="$1"
            shift
            ;;
    esac
done
[ "$saw_proto" -eq 1 ] || {{ echo "mock curl: missing --proto =https" >&2; exit 22; }}
[ "$saw_proto_redir" -eq 1 ] || {{ echo "mock curl: missing --proto-redir =https" >&2; exit 22; }}
[ "$saw_tls" -eq 1 ] || {{ echo "mock curl: missing --tlsv1.2" >&2; exit 22; }}
base="https://github.com/burakakca/cortex-os/releases"
case "$url" in
    "${{base}}/latest/download/SHA256SUMS.txt"|"${{base}}/download/{expected_tag}/SHA256SUMS.txt")
        cp "{release_dir}/SHA256SUMS.txt" "$out"
        ;;
    "${{base}}/download/{expected_tag}/"*)
        fname="${{url##*/}}"
        [ -f "{release_dir}/${{fname}}" ] || {{ echo "mock curl: 404 ${{fname}}" >&2; exit 22; }}
        cp "{release_dir}/${{fname}}" "$out"
        ;;
    *)
        echo "mock curl: unexpected url $url" >&2
        exit 22
        ;;
esac
"#,
        release_dir = release_dir.display(),
        expected_tag = expected_tag,
    );
    write_executable(&shim_dir.join("curl"), &script);
}

fn write_mock_uname(shim_dir: &Path, os: &str, arch: &str) {
    let script = format!(
        "#!/bin/sh\ncase \"${{1:-}}\" in\n  -s) printf '%s\\n' '{os}' ;;\n  -m) printf '%s\\n' '{arch}' ;;\n  *) printf '%s\\n' '{os}' ;;\nesac\n"
    );
    write_executable(&shim_dir.join("uname"), &script);
}

fn write_mock_linux_libc(shim_dir: &Path, is_glibc: bool) {
    if is_glibc {
        write_executable(
            &shim_dir.join("getconf"),
            "#!/bin/sh\nif [ \"${1:-}\" = \"GNU_LIBC_VERSION\" ]; then printf 'glibc 2.39\\n'; exit 0; fi\nexit 1\n",
        );
        write_executable(
            &shim_dir.join("ldd"),
            "#!/bin/sh\nprintf 'ldd (Ubuntu GLIBC 2.39-0ubuntu8) 2.39\\n'\n",
        );
    } else {
        write_executable(
            &shim_dir.join("getconf"),
            "#!/bin/sh\nexit 1\n",
        );
        write_executable(
            &shim_dir.join("ldd"),
            "#!/bin/sh\nprintf 'musl libc (x86_64)\\n' >&2\nexit 1\n",
        );
    }
}

fn run_install(
    shim_dir: &Path,
    extra_path: Option<&Path>,
    args: &[&str],
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
) -> Output {
    let base_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let path_val = match extra_path {
        Some(extra) => format!("{}:{}:{base_path}", shim_dir.display(), extra.display()),
        None => format!("{}:{base_path}", shim_dir.display()),
    };
    let mut cmd = Command::new("sh");
    cmd.arg(install_script_path())
        .args(args)
        .env("PATH", path_val)
        .env_remove("CORTEX_VERSION")
        .env_remove("CORTEX_INSTALL_DIR");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("execute scripts/install.sh")
}

#[test]
fn install_sh_help_and_invalid_cli_flags() {
    let tmp = TempDirGuard::new("help");
    let out = run_install(tmp.path(), None, &["--help"], &[], None);
    assert!(out.status.success(), "expected --help exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage: install.sh"));
    assert!(stdout.contains("--version"));
    assert!(stdout.contains("--install-dir"));

    for bad_args in [
        &["--unknown-flag"][..],
        &["--version"][..],
        &["--version="][..],
        &["--version", "3.20"][..],
        &["--version", "v3.20.0-rc.1"][..],
        &["--install-dir"][..],
        &["--install-dir="][..],
    ] {
        let res = run_install(tmp.path(), None, bad_args, &[], None);
        assert!(
            !res.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }
}

#[test]
fn install_sh_latest_and_pinned_versions_across_all_three_targets() {
    let tmp = TempDirGuard::new("targets");
    let release_dir = tmp.path().join("releases");
    fs::create_dir_all(&release_dir).unwrap();
    let fake_bin_body = "#!/bin/sh\necho 'cortex 3.20.0 (build=3.20.0, schema=3.5.0-FINAL)'\n";
    let sums = stage_standard_release(&release_dir, "v3.20.0", fake_bin_body);

    for (idx, (os, arch, is_linux)) in [
        ("Darwin", "arm64", false),
        ("Darwin", "x86_64", false),
        ("Linux", "x86_64", true),
    ]
    .into_iter()
    .enumerate()
    {
        let shim_dir = tmp.path().join(format!("shim-{idx}"));
        let install_dir = tmp.path().join(format!("bin-{idx}"));
        fs::create_dir_all(&shim_dir).unwrap();
        write_mock_curl(&shim_dir, &release_dir, "v3.20.0");
        write_mock_uname(&shim_dir, os, arch);
        if is_linux {
            write_mock_linux_libc(&shim_dir, true);
        }

        let install_arg = install_dir.to_string_lossy().to_string();
        let out = run_install(&shim_dir, None, &["--install-dir", &install_arg], &[], None);
        assert!(
            out.status.success(),
            "latest install failed for {os}/{arch}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let installed = install_dir.join("cortex");
        assert!(installed.is_file(), "installed binary missing for {os}/{arch}");
        let ver = Command::new(&installed).arg("--version").output().unwrap();
        assert!(ver.status.success());
        assert!(String::from_utf8_lossy(&ver.stdout).contains("cortex 3.20.0"));
    }

    // Verify pinned version without leading 'v', relative --install-dir, uppercase SHA-256,
    // and binary-mode '*filename' checksum entries.
    let bin_mode_sums: String = sums
        .lines()
        .map(|line| {
            let (hash, name) = line.split_once("  ").expect("two-space sha256sum format");
            format!("{} *{}\n", hash.to_ascii_uppercase(), name)
        })
        .collect();
    fs::write(release_dir.join("SHA256SUMS.txt"), bin_mode_sums).unwrap();

    let shim_dir = tmp.path().join("shim-pinned");
    fs::create_dir_all(&shim_dir).unwrap();
    write_mock_curl(&shim_dir, &release_dir, "v3.20.0");
    write_mock_uname(&shim_dir, "Darwin", "arm64");

    let out = run_install(
        &shim_dir,
        None,
        &["--version=3.20.0", "--install-dir=./rel-bin"],
        &[],
        Some(tmp.path()),
    );
    assert!(
        out.status.success(),
        "pinned relative install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.path().join("rel-bin/cortex").is_file());
}

#[test]
fn install_sh_detects_musl_only_vs_unsupported_targets() {
    let tmp = TempDirGuard::new("musl-unsupported");

    // Musl-only Linux x86_64 must fail closed with clear remediation message.
    let musl_shim = tmp.path().join("shim-musl");
    fs::create_dir_all(&musl_shim).unwrap();
    write_mock_uname(&musl_shim, "Linux", "x86_64");
    write_mock_linux_libc(&musl_shim, false);
    let out = run_install(&musl_shim, None, &["--version", "v3.20.0"], &[], None);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("musl Linux detected"),
        "expected musl error, got: {stderr}"
    );

    // Linux aarch64 has no prebuilt tarball and must fail closed cleanly.
    let arm_linux_shim = tmp.path().join("shim-linux-arm64");
    fs::create_dir_all(&arm_linux_shim).unwrap();
    write_mock_uname(&arm_linux_shim, "Linux", "aarch64");
    let out2 = run_install(&arm_linux_shim, None, &["--version", "v3.20.0"], &[], None);
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("no prebuilt release binary for Linux/aarch64"),
        "expected unsupported target error, got: {stderr2}"
    );
}

#[test]
fn install_sh_rejects_sha256_mismatch_malformed_and_duplicate_checksums() {
    let tmp = TempDirGuard::new("checksum-fail");
    let release_dir = tmp.path().join("releases");
    fs::create_dir_all(&release_dir).unwrap();
    let fake_bin_body = "#!/bin/sh\necho 'cortex 3.20.0'\n";
    let valid_sums = stage_standard_release(&release_dir, "v3.20.0", fake_bin_body);

    let shim_dir = tmp.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    write_mock_curl(&shim_dir, &release_dir, "v3.20.0");
    write_mock_uname(&shim_dir, "Darwin", "arm64");

    let install_dir = tmp.path().join("install-out");
    let install_arg = install_dir.to_string_lossy().to_string();

    // 1. Tampered SHA-256 digest -> fail closed before extraction/install.
    let bad_digest = format!(
        "{}  cortex-v3.20.0-aarch64-apple-darwin.tar.gz\n",
        "0".repeat(64)
    );
    fs::write(release_dir.join("SHA256SUMS.txt"), &bad_digest).unwrap();
    let out = run_install(&shim_dir, None, &["--install-dir", &install_arg], &[], None);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!install_dir.join("cortex").exists());

    // 2. Duplicate entries for the same target -> fail closed.
    let dup = format!("{valid_sums}{valid_sums}");
    fs::write(release_dir.join("SHA256SUMS.txt"), dup).unwrap();
    let out_dup = run_install(&shim_dir, None, &["--install-dir", &install_arg], &[], None);
    assert!(!out_dup.status.success());
    assert!(!install_dir.join("cortex").exists());

    // 3. Malformed digest (wrong hex length) -> fail closed.
    fs::write(
        release_dir.join("SHA256SUMS.txt"),
        "deadbeef  cortex-v3.20.0-aarch64-apple-darwin.tar.gz\n",
    )
    .unwrap();
    let out_bad = run_install(
        &shim_dir,
        None,
        &["--version", "v3.20.0", "--install-dir", &install_arg],
        &[],
        None,
    );
    assert!(!out_bad.status.success());
    assert!(!install_dir.join("cortex").exists());
}

#[test]
fn install_sh_rejects_symlinks_and_smoke_test_failure() {
    let tmp = TempDirGuard::new("symlink-smoke");
    let release_dir = tmp.path().join("releases");
    fs::create_dir_all(&release_dir).unwrap();
    stage_standard_release(&release_dir, "v3.20.0", "#!/bin/sh\necho 'cortex 3.20.0'\n");

    let shim_dir = tmp.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    write_mock_curl(&shim_dir, &release_dir, "v3.20.0");
    write_mock_uname(&shim_dir, "Darwin", "arm64");

    // 1. Symlinked install directory refused.
    let real_dir = tmp.path().join("real-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = tmp.path().join("link-dir");
    symlink(&real_dir, &link_dir).unwrap();
    let out_dir_link = run_install(
        &shim_dir,
        None,
        &["--install-dir", &link_dir.to_string_lossy()],
        &[],
        None,
    );
    assert!(!out_dir_link.status.success());
    assert!(String::from_utf8_lossy(&out_dir_link.stderr).contains("symlinked install directory"));

    // 2. Symlinked destination binary refused.
    let target_bin = tmp.path().join("real-target");
    fs::write(&target_bin, "sentinel").unwrap();
    let dest_dir = tmp.path().join("dest-dir");
    fs::create_dir_all(&dest_dir).unwrap();
    symlink(&target_bin, dest_dir.join("cortex")).unwrap();
    let out_bin_link = run_install(
        &shim_dir,
        None,
        &["--install-dir", &dest_dir.to_string_lossy()],
        &[],
        None,
    );
    assert!(!out_bin_link.status.success());
    assert!(String::from_utf8_lossy(&out_bin_link.stderr).contains("symlinked binary"));
    assert_eq!(fs::read_to_string(&target_bin).unwrap(), "sentinel");

    // 3. Incompatible binary failing `--version` smoke test aborts without overwriting existing bin.
    let bad_release_dir = tmp.path().join("bad-releases");
    fs::create_dir_all(&bad_release_dir).unwrap();
    stage_standard_release(
        &bad_release_dir,
        "v3.20.0",
        "#!/bin/sh\necho 'GLIBC_2.39 not found' >&2\nexit 127\n",
    );
    write_mock_curl(&shim_dir, &bad_release_dir, "v3.20.0");
    let keep_dir = tmp.path().join("keep-dir");
    fs::create_dir_all(&keep_dir).unwrap();
    write_executable(&keep_dir.join("cortex"), "#!/bin/sh\necho old\n");
    let out_smoke = run_install(
        &shim_dir,
        None,
        &["--install-dir", &keep_dir.to_string_lossy()],
        &[],
        None,
    );
    assert!(!out_smoke.status.success());
    assert!(String::from_utf8_lossy(&out_smoke.stderr).contains("glibc >= 2.39"));
    assert!(fs::read_to_string(keep_dir.join("cortex")).unwrap().contains("echo old"));
}

#[test]
fn install_sh_atomic_upgrade_path_hints_and_doc11_duplicate_warnings() {
    let tmp = TempDirGuard::new("upgrade-doc11");
    let release_dir = tmp.path().join("releases");
    fs::create_dir_all(&release_dir).unwrap();
    stage_standard_release(&release_dir, "v3.20.0", "#!/bin/sh\necho 'cortex 3.20.0'\n");

    let shim_dir = tmp.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    write_mock_curl(&shim_dir, &release_dir, "v3.20.0");
    write_mock_uname(&shim_dir, "Darwin", "arm64");

    let install_dir = tmp.path().join("install-bin");
    let other_bin_dir = tmp.path().join("other-bin");
    fs::create_dir_all(&other_bin_dir).unwrap();
    write_executable(&other_bin_dir.join("cortex"), "#!/bin/sh\necho dup\n");

    // 1. Fresh install off PATH -> prints PATH hint and warns about duplicate binary on PATH.
    let out1 = run_install(
        &shim_dir,
        Some(&other_bin_dir),
        &["--install-dir", &install_dir.to_string_lossy()],
        &[],
        None,
    );
    assert!(out1.status.success());
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(stdout1.contains("is not on your PATH"));
    assert!(stdout1.contains("export PATH="));
    assert!(stderr1.contains("DOC-11 shadowing"));
    assert!(!stdout1.contains("cortex upgrade --restart-service"));

    // 2. Upgrade in-place with install_dir BEFORE other_bin_dir on PATH -> still detects later
    //    duplicate binary AND prints upgrade restart hint without the off-PATH note.
    let custom_path = format!(
        "{}:{}:{}:{}",
        shim_dir.display(),
        install_dir.display(),
        other_bin_dir.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );
    let out2 = Command::new("sh")
        .arg(install_script_path())
        .arg("--install-dir")
        .arg(&install_dir)
        .env("PATH", custom_path)
        .env_remove("CORTEX_VERSION")
        .env_remove("CORTEX_INSTALL_DIR")
        .output()
        .expect("run upgrade install");
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(!stdout2.contains("is not on your PATH"));
    assert!(stdout2.contains("cortex upgrade --restart-service"));
    assert!(
        stderr2.contains("DOC-11 shadowing"),
        "expected later PATH duplicate warning, stderr={stderr2}"
    );
}

#[test]
fn install_sh_wget_fallback_when_curl_absent() {
    let tmp = TempDirGuard::new("wget-fallback");
    let release_dir = tmp.path().join("releases");
    fs::create_dir_all(&release_dir).unwrap();
    stage_standard_release(&release_dir, "v3.20.0", "#!/bin/sh\necho 'cortex 3.20.0'\n");

    // Build an isolated PATH with standard POSIX tools + mock wget and strictly NO curl.
    let iso_bin = tmp.path().join("iso-bin");
    fs::create_dir_all(&iso_bin).unwrap();
    for tool in [
        "sh", "awk", "tar", "gzip", "mktemp", "chmod", "cp", "mv", "rm", "mkdir", "grep",
        "sha256sum", "shasum", "getconf",
    ] {
        for dir in ["/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin"] {
            let cand = Path::new(dir).join(tool);
            if cand.is_file() && !iso_bin.join(tool).exists() {
                symlink(&cand, iso_bin.join(tool)).expect("symlink POSIX tool");
                break;
            }
        }
    }
    write_mock_uname(&iso_bin, "Darwin", "arm64");
    let wget_script = format!(
        r#"#!/bin/sh
set -eu
out=""
url=""
saw_tls=0
saw_https=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --secure-protocol=TLSv1_2) saw_tls=1; shift ;;
        --https-only) saw_https=1; shift ;;
        -O) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
[ "$saw_tls" -eq 1 ] && [ "$saw_https" -eq 1 ] || exit 22
fname="${{url##*/}}"
cp "{release_dir}/${{fname}}" "$out"
"#,
        release_dir = release_dir.display()
    );
    write_executable(&iso_bin.join("wget"), &wget_script);

    let install_dir = tmp.path().join("wget-out");
    let out = Command::new("sh")
        .arg(install_script_path())
        .arg("--version")
        .arg("v3.20.0")
        .arg("--install-dir")
        .arg(&install_dir)
        .env("PATH", &iso_bin)
        .env_remove("CORTEX_VERSION")
        .env_remove("CORTEX_INSTALL_DIR")
        .output()
        .expect("run install.sh with wget fallback");
    assert!(
        out.status.success(),
        "wget fallback failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(install_dir.join("cortex").is_file());
}

#[test]
fn build_provenance_excludes_non_release_tags() {
    assert!(
        !CORTEX_GIT_DESCRIBE.starts_with("models-"),
        "CORTEX_GIT_DESCRIBE must ignore non-version tags, got `{CORTEX_GIT_DESCRIBE}`"
    );
    assert!(
        !CORTEX_BUILD_VERSION.contains("models-"),
        "CORTEX_BUILD_VERSION must ignore non-version tags, got `{CORTEX_BUILD_VERSION}`"
    );
    assert!(
        CORTEX_BUILD_VERSION == CORTEX_CLI_VERSION
            || CORTEX_BUILD_VERSION.starts_with(&format!("{CORTEX_CLI_VERSION}+")),
        "unexpected CORTEX_BUILD_VERSION `{CORTEX_BUILD_VERSION}` for `{CORTEX_CLI_VERSION}`"
    );
}

#[cfg(target_os = "macos")]
fn extract_plist_string_value<'a>(plist_xml: &'a str, key: &str) -> Option<&'a str> {
    let key_tag = format!("<key>{key}</key>");
    let after_key = plist_xml.split_once(&key_tag)?.1;
    let after_str = after_key.split_once("<string>")?.1;
    let val = after_str.split_once("</string>")?.0;
    Some(val)
}

#[cfg(target_os = "macos")]
fn is_valid_apple_numeric_bundle_version(v: &str) -> bool {
    let segs: Vec<&str> = v.split('.').collect();
    !v.is_empty()
        && v.len() <= 18
        && (1..=3).contains(&segs.len())
        && segs
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(target_os = "macos")]
#[test]
fn macos_cortex_binary_embeds_valid_info_plist_and_install_sh_binds_safely() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cortex"));
    assert!(bin.is_file(), "expected compiled cortex binary at {}", bin.display());

    // 1. Extract embedded __TEXT,__info_plist section and validate XML + Apple version rules.
    let otool = Command::new("/usr/bin/otool")
        .args(["-P"])
        .arg(&bin)
        .output()
        .expect("run otool -P on cortex binary");
    assert!(
        otool.status.success(),
        "otool -P failed: stderr={}",
        String::from_utf8_lossy(&otool.stderr)
    );
    let raw_out = String::from_utf8_lossy(&otool.stdout);
    let xml_start = raw_out
        .find("<?xml")
        .unwrap_or_else(|| panic!("missing embedded XML plist in otool -P output: {raw_out}"));
    let plist_xml = &raw_out[xml_start..];
    assert_eq!(
        extract_plist_string_value(plist_xml, "CFBundleIdentifier"),
        Some("com.cortex.serve")
    );
    assert_eq!(
        extract_plist_string_value(plist_xml, "CFBundleExecutable"),
        Some("cortex")
    );
    let short_ver = extract_plist_string_value(plist_xml, "CFBundleShortVersionString")
        .expect("CFBundleShortVersionString");
    let bundle_ver =
        extract_plist_string_value(plist_xml, "CFBundleVersion").expect("CFBundleVersion");
    assert!(
        is_valid_apple_numeric_bundle_version(short_ver),
        "CFBundleShortVersionString `{short_ver}` must be strict Apple numeric version"
    );
    assert!(
        is_valid_apple_numeric_bundle_version(bundle_ver),
        "CFBundleVersion `{bundle_ver}` must be strict Apple numeric version"
    );
    assert_eq!(
        extract_plist_string_value(plist_xml, "CortexBuildVersion"),
        Some(CORTEX_BUILD_VERSION)
    );
    for key in [
        "NSDocumentsFolderUsageDescription",
        "NSDesktopFolderUsageDescription",
        "NSDownloadsFolderUsageDescription",
    ] {
        let desc = extract_plist_string_value(plist_xml, key)
            .unwrap_or_else(|| panic!("missing `{key}` in embedded Info.plist"));
        assert!(!desc.trim().is_empty(), "`{key}` must not be empty");
    }

    let tmp = TempDirGuard::new("macos-info-plist");
    let plist_file = tmp.path().join("extracted.plist");
    fs::write(&plist_file, plist_xml).expect("write extracted plist");
    let lint = Command::new("/usr/bin/plutil")
        .args(["-lint"])
        .arg(&plist_file)
        .output()
        .expect("run plutil -lint");
    assert!(
        lint.status.success(),
        "embedded Info.plist failed plutil -lint: stdout={} stderr={}",
        String::from_utf8_lossy(&lint.stdout),
        String::from_utf8_lossy(&lint.stderr)
    );

    // 2. End-to-end `scripts/install.sh` against the real compiled Mach-O `cortex` binary with a
    //    rogue `codesign` planted first on PATH (must NEVER be executed).
    let target = if cfg!(target_arch = "aarch64") {
        "aarch64-apple-darwin"
    } else {
        "x86_64-apple-darwin"
    };
    let tag = format!("v{CORTEX_CLI_VERSION}");
    let release_dir = tmp.path().join("releases");
    let stage_root = release_dir.join(format!("stage-{tag}-{target}"));
    let inner = stage_root.join(format!("cortex-{tag}-{target}"));
    fs::create_dir_all(&inner).expect("mkdir archive stage");
    fs::copy(&bin, inner.join("cortex")).expect("copy real cortex binary into stage");
    fs::set_permissions(inner.join("cortex"), fs::Permissions::from_mode(0o755))
        .expect("chmod cortex");
    fs::write(inner.join("LICENSE"), "Apache-2.0\n").expect("write LICENSE");
    fs::write(inner.join("README.md"), "# CORTEX-OS\n").expect("write README");
    fs::write(inner.join("CHANGELOG.md"), "# Changelog\n").expect("write CHANGELOG");

    let archive_name = format!("cortex-{tag}-{target}.tar.gz");
    let archive_path = release_dir.join(&archive_name);
    let tar_status = Command::new("tar")
        .args(["-C"])
        .arg(&stage_root)
        .args(["-czf"])
        .arg(&archive_path)
        .arg(format!("cortex-{tag}-{target}"))
        .env("COPYFILE_DISABLE", "1")
        .status()
        .expect("tar real cortex binary");
    assert!(tar_status.success(), "tar failed");
    fs::remove_dir_all(&stage_root).expect("cleanup stage");

    let digest = sha256_file_hex_nofollow(&archive_path).expect("sha256 real archive");
    fs::write(
        release_dir.join("SHA256SUMS.txt"),
        format!("{digest}  {archive_name}\n"),
    )
    .expect("write SHA256SUMS.txt");

    let shim_dir = tmp.path().join("shims");
    fs::create_dir_all(&shim_dir).expect("mkdir shims");
    write_mock_curl(&shim_dir, &release_dir, &tag);
    let rogue_marker = tmp.path().join("rogue-sip-tool-ran");
    for tool in ["codesign", "otool", "xcode-select"] {
        write_executable(
            &shim_dir.join(tool),
            &format!(
                "#!/bin/sh\necho hijacked-{tool} > '{}'\nexit 99\n",
                rogue_marker.display()
            ),
        );
    }

    let install_dir = tmp.path().join("install-bin");
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let path_env = format!("{}:{host_path}", shim_dir.display());
    let out = Command::new("sh")
        .arg(install_script_path())
        .args(["--version", &tag, "--install-dir"])
        .arg(&install_dir)
        .env("PATH", &path_env)
        .env_remove("CORTEX_VERSION")
        .env_remove("CORTEX_INSTALL_DIR")
        .output()
        .expect("run install.sh on real macOS binary");
    assert!(
        out.status.success(),
        "install.sh failed on real macOS binary: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !rogue_marker.exists(),
        "install.sh must pin /usr/bin/codesign and never execute PATH-shadowed codesign"
    );

    let installed_bin = install_dir.join("cortex");
    let ver_out = Command::new(&installed_bin)
        .arg("--version")
        .output()
        .expect("run installed cortex --version");
    assert!(ver_out.status.success(), "installed cortex --version failed");

    let strict = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(&installed_bin)
        .output()
        .expect("run codesign --verify --strict");
    assert!(
        strict.status.success(),
        "installed binary failed codesign --verify --strict: stderr={}",
        String::from_utf8_lossy(&strict.stderr)
    );

    let verify = Command::new("/usr/bin/codesign")
        .args(["-dvvv"])
        .arg(&installed_bin)
        .output()
        .expect("run codesign -dvvv");
    assert!(verify.status.success());
    let cs_stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(
        cs_stderr.contains("Identifier=com.cortex.serve"),
        "expected bound bundle identifier in codesign output:\n{cs_stderr}"
    );
    assert!(
        cs_stderr.contains("Info.plist entries="),
        "expected bound Info.plist entries in codesign output:\n{cs_stderr}"
    );
    assert!(
        !cs_stderr.contains("Info.plist=not bound"),
        "Info.plist must be bound after install.sh:\n{cs_stderr}"
    );

    // 3. Idempotency: re-packaging the already-bound binary and running `install.sh` again must
    //    preserve it byte-identically without re-signing (`Info.plist entries=` already present).
    let bound_sha_before =
        sha256_file_hex_nofollow(&installed_bin).expect("sha256 bound installed binary");
    let release_dir_2 = tmp.path().join("releases-already-bound");
    let stage_root_2 = release_dir_2.join(format!("stage-{tag}-{target}"));
    let inner_2 = stage_root_2.join(format!("cortex-{tag}-{target}"));
    fs::create_dir_all(&inner_2).expect("mkdir stage 2");
    fs::copy(&installed_bin, inner_2.join("cortex")).expect("copy bound binary");
    fs::set_permissions(inner_2.join("cortex"), fs::Permissions::from_mode(0o755))
        .expect("chmod bound binary");
    fs::write(inner_2.join("LICENSE"), "Apache-2.0\n").expect("write LICENSE");
    fs::write(inner_2.join("README.md"), "# CORTEX-OS\n").expect("write README");
    fs::write(inner_2.join("CHANGELOG.md"), "# Changelog\n").expect("write CHANGELOG");

    let archive_path_2 = release_dir_2.join(&archive_name);
    let tar_status_2 = Command::new("tar")
        .args(["-C"])
        .arg(&stage_root_2)
        .args(["-czf"])
        .arg(&archive_path_2)
        .arg(format!("cortex-{tag}-{target}"))
        .env("COPYFILE_DISABLE", "1")
        .status()
        .expect("tar bound binary");
    assert!(tar_status_2.success(), "tar 2 failed");
    fs::remove_dir_all(&stage_root_2).expect("cleanup stage 2");

    let digest_2 = sha256_file_hex_nofollow(&archive_path_2).expect("sha256 archive 2");
    fs::write(
        release_dir_2.join("SHA256SUMS.txt"),
        format!("{digest_2}  {archive_name}\n"),
    )
    .expect("write SHA256SUMS.txt 2");

    let shim_dir_2 = tmp.path().join("shims-2");
    fs::create_dir_all(&shim_dir_2).expect("mkdir shims 2");
    write_mock_curl(&shim_dir_2, &release_dir_2, &tag);
    let install_dir_2 = tmp.path().join("install-already-bound");
    let path_env_2 = format!("{}:{host_path}", shim_dir_2.display());
    let out_2 = Command::new("sh")
        .arg(install_script_path())
        .args(["--version", &tag, "--install-dir"])
        .arg(&install_dir_2)
        .env("PATH", &path_env_2)
        .env_remove("CORTEX_VERSION")
        .env_remove("CORTEX_INSTALL_DIR")
        .output()
        .expect("run install.sh on already-bound binary");
    assert!(
        out_2.status.success(),
        "install.sh failed on already-bound binary: stderr={}",
        String::from_utf8_lossy(&out_2.stderr)
    );
    let bound_sha_after =
        sha256_file_hex_nofollow(&install_dir_2.join("cortex")).expect("sha256 reinstalled binary");
    assert_eq!(
        bound_sha_after, bound_sha_before,
        "install.sh must not re-sign a binary whose Info.plist is already bound"
    );
}

fn release_workflow_path() -> PathBuf {
    repo_root()
        .join(".github")
        .join("workflows")
        .join("release.yml")
}

fn run_with_stdin(
    program: &str,
    args: &[&str],
    stdin_data: &[u8],
    envs: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|err| panic!("failed to spawn `{program}`: {err}"));
    {
        let mut stdin = child.stdin.take().expect("open child stdin");
        stdin
            .write_all(stdin_data)
            .unwrap_or_else(|err| panic!("failed to write stdin to `{program}`: {err}"));
    }
    child
        .wait_with_output()
        .unwrap_or_else(|err| panic!("failed waiting on `{program}`: {err}"))
}

fn assert_no_secrets_interpolation(context: &str, script: &str) {
    let mut rest = script;
    while let Some((_, after_open)) = rest.split_once("${{") {
        let Some((expr, after_close)) = after_open.split_once("}}") else {
            panic!("{context}: unterminated `${{{{{{` expression inside `run` script");
        };
        assert!(
            !expr.to_ascii_lowercase().contains("secrets"),
            "{context}: secrets expression `${{{{{expr}}}}}` is forbidden inside `run` scripts"
        );
        rest = after_close;
    }
}

fn extract_py_heredocs(script: &str, context: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in script.lines() {
        if let Some(buf) = current.as_mut() {
            if line == "PY" {
                blocks.push(std::mem::take(buf));
                current = None;
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        } else if line.contains("<<'PY'") {
            current = Some(String::new());
        }
    }
    assert!(
        current.is_none(),
        "{context}: unterminated `<<'PY'` heredoc block"
    );
    blocks
}

fn extract_py_heredoc_after_marker(script: &str, marker: &str, context: &str) -> String {
    let mut found = Vec::new();
    let mut current: Option<String> = None;
    for line in script.lines() {
        if let Some(buf) = current.as_mut() {
            if line == "PY" {
                found.push(std::mem::take(buf));
                current = None;
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        } else if line.contains(marker) && line.contains("<<'PY'") {
            current = Some(String::new());
        }
    }
    assert!(
        current.is_none(),
        "{context}: unterminated `<<'PY'` heredoc block after `{marker}`"
    );
    assert_eq!(
        found.len(),
        1,
        "{context}: expected exactly one `<<'PY'` heredoc after `{marker}`, found {}",
        found.len()
    );
    found.pop().expect("unique heredoc block")
}

fn assert_yaml_value_has_no_secrets(val: &serde_yaml::Value, label: &str) {
    match val {
        serde_yaml::Value::String(s) => {
            assert!(
                !s.to_ascii_lowercase().contains("secrets"),
                "{label}: unexpected `secrets` reference (`{s}`)"
            );
        }
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                assert_yaml_value_has_no_secrets(k, label);
                assert_yaml_value_has_no_secrets(v, label);
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                assert_yaml_value_has_no_secrets(item, label);
            }
        }
        serde_yaml::Value::Tagged(tagged) => {
            assert_yaml_value_has_no_secrets(&tagged.value, label);
        }
        serde_yaml::Value::Null | serde_yaml::Value::Bool(_) | serde_yaml::Value::Number(_) => {}
    }
}

fn assert_workflow_entry_has_no_secrets(entry: &serde_yaml::Mapping, label: &str) {
    for field in ["env", "run", "with"] {
        if let Some(val) = entry.get(field) {
            assert_yaml_value_has_no_secrets(val, &format!("{label}.{field}"));
        }
    }
}

fn assert_no_signing_temp_dirs(runner_temp: &Path, label: &str) {
    let leftovers: Vec<String> = fs::read_dir(runner_temp)
        .expect("read RUNNER_TEMP")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.starts_with("cortex-macos-sign.").then_some(name)
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "{label}: leaked temporary signing directories in RUNNER_TEMP: {leftovers:?}"
    );
}

fn run_macos_signing_script(
    script_path: &Path,
    work_dir: &Path,
    extra_env: &[(&str, &str)],
) -> (Output, PathBuf, PathBuf, PathBuf) {
    fs::create_dir_all(work_dir).expect("create isolated signing work dir");
    let runner_temp = work_dir.join("runner-temp");
    fs::create_dir_all(&runner_temp).expect("create isolated RUNNER_TEMP");
    let github_output = work_dir.join("github_output.txt");
    let github_summary = work_dir.join("github_summary.md");
    fs::write(&github_output, "").expect("init GITHUB_OUTPUT");
    fs::write(&github_summary, "").expect("init GITHUB_STEP_SUMMARY");

    let mut cmd = Command::new("/bin/bash");
    cmd.arg(script_path)
        .current_dir(work_dir)
        .env("GITHUB_OUTPUT", &github_output)
        .env("GITHUB_STEP_SUMMARY", &github_summary)
        .env("RUNNER_TEMP", &runner_temp);
    for var in [
        "APPLE_DEVELOPER_ID_CERT_P12_B64",
        "APPLE_DEVELOPER_ID_CERT_PASSWORD",
        "APPLE_SIGNING_IDENTITY",
        "APPLE_NOTARY_KEY_P8_B64",
        "APPLE_NOTARY_KEY_ID",
        "APPLE_NOTARY_ISSUER_ID",
        "CORTEX_MACOS_REQUIRE_SIGNING",
    ] {
        cmd.env_remove(var);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .expect("execute extracted macos_signing script");
    (output, github_output, github_summary, runner_temp)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn release_yml_macos_signing_and_notarization_invariants() {
    let raw_yaml =
        fs::read_to_string(release_workflow_path()).expect("read .github/workflows/release.yml");
    let doc: serde_yaml::Value =
        serde_yaml::from_str(&raw_yaml).expect("parse .github/workflows/release.yml as YAML");

    // Workflow triggers guard: release.yml must never run on pull_request or pull_request_target.
    let triggers = doc
        .get("on")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("release.yml top-level `on` mapping");
    assert!(
        !triggers.is_empty(),
        "release.yml top-level `on` mapping must not be empty"
    );
    for forbidden_trigger in ["pull_request", "pull_request_target"] {
        assert!(
            !triggers.contains_key(serde_yaml::Value::String(forbidden_trigger.to_string())),
            "release.yml must never trigger on `{forbidden_trigger}`"
        );
    }

    // Top-level workflow `env` must never reference secrets.
    if let Some(top_env) = doc.get("env") {
        assert_yaml_value_has_no_secrets(top_env, "release.yml.env");
    }

    let jobs = doc
        .get("jobs")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("release.yml top-level `jobs` mapping");
    assert!(!jobs.is_empty(), "release.yml must define at least one job");

    let mut run_scripts_checked = 0usize;
    let mut py_heredocs_checked = 0usize;

    for (job_key, job_val) in jobs {
        let job_name = job_key.as_str().expect("job key string");
        let entries = job_val
            .get("steps")
            .and_then(serde_yaml::Value::as_sequence)
            .unwrap_or_else(|| panic!("job `{job_name}` must contain a `steps` sequence"));
        assert!(!entries.is_empty(), "job `{job_name}` must not be empty");

        for (idx, entry_val) in entries.iter().enumerate() {
            let entry = entry_val
                .as_mapping()
                .unwrap_or_else(|| panic!("job `{job_name}` entry {idx} must be a mapping"));
            let entry_name = entry
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("<unnamed>");
            let context = format!("jobs.{job_name}[{idx}] ({entry_name})");

            if let Some(run_script) = entry.get("run").and_then(serde_yaml::Value::as_str) {
                run_scripts_checked += 1;
                assert_no_secrets_interpolation(&context, run_script);

                let bash_check = run_with_stdin("/bin/bash", &["-n"], run_script.as_bytes(), &[]);
                assert!(
                    bash_check.status.success(),
                    "{context}: `/bin/bash -n` failed:\nstderr={}",
                    String::from_utf8_lossy(&bash_check.stderr)
                );

                for (py_idx, py_code) in extract_py_heredocs(run_script, &context)
                    .into_iter()
                    .enumerate()
                {
                    py_heredocs_checked += 1;
                    let py_check = run_with_stdin(
                        "python3",
                        &["-c", "import ast, sys; ast.parse(sys.stdin.read())"],
                        py_code.as_bytes(),
                        &[],
                    );
                    assert!(
                        py_check.status.success(),
                        "{context}: embedded Python heredoc #{py_idx} failed ast.parse:\nstderr={}",
                        String::from_utf8_lossy(&py_check.stderr)
                    );
                }
            }
        }
    }

    assert!(
        run_scripts_checked >= 8,
        "expected >= 8 `run` scripts validated in release.yml, checked {run_scripts_checked}"
    );
    assert!(
        py_heredocs_checked >= 5,
        "expected >= 5 embedded Python heredocs validated in release.yml, checked {py_heredocs_checked}"
    );

    // Inspect `jobs.build-macos` security, isolation, and signing invariants.
    let build_macos = jobs
        .get("build-macos")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("jobs.build-macos mapping");

    // Job-level `env` in `jobs.build-macos` must never reference secrets.
    if let Some(job_env) = build_macos.get("env") {
        assert_yaml_value_has_no_secrets(job_env, "jobs.build-macos.env");
    }

    let perms = build_macos
        .get("permissions")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("jobs.build-macos.permissions mapping");
    assert_eq!(
        perms.get("contents").and_then(serde_yaml::Value::as_str),
        Some("read"),
        "jobs.build-macos must have permissions.contents == read"
    );
    for (perm_k, perm_v) in perms {
        assert_ne!(
            perm_v.as_str(),
            Some("write"),
            "jobs.build-macos must not hold write permission for {:?}",
            perm_k.as_str()
        );
    }

    let timeout_minutes = build_macos
        .get("timeout-minutes")
        .and_then(serde_yaml::Value::as_u64)
        .expect("jobs.build-macos.timeout-minutes integer");
    assert!(
        timeout_minutes >= 60,
        "jobs.build-macos timeout-minutes must be >= 60, got {timeout_minutes}"
    );

    let macos_entries: Vec<&serde_yaml::Mapping> = build_macos
        .get("steps")
        .and_then(serde_yaml::Value::as_sequence)
        .expect("jobs.build-macos.steps sequence")
        .iter()
        .map(|v| v.as_mapping().expect("build-macos entry mapping"))
        .collect();

    // Every entry in `jobs.build-macos` except `id: macos_signing` must have zero secret references.
    for (idx, entry) in macos_entries.iter().enumerate() {
        if entry.get("id").and_then(serde_yaml::Value::as_str) == Some("macos_signing") {
            continue;
        }
        let entry_name = entry
            .get("name")
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or("<unnamed>");
        assert_workflow_entry_has_no_secrets(
            entry,
            &format!("jobs.build-macos[{idx}] ({entry_name})"),
        );
    }

    // Build entry: zero signing secrets + embedded Info.plist CFBundleIdentifier verification.
    let build_matches: Vec<&serde_yaml::Mapping> = macos_entries
        .iter()
        .copied()
        .filter(|entry| {
            entry
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .is_some_and(|n| n.starts_with("Build and verify macOS binaries"))
        })
        .collect();
    assert_eq!(
        build_matches.len(),
        1,
        "expected exactly one `Build and verify macOS binaries` entry in jobs.build-macos"
    );
    let build_entry = build_matches[0];
    let build_run = build_entry
        .get("run")
        .and_then(serde_yaml::Value::as_str)
        .expect("build entry `run` script");
    assert!(
        build_run.contains("otool -P"),
        "build entry must verify embedded plist via `otool -P`"
    );
    assert!(
        build_run.contains("CFBundleIdentifier"),
        "build entry must verify `CFBundleIdentifier`"
    );
    assert!(
        build_run.contains("com.cortex.serve"),
        "build entry must verify `com.cortex.serve`"
    );

    // Signing entry (`id: macos_signing`): strict env secret plumbing and security controls.
    let sign_matches: Vec<&serde_yaml::Mapping> = macos_entries
        .iter()
        .copied()
        .filter(|entry| {
            entry.get("id").and_then(serde_yaml::Value::as_str) == Some("macos_signing")
        })
        .collect();
    assert_eq!(
        sign_matches.len(),
        1,
        "expected exactly one `id: macos_signing` entry in jobs.build-macos"
    );
    let sign_entry = sign_matches[0];
    let sign_env = sign_entry
        .get("env")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("macos_signing `env` mapping");
    let expected_sign_env = [
        (
            "APPLE_DEVELOPER_ID_CERT_P12_B64",
            "${{ secrets.APPLE_DEVELOPER_ID_CERT_P12_B64 }}",
        ),
        (
            "APPLE_DEVELOPER_ID_CERT_PASSWORD",
            "${{ secrets.APPLE_DEVELOPER_ID_CERT_PASSWORD }}",
        ),
        (
            "APPLE_SIGNING_IDENTITY",
            "${{ secrets.APPLE_SIGNING_IDENTITY }}",
        ),
        (
            "APPLE_NOTARY_KEY_P8_B64",
            "${{ secrets.APPLE_NOTARY_KEY_P8_B64 }}",
        ),
        ("APPLE_NOTARY_KEY_ID", "${{ secrets.APPLE_NOTARY_KEY_ID }}"),
        (
            "APPLE_NOTARY_ISSUER_ID",
            "${{ secrets.APPLE_NOTARY_ISSUER_ID }}",
        ),
        (
            "CORTEX_MACOS_REQUIRE_SIGNING",
            "${{ vars.CORTEX_MACOS_REQUIRE_SIGNING }}",
        ),
    ];
    assert_eq!(
        sign_env.len(),
        expected_sign_env.len(),
        "macos_signing `env` must expose only the expected signing secrets and mode variable"
    );
    for (env_key, expected_expr) in expected_sign_env {
        assert_eq!(
            sign_env.get(env_key).and_then(serde_yaml::Value::as_str),
            Some(expected_expr),
            "macos_signing env `{env_key}` must map strictly to `{expected_expr}`"
        );
    }

    let sign_run = sign_entry
        .get("run")
        .and_then(serde_yaml::Value::as_str)
        .expect("macos_signing `run` script");
    for required_fragment in [
        "set +x",
        "::add-mask::",
        "printf '::add-mask::%s\\n' \"${SIGNING_IDENTITY_TRIMMED}\"",
        "printf '::add-mask::%s\\n' \"${NOTARY_KEY_ID_TRIMMED}\"",
        "printf '::add-mask::%s\\n' \"${NOTARY_ISSUER_ID_TRIMMED}\"",
        "trap cleanup_signing EXIT",
        "$0 != \"Timestamp=none\"",
        "-T /usr/bin/codesign",
        "--options runtime",
        "--timestamp",
        "--identifier \"com.cortex.serve\"",
        "CS_CDHASH_OUT=\"$(LC_ALL=C /usr/bin/codesign -dvvv ",
        "ARM64_CDHASH",
        "X64_CDHASH",
        "/usr/bin/xcrun notarytool submit",
        "notarytool log",
        "for attempt in 1 2 3 4 5",
        "sleep $((attempt * 3))",
        "isinstance(d, dict)",
        "elif [ -s \"${NOTARY_SUBMIT_JSON}\" ]; then",
        "[ ! -s \"${NOTARY_LOG_JSON}\" ]",
        "\"${NOTARY_LOG_JSON}\" \"${ARM64_CDHASH}\" \"${X64_CDHASH}\"",
        "ticketContents",
        "--force --sign -",
    ] {
        assert!(
            sign_run.contains(required_fragment),
            "macos_signing script missing required security invariant: `{required_fragment}`"
        );
    }

    // Verify every `security import` invocation restricts ACL to `/usr/bin/codesign` and forbids `-A`.
    let logical_sign_script = sign_run.replace("\\\n", " ");
    let mut saw_security_import = false;
    let mut saw_cdhash_buffering = false;
    let mut saw_cdhash_awk = false;
    for line in logical_sign_script.lines() {
        if line.contains("security import") {
            saw_security_import = true;
            assert!(
                line.contains("-T /usr/bin/codesign"),
                "security import must pass `-T /usr/bin/codesign`: {line}"
            );
            let tokens: Vec<&str> = line.split_whitespace().collect();
            assert!(
                !tokens.contains(&"-A"),
                "security import must never pass `-A`: {line}"
            );
        }
        if line.contains("codesign -dvvv") {
            assert!(
                !line.contains('|') && !line.contains("awk"),
                "codesign -dvvv must be buffered before downstream parsing to avoid SIGPIPE: {line}"
            );
            if line.contains("CS_CDHASH_OUT=\"$(LC_ALL=C /usr/bin/codesign -dvvv ") {
                saw_cdhash_buffering = true;
            }
        }
        if line.contains("CDHASH_VAL=") {
            saw_cdhash_awk = true;
            assert!(
                line.contains("${CS_CDHASH_OUT}"),
                "CDHASH_VAL extraction must read buffered CS_CDHASH_OUT: {line}"
            );
            assert!(
                !line.contains("exit"),
                "CDHASH_VAL awk filter must not terminate early with `exit` (avoids SIGPIPE): {line}"
            );
        }
    }
    assert!(
        saw_security_import,
        "macos_signing must invoke `/usr/bin/security import`"
    );
    assert!(
        saw_cdhash_buffering,
        "macos_signing must buffer `CS_CDHASH_OUT=\"$(LC_ALL=C /usr/bin/codesign -dvvv ...)`"
    );
    assert!(
        saw_cdhash_awk,
        "macos_signing must extract `CDHASH_VAL` from buffered `CS_CDHASH_OUT`"
    );

    // Verify the `notarytool log` retry loop uses progressive backoff and checks for a JSON object.
    let (_, after_retry_start) = sign_run
        .split_once("for attempt in 1 2 3 4 5; do\n")
        .expect("locate notarytool log retry loop in macos_signing");
    assert!(
        after_retry_start.lines().any(|line| line.trim() == "done"),
        "notarytool log retry loop must terminate with `done`"
    );
    let retry_loop_body = after_retry_start
        .lines()
        .take_while(|line| line.trim() != "done")
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        retry_loop_body.contains("notarytool log"),
        "notarytool log retry loop must invoke `notarytool log`"
    );
    assert!(
        retry_loop_body.contains("isinstance(d, dict)"),
        "notarytool log retry loop must enforce JSON object root via `isinstance(d, dict)`"
    );
    assert!(
        retry_loop_body.contains("sleep $((attempt * 3))"),
        "notarytool log retry loop must use progressive backoff `sleep $((attempt * 3))`"
    );

    // Verify `ticketContents` inspection checks both `arm64` and `x86_64` CDHashes.
    let ticket_blocks: Vec<String> = extract_py_heredocs(sign_run, "macos_signing")
        .into_iter()
        .filter(|block| block.contains("ticketContents"))
        .collect();
    assert_eq!(
        ticket_blocks.len(),
        1,
        "expected exactly one Python heredoc verifying `ticketContents`"
    );
    let ticket_py = extract_py_heredoc_after_marker(
        sign_run,
        "\"${NOTARY_LOG_JSON}\" \"${ARM64_CDHASH}\" \"${X64_CDHASH}\"",
        "macos_signing",
    );
    assert_eq!(
        ticket_py, ticket_blocks[0],
        "ticketContents verifier following NOTARY_LOG_JSON + ARM64_CDHASH + X64_CDHASH must be unique"
    );
    assert!(
        ticket_py.contains("\"arm64\"")
            && ticket_py.contains("\"x86_64\"")
            && ticket_py.contains("\"cdhash\""),
        "ticketContents verification must assert `arm64`, `x86_64`, and `cdhash`"
    );

    // Post-sign verification and packaging entry: zero secrets, consumes signing_mode, smoke-tests arm64.
    let pkg_matches: Vec<&serde_yaml::Mapping> = macos_entries
        .iter()
        .copied()
        .filter(|entry| {
            entry.get("name").and_then(serde_yaml::Value::as_str)
                == Some(
                    "Verify signatures, smoke-test signed arm64 binary, and package macOS archives",
                )
        })
        .collect();
    assert_eq!(
        pkg_matches.len(),
        1,
        "expected exactly one post-sign verification and packaging entry in jobs.build-macos"
    );
    let pkg_entry = pkg_matches[0];
    let pkg_env = pkg_entry
        .get("env")
        .and_then(serde_yaml::Value::as_mapping)
        .expect("post-sign packaging `env` mapping");
    assert!(
        pkg_env.values().any(|val| {
            val.as_str()
                .is_some_and(|s| s.contains("steps.macos_signing.outputs.signing_mode"))
        }),
        "post-sign packaging must consume `steps.macos_signing.outputs.signing_mode`"
    );
    let pkg_run = pkg_entry
        .get("run")
        .and_then(serde_yaml::Value::as_str)
        .expect("post-sign packaging `run` script");
    for required_pkg_fragment in [
        "case \"${SIGNING_MODE:-}\" in",
        "developer_id_notarized|adhoc_info_plist_bound)",
        "Unexpected or empty SIGNING_MODE",
        "$0 != \"Timestamp=none\"",
        "/usr/bin/codesign --verify --strict",
        "./target/aarch64-apple-darwin/dist/cortex --version --ast-grep",
    ] {
        assert!(
            pkg_run.contains(required_pkg_fragment),
            "post-sign packaging script missing required invariant: `{required_pkg_fragment}`"
        );
    }

    // Behavioral execution checks against the exact `macos_signing` script extracted from release.yml.
    let tmp = TempDirGuard::new("release-macos-signing");
    let script_path = tmp.path().join("macos_signing.sh");
    fs::write(&script_path, sign_run).expect("write extracted macos_signing script");

    // Partial secrets (3 of 6 set) must fail closed, list missing names, and leak zero values.
    let sentinels = [
        "SENTINEL_CERT_P12_B64_VALUE_9911",
        "SENTINEL_CERT_PASSWORD_VALUE_9922",
        "SENTINEL_SIGNING_IDENTITY_VALUE_9933",
    ];
    let (out_a, gh_out_a, _, runner_temp_a) = run_macos_signing_script(
        &script_path,
        &tmp.path().join("partial-secrets"),
        &[
            ("APPLE_DEVELOPER_ID_CERT_P12_B64", sentinels[0]),
            ("APPLE_DEVELOPER_ID_CERT_PASSWORD", sentinels[1]),
            ("APPLE_SIGNING_IDENTITY", sentinels[2]),
        ],
    );
    assert!(
        !out_a.status.success(),
        "partial secrets configuration must exit non-zero"
    );
    let stdout_a = String::from_utf8_lossy(&out_a.stdout);
    let stderr_a = String::from_utf8_lossy(&out_a.stderr);
    assert!(
        stderr_a.contains("Partial Apple signing/notarization configuration"),
        "partial secrets stderr missing partial-config diagnostic:\n{stderr_a}"
    );
    for missing in [
        "APPLE_NOTARY_KEY_P8_B64",
        "APPLE_NOTARY_KEY_ID",
        "APPLE_NOTARY_ISSUER_ID",
    ] {
        assert!(
            stderr_a.contains(missing),
            "partial secrets stderr must name missing secret `{missing}`:\n{stderr_a}"
        );
    }
    for sentinel in sentinels {
        assert!(
            !stdout_a.contains(sentinel) && !stderr_a.contains(sentinel),
            "partial secrets leaked secret sentinel `{sentinel}`"
        );
    }
    assert!(
        fs::read_to_string(&gh_out_a)
            .expect("read partial secrets GITHUB_OUTPUT")
            .is_empty(),
        "partial secrets must not emit GITHUB_OUTPUT entries"
    );
    assert_no_signing_temp_dirs(&runner_temp_a, "partial-secrets");

    // Zero secrets with CORTEX_MACOS_REQUIRE_SIGNING=true must fail closed.
    let (out_b, gh_out_b, _, runner_temp_b) = run_macos_signing_script(
        &script_path,
        &tmp.path().join("require-signing-true"),
        &[("CORTEX_MACOS_REQUIRE_SIGNING", "true")],
    );
    assert!(
        !out_b.status.success(),
        "require signing without secrets must exit non-zero"
    );
    let stderr_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        stderr_b.contains("vars.CORTEX_MACOS_REQUIRE_SIGNING is true"),
        "require signing stderr must report `vars.CORTEX_MACOS_REQUIRE_SIGNING is true`:\n{stderr_b}"
    );
    assert!(
        fs::read_to_string(&gh_out_b)
            .expect("read require signing GITHUB_OUTPUT")
            .is_empty(),
        "require signing must not emit GITHUB_OUTPUT entries"
    );
    assert_no_signing_temp_dirs(&runner_temp_b, "require-signing-true");

    // Invalid CORTEX_MACOS_REQUIRE_SIGNING value must fail closed.
    let (out_c, gh_out_c, _, runner_temp_c) = run_macos_signing_script(
        &script_path,
        &tmp.path().join("require-signing-invalid"),
        &[("CORTEX_MACOS_REQUIRE_SIGNING", "yes")],
    );
    assert!(
        !out_c.status.success(),
        "invalid CORTEX_MACOS_REQUIRE_SIGNING=yes must exit non-zero"
    );
    let stderr_c = String::from_utf8_lossy(&out_c.stderr);
    assert!(
        stderr_c.contains("Invalid vars.CORTEX_MACOS_REQUIRE_SIGNING value"),
        "invalid require signing stderr must report invalid value:\n{stderr_c}"
    );
    assert!(
        fs::read_to_string(&gh_out_c)
            .expect("read invalid require signing GITHUB_OUTPUT")
            .is_empty(),
        "invalid require signing must not emit GITHUB_OUTPUT entries"
    );
    assert_no_signing_temp_dirs(&runner_temp_c, "require-signing-invalid");

    // Leading/trailing newlines on CORTEX_MACOS_REQUIRE_SIGNING with zero secrets must fail closed.
    let (out_nl, gh_out_nl, _, runner_temp_nl) = run_macos_signing_script(
        &script_path,
        &tmp.path().join("require-signing-newlines"),
        &[("CORTEX_MACOS_REQUIRE_SIGNING", "\ntrue\n")],
    );
    assert!(
        !out_nl.status.success(),
        "newline-padded CORTEX_MACOS_REQUIRE_SIGNING must fail closed with zero secrets"
    );
    let stderr_nl = String::from_utf8_lossy(&out_nl.stderr);
    assert!(
        stderr_nl.contains("vars.CORTEX_MACOS_REQUIRE_SIGNING is true"),
        "newline-padded require signing must trim to `true` and fail closed:\n{stderr_nl}"
    );
    assert!(
        fs::read_to_string(&gh_out_nl)
            .expect("read newline require signing GITHUB_OUTPUT")
            .is_empty(),
        "newline-padded require signing must not emit GITHUB_OUTPUT entries"
    );
    assert_no_signing_temp_dirs(&runner_temp_nl, "require-signing-newlines");

    // Cross-platform malformed-secret validation checks (all 6 secrets populated, failing prior to
    // any `/usr/bin/security` call while verifying cleanup of temporary signing directories).
    const VALID_P12_B64: &str = "ZHVtbXktcDEyLWJ5dGVz";
    const VALID_CERT_PASS: &str = "SENTINEL_P12_PASSWORD_7744";
    const VALID_IDENTITY: &str = "Developer ID Application: Sentinel Corp (ABCDE12345)";
    const VALID_P8_PEM_B64: &str = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t";
    const NON_PEM_P8_B64: &str = "bm90LWEtcDgta2V5";
    const VALID_KEY_ID: &str = "SENTINEL99";
    const VALID_ISSUER_ID: &str = "11111111-2222-3333-4444-555555555555";

    let base_sentinels = [
        VALID_P12_B64,
        VALID_CERT_PASS,
        VALID_IDENTITY,
        VALID_P8_PEM_B64,
        NON_PEM_P8_B64,
        VALID_KEY_ID,
        VALID_ISSUER_ID,
    ];

    // Malformed APPLE_SIGNING_IDENTITY variants must fail closed, leak zero sentinels, and clean up.
    let bad_identity_cases: &[(&str, bool)] = &[
        ("-foo", true),
        ("Random Cert", true),
        ("-", false),
        ("Developer ID Application:", false),
        ("Developer ID Application:   ", true),
    ];
    for (idx, (bad_identity, check_not_echoed)) in bad_identity_cases.iter().enumerate() {
        let label = format!("invalid-signing-identity-{idx}");
        let (out, gh_out, _, runner_temp) = run_macos_signing_script(
            &script_path,
            &tmp.path().join(&label),
            &[
                ("APPLE_DEVELOPER_ID_CERT_P12_B64", VALID_P12_B64),
                ("APPLE_DEVELOPER_ID_CERT_PASSWORD", VALID_CERT_PASS),
                ("APPLE_SIGNING_IDENTITY", bad_identity),
                ("APPLE_NOTARY_KEY_P8_B64", VALID_P8_PEM_B64),
                ("APPLE_NOTARY_KEY_ID", VALID_KEY_ID),
                ("APPLE_NOTARY_ISSUER_ID", VALID_ISSUER_ID),
            ],
        );
        assert!(
            !out.status.success(),
            "{label} (`{bad_identity}`) must exit non-zero"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Invalid APPLE_SIGNING_IDENTITY"),
            "{label} (`{bad_identity}`) stderr missing `Invalid APPLE_SIGNING_IDENTITY`:\n{stderr}"
        );
        for sentinel in base_sentinels {
            assert!(
                !stdout.contains(sentinel) && !stderr.contains(sentinel),
                "{label} leaked secret sentinel `{sentinel}`"
            );
        }
        if *check_not_echoed {
            assert!(
                !stdout.contains(bad_identity) && !stderr.contains(bad_identity),
                "{label} leaked malformed identity `{bad_identity}`"
            );
        }
        assert!(
            fs::read_to_string(&gh_out)
                .expect("read invalid identity GITHUB_OUTPUT")
                .is_empty(),
            "{label} must not emit GITHUB_OUTPUT entries"
        );
        assert_no_signing_temp_dirs(&runner_temp, &label);
    }

    // Malformed APPLE_NOTARY_KEY_ID, APPLE_NOTARY_ISSUER_ID, invalid base64 .p12, and non-PEM .p8.
    let malformed_secret_cases: &[(&str, &str, &str, &str)] = &[
        (
            "invalid-notary-key-id",
            "APPLE_NOTARY_KEY_ID",
            "bad!",
            "Invalid APPLE_NOTARY_KEY_ID",
        ),
        (
            "invalid-notary-issuer-id",
            "APPLE_NOTARY_ISSUER_ID",
            "not-a-uuid",
            "Invalid APPLE_NOTARY_ISSUER_ID",
        ),
        (
            "invalid-p12-base64",
            "APPLE_DEVELOPER_ID_CERT_P12_B64",
            "!!!not-base64!!!",
            "Failed decoding base64 secret APPLE_DEVELOPER_ID_CERT_P12_B64",
        ),
        (
            "non-pem-notary-p8",
            "APPLE_NOTARY_KEY_P8_B64",
            NON_PEM_P8_B64,
            "PKCS#8 PEM",
        ),
    ];
    for (label, override_key, override_val, expected_err) in malformed_secret_cases {
        let mut env_pairs = vec![
            ("APPLE_DEVELOPER_ID_CERT_P12_B64", VALID_P12_B64),
            ("APPLE_DEVELOPER_ID_CERT_PASSWORD", VALID_CERT_PASS),
            ("APPLE_SIGNING_IDENTITY", VALID_IDENTITY),
            ("APPLE_NOTARY_KEY_P8_B64", VALID_P8_PEM_B64),
            ("APPLE_NOTARY_KEY_ID", VALID_KEY_ID),
            ("APPLE_NOTARY_ISSUER_ID", VALID_ISSUER_ID),
        ];
        for (k, v) in &mut env_pairs {
            if k == override_key {
                *v = override_val;
            }
        }
        let (out, gh_out, _, runner_temp) =
            run_macos_signing_script(&script_path, &tmp.path().join(label), &env_pairs);
        assert!(!out.status.success(), "{label} must exit non-zero");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "{label} stderr missing `{expected_err}`:\n{stderr}"
        );
        for sentinel in base_sentinels {
            assert!(
                !stdout.contains(sentinel) && !stderr.contains(sentinel),
                "{label} leaked secret sentinel `{sentinel}`"
            );
        }
        assert!(
            !stdout.contains(override_val) && !stderr.contains(override_val),
            "{label} leaked malformed secret value `{override_val}`"
        );
        assert!(
            fs::read_to_string(&gh_out)
                .expect("read malformed secret GITHUB_OUTPUT")
                .is_empty(),
            "{label} must not emit GITHUB_OUTPUT entries"
        );
        assert_no_signing_temp_dirs(&runner_temp, label);
    }

    // Behavioral fixture checks on the extracted `ticketContents` Python verifier heredoc.
    const ARM64_CDHASH_40: &str = "0123456789abcdef0123456789abcdef01234567";
    const X64_CDHASH_40: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const ARM64_CDHASH_64: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const X64_CDHASH_64: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    assert_eq!(ARM64_CDHASH_40.len(), 40);
    assert_eq!(X64_CDHASH_40.len(), 40);
    assert_eq!(ARM64_CDHASH_64.len(), 64);
    assert_eq!(X64_CDHASH_64.len(), 64);

    let ticket_fixtures_dir = tmp.path().join("ticket-contents-fixtures");
    fs::create_dir_all(&ticket_fixtures_dir).expect("create ticketContents fixtures dir");

    let valid_40_json = format!(
        r#"{{"status":"Accepted","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/aarch64-apple-darwin/cortex","arch":"arm64","cdhash":"{ARM64_CDHASH_40}"}},{{"path":"cortex-macos-notarize.zip/notary-stage/x86_64-apple-darwin/cortex","arch":"x86_64","cdhash":"{X64_CDHASH_40}"}}]}}"#
    );
    let valid_64_json = format!(
        r#"{{"status":"Accepted","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/aarch64-apple-darwin/cortex","arch":"arm64","cdhash":"{ARM64_CDHASH_64}"}},{{"path":"cortex-macos-notarize.zip/notary-stage/x86_64-apple-darwin/cortex","arch":"x86_64","cdhash":"{X64_CDHASH_64}"}}]}}"#
    );
    let missing_x64_json = format!(
        r#"{{"status":"Accepted","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/aarch64-apple-darwin/cortex","arch":"arm64","cdhash":"{ARM64_CDHASH_40}"}}]}}"#
    );
    let swapped_hashes_json = format!(
        r#"{{"status":"Accepted","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/aarch64-apple-darwin/cortex","arch":"arm64","cdhash":"{X64_CDHASH_40}"}},{{"path":"cortex-macos-notarize.zip/notary-stage/x86_64-apple-darwin/cortex","arch":"x86_64","cdhash":"{ARM64_CDHASH_40}"}}]}}"#
    );
    let wrong_path_suffix_json = format!(
        r#"{{"status":"Accepted","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/other/cortex","arch":"arm64","cdhash":"{ARM64_CDHASH_40}"}},{{"path":"cortex-macos-notarize.zip/notary-stage/x86_64-apple-darwin/cortex","arch":"x86_64","cdhash":"{X64_CDHASH_40}"}}]}}"#
    );
    let status_invalid_json = format!(
        r#"{{"status":"Invalid","ticketContents":[{{"path":"cortex-macos-notarize.zip/notary-stage/aarch64-apple-darwin/cortex","arch":"arm64","cdhash":"{ARM64_CDHASH_40}"}},{{"path":"cortex-macos-notarize.zip/notary-stage/x86_64-apple-darwin/cortex","arch":"x86_64","cdhash":"{X64_CDHASH_40}"}}]}}"#
    );
    let ticket_contents_null_json = r#"{"status":"Accepted","ticketContents":null}"#.to_string();
    let root_null_json = "null".to_string();
    let root_array_json = "[]".to_string();

    struct TicketFixtureCase<'a> {
        name: &'a str,
        json_body: &'a str,
        arm64_arg: &'a str,
        x64_arg: &'a str,
        expect_ok: bool,
        expected_err: Option<&'a str>,
    }

    let ticket_cases = [
        TicketFixtureCase {
            name: "positive_40_hex_exact_match",
            json_body: &valid_40_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: true,
            expected_err: None,
        },
        TicketFixtureCase {
            name: "positive_64_hex_prefix_match",
            json_body: &valid_64_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: true,
            expected_err: None,
        },
        TicketFixtureCase {
            name: "negative_missing_x86_64_ticket",
            json_body: &missing_x64_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("x86_64-apple-darwin/cortex (x86_64)"),
        },
        TicketFixtureCase {
            name: "negative_swapped_arch_cdhashes",
            json_body: &swapped_hashes_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("Notary ticketContents missing verified CDHash tickets"),
        },
        TicketFixtureCase {
            name: "negative_wrong_path_suffix",
            json_body: &wrong_path_suffix_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("aarch64-apple-darwin/cortex (arm64)"),
        },
        TicketFixtureCase {
            name: "negative_status_invalid",
            json_body: &status_invalid_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("Notary log status mismatch: Invalid"),
        },
        TicketFixtureCase {
            name: "negative_ticket_contents_null",
            json_body: &ticket_contents_null_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("Notary ticketContents missing verified CDHash tickets"),
        },
        TicketFixtureCase {
            name: "negative_non_object_json_null",
            json_body: &root_null_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("::error::Apple notarization log JSON root is not an object"),
        },
        TicketFixtureCase {
            name: "negative_non_object_json_array",
            json_body: &root_array_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("::error::Apple notarization log JSON root is not an object"),
        },
        TicketFixtureCase {
            name: "negative_empty_arm64_exp_hash",
            json_body: &valid_40_json,
            arm64_arg: "",
            x64_arg: X64_CDHASH_40,
            expect_ok: false,
            expected_err: Some("Invalid local signed CDHash"),
        },
        TicketFixtureCase {
            name: "negative_empty_x64_exp_hash",
            json_body: &valid_40_json,
            arm64_arg: ARM64_CDHASH_40,
            x64_arg: "",
            expect_ok: false,
            expected_err: Some("Invalid local signed CDHash"),
        },
    ];
    for case in &ticket_cases {
        let log_path = ticket_fixtures_dir.join(format!("{}.json", case.name));
        fs::write(&log_path, case.json_body).expect("write ticketContents fixture JSON");
        let log_path_str = log_path.to_str().expect("UTF-8 fixture path");
        let out = run_with_stdin(
            "python3",
            &["-", log_path_str, case.arm64_arg, case.x64_arg],
            ticket_py.as_bytes(),
            &[],
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        if case.expect_ok {
            assert!(
                out.status.success(),
                "ticketContents verifier rejected valid fixture `{}`:\nstderr={stderr}",
                case.name
            );
        } else {
            assert!(
                !out.status.success(),
                "ticketContents verifier accepted invalid fixture `{}`",
                case.name
            );
            assert!(
                stderr.contains("::error::"),
                "ticketContents verifier `{}` must emit structured `::error::`:\n{stderr}",
                case.name
            );
            assert!(
                !stderr.contains("Traceback"),
                "ticketContents verifier `{}` must not emit a Python Traceback:\n{stderr}",
                case.name
            );
            if let Some(needle) = case.expected_err {
                assert!(
                    stderr.contains(needle),
                    "ticketContents verifier `{}` stderr missing `{needle}`:\n{stderr}",
                    case.name
                );
            }
        }
    }

    // Behavioral checks on the extracted post-sign packaging script: empty or unexpected
    // SIGNING_MODE must fail closed before inspecting any binary.
    let pkg_script_path = tmp.path().join("post_sign_package.sh");
    fs::write(&pkg_script_path, pkg_run).expect("write extracted post-sign packaging script");
    let pkg_empty_dir = tmp.path().join("pkg-empty-workdir");
    fs::create_dir_all(&pkg_empty_dir).expect("create empty workdir for post-sign script");
    for (mode_label, mode_val) in [("empty", ""), ("bogus", "bogus")] {
        let out = Command::new("/bin/bash")
            .arg(&pkg_script_path)
            .current_dir(&pkg_empty_dir)
            .env("SIGNING_MODE", mode_val)
            .env_remove("GITHUB_REF_NAME")
            .env_remove("GITHUB_SHA")
            .output()
            .expect("execute extracted post-sign packaging script");
        assert!(
            !out.status.success(),
            "post-sign packaging script with SIGNING_MODE={mode_label} must exit non-zero"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Unexpected or empty SIGNING_MODE"),
            "post-sign packaging script with SIGNING_MODE={mode_label} stderr missing guard message:\n{stderr}"
        );
    }

    // Extract the `awk` metadata validators from both `verify_codesign_metadata` (`macos_signing`)
    // and the post-sign packaging script, then verify Developer ID, ad-hoc, Hardened Runtime,
    // Timestamp, Info.plist, TeamIdentifier, Identifier, downgrade, and unknown-mode cases offline.
    let pkg_awk_start = "VERDICT=\"$(printf '%s\\n' \"${CS_INFO}\" | LC_ALL=C /usr/bin/awk -v mode=\"${SIGNING_MODE}\" '";
    let (_, after_pkg_awk_start) = pkg_run
        .split_once(pkg_awk_start)
        .expect("locate post-sign metadata awk validator in release.yml");
    let (pkg_awk_program, pkg_awk_remainder) = after_pkg_awk_start
        .split_once("')\"")
        .expect("locate end of post-sign metadata awk validator in release.yml");
    assert!(
        !pkg_awk_remainder.contains(pkg_awk_start),
        "expected a single post-sign metadata awk validator in release.yml"
    );
    assert!(
        !pkg_awk_program.trim().is_empty(),
        "extracted post-sign metadata awk validator must not be empty"
    );

    let verify_awk_start =
        "verdict=\"$(printf '%s\\n' \"${cs_info}\" | LC_ALL=C /usr/bin/awk -v mode=\"${mode}\" '";
    let (_, after_verify_awk_start) = sign_run
        .split_once(verify_awk_start)
        .expect("locate verify_codesign_metadata awk validator in macos_signing");
    let (verify_awk_program, verify_awk_remainder) = after_verify_awk_start
        .split_once("')\"")
        .expect("locate end of verify_codesign_metadata awk validator in macos_signing");
    assert!(
        !verify_awk_remainder.contains(verify_awk_start),
        "expected a single verify_codesign_metadata awk validator in macos_signing"
    );
    assert!(
        !verify_awk_program.trim().is_empty(),
        "extracted verify_codesign_metadata awk validator must not be empty"
    );

    const VALID_DEV_ID_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist entries=10
";
    const DEV_ID_TIMESTAMP_NONE_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=none
Info.plist entries=10
";
    const DEV_ID_WITH_ADHOC_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Signature=adhoc
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist entries=10
";
    const DEV_ID_MISSING_RUNTIME_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x0(none) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist entries=10
";
    const DEV_ID_SIGNED_TIME_ONLY_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Signed Time=Dec 21, 2026 at 12:00:00 PM
Info.plist entries=10
";
    const DEV_ID_PLIST_NOT_BOUND_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist=not bound
";
    const DEV_ID_PLIST_ZERO_ENTRIES_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist entries=0
";
    const DEV_ID_TEAM_NOT_SET_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=not set
Timestamp=Dec 21, 2026
Info.plist entries=10
";
    const DEV_ID_WRONG_IDENTIFIER_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.other.bin
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Timestamp=Dec 21, 2026
Info.plist entries=10
";
    const VALID_ADHOC_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=12345 flags=0x2(adhoc) hashes=380+2 location=embedded
Signature=adhoc
Info.plist entries=10
TeamIdentifier=not set
";
    const MISSING_ADHOC_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=12345 flags=0x0(none) hashes=380+2 location=embedded
Info.plist entries=10
TeamIdentifier=not set
";
    const ADHOC_PLIST_NOT_BOUND_CS_INFO: &str = "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=12345 flags=0x2(adhoc) hashes=380+2 location=embedded
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set
";

    let pkg_awk_cases: &[(&str, &str, &str, &str)] = &[
        (
            "developer_id_valid",
            "developer_id_notarized",
            VALID_DEV_ID_CS_INFO,
            "ok",
        ),
        (
            "developer_id_timestamp_none_rejected",
            "developer_id_notarized",
            DEV_ID_TIMESTAMP_NONE_CS_INFO,
            "missing_developer_id_attributes",
        ),
        (
            "developer_id_adhoc_signature_rejected",
            "developer_id_notarized",
            DEV_ID_WITH_ADHOC_CS_INFO,
            "missing_developer_id_attributes",
        ),
        (
            "developer_id_missing_runtime_rejected",
            "developer_id_notarized",
            DEV_ID_MISSING_RUNTIME_CS_INFO,
            "missing_developer_id_attributes",
        ),
        (
            "developer_id_signed_time_only_rejected",
            "developer_id_notarized",
            DEV_ID_SIGNED_TIME_ONLY_CS_INFO,
            "missing_developer_id_attributes",
        ),
        (
            "developer_id_plist_not_bound_rejected",
            "developer_id_notarized",
            DEV_ID_PLIST_NOT_BOUND_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "developer_id_plist_zero_entries_rejected",
            "developer_id_notarized",
            DEV_ID_PLIST_ZERO_ENTRIES_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "developer_id_team_not_set_rejected",
            "developer_id_notarized",
            DEV_ID_TEAM_NOT_SET_CS_INFO,
            "missing_developer_id_attributes",
        ),
        (
            "developer_id_wrong_identifier_rejected",
            "developer_id_notarized",
            DEV_ID_WRONG_IDENTIFIER_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "adhoc_valid",
            "adhoc_info_plist_bound",
            VALID_ADHOC_CS_INFO,
            "ok",
        ),
        (
            "adhoc_missing_signature_rejected",
            "adhoc_info_plist_bound",
            MISSING_ADHOC_CS_INFO,
            "expected_adhoc_signature",
        ),
        (
            "unknown_mode_empty_rejected",
            "",
            VALID_DEV_ID_CS_INFO,
            "unknown_mode",
        ),
        (
            "unknown_mode_other_rejected",
            "other",
            VALID_DEV_ID_CS_INFO,
            "unknown_mode",
        ),
    ];
    for (case_name, mode, fixture, expected_verdict) in pkg_awk_cases {
        let mode_var = format!("mode={mode}");
        let out = run_with_stdin(
            "awk",
            &["-v", &mode_var, pkg_awk_program],
            fixture.as_bytes(),
            &[("LC_ALL", "C")],
        );
        assert!(
            out.status.success(),
            "post-sign awk failed for `{case_name}`:\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let actual = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(
            actual, *expected_verdict,
            "post-sign awk verdict mismatch for `{case_name}` (mode=`{mode}`): expected `{expected_verdict}`, got `{actual}`"
        );
    }

    let verify_awk_cases: &[(&str, &str, &str, &str)] = &[
        (
            "verify_developer_id_valid",
            "developer_id",
            VALID_DEV_ID_CS_INFO,
            "ok",
        ),
        (
            "verify_developer_id_timestamp_none_rejected",
            "developer_id",
            DEV_ID_TIMESTAMP_NONE_CS_INFO,
            "invalid_developer_id_metadata",
        ),
        (
            "verify_developer_id_missing_runtime_rejected",
            "developer_id",
            DEV_ID_MISSING_RUNTIME_CS_INFO,
            "invalid_developer_id_metadata",
        ),
        (
            "verify_developer_id_adhoc_signature_rejected",
            "developer_id",
            DEV_ID_WITH_ADHOC_CS_INFO,
            "invalid_developer_id_metadata",
        ),
        (
            "verify_developer_id_signed_time_only_rejected",
            "developer_id",
            DEV_ID_SIGNED_TIME_ONLY_CS_INFO,
            "invalid_developer_id_metadata",
        ),
        (
            "verify_developer_id_team_not_set_rejected",
            "developer_id",
            DEV_ID_TEAM_NOT_SET_CS_INFO,
            "invalid_developer_id_metadata",
        ),
        (
            "verify_developer_id_plist_not_bound_rejected",
            "developer_id",
            DEV_ID_PLIST_NOT_BOUND_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "verify_developer_id_plist_zero_entries_rejected",
            "developer_id",
            DEV_ID_PLIST_ZERO_ENTRIES_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "verify_developer_id_wrong_identifier_rejected",
            "developer_id",
            DEV_ID_WRONG_IDENTIFIER_CS_INFO,
            "missing_identity_or_plist",
        ),
        ("verify_adhoc_valid", "adhoc", VALID_ADHOC_CS_INFO, "ok"),
        (
            "verify_adhoc_missing_signature_rejected",
            "adhoc",
            MISSING_ADHOC_CS_INFO,
            "expected_adhoc_signature",
        ),
        (
            "verify_adhoc_plist_not_bound_rejected",
            "adhoc",
            ADHOC_PLIST_NOT_BOUND_CS_INFO,
            "missing_identity_or_plist",
        ),
        (
            "verify_unknown_mode_empty_rejected",
            "",
            VALID_DEV_ID_CS_INFO,
            "unknown_mode",
        ),
        (
            "verify_unknown_mode_other_rejected",
            "other",
            VALID_DEV_ID_CS_INFO,
            "unknown_mode",
        ),
    ];
    for (case_name, mode, fixture, expected_verdict) in verify_awk_cases {
        let mode_var = format!("mode={mode}");
        let out = run_with_stdin(
            "awk",
            &["-v", &mode_var, verify_awk_program],
            fixture.as_bytes(),
            &[("LC_ALL", "C")],
        );
        assert!(
            out.status.success(),
            "verify_codesign_metadata awk failed for `{case_name}`:\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let actual = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(
            actual, *expected_verdict,
            "verify_codesign_metadata awk verdict mismatch for `{case_name}` (mode=`{mode}`): expected `{expected_verdict}`, got `{actual}`"
        );
    }

    // macOS live execution: zero secrets + unset require flag executes real ad-hoc Info.plist pre-binding.
    #[cfg(target_os = "macos")]
    {
        let real_bin = PathBuf::from(env!("CARGO_BIN_EXE_cortex"));
        assert!(
            real_bin.is_file(),
            "expected compiled cortex binary at {}",
            real_bin.display()
        );
        let case_d_dir = tmp.path().join("adhoc-live");
        for target in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
            let dest_dir = case_d_dir.join("target").join(target).join("dist");
            fs::create_dir_all(&dest_dir).expect("create staged dist dir");
            let dest_bin = dest_dir.join("cortex");
            fs::copy(&real_bin, &dest_bin).expect("stage real cortex binary");
            fs::set_permissions(&dest_bin, fs::Permissions::from_mode(0o755))
                .expect("chmod staged cortex binary");
        }

        let (out_d, gh_out_d, gh_summary_d, runner_temp_d) =
            run_macos_signing_script(&script_path, &case_d_dir, &[]);
        assert!(
            out_d.status.success(),
            "ad-hoc Info.plist pre-binding failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out_d.stdout),
            String::from_utf8_lossy(&out_d.stderr)
        );
        assert_no_signing_temp_dirs(&runner_temp_d, "adhoc-live");

        let gh_output_text = fs::read_to_string(&gh_out_d).expect("read ad-hoc GITHUB_OUTPUT");
        assert!(
            gh_output_text
                .lines()
                .any(|line| line == "signing_mode=adhoc_info_plist_bound"),
            "ad-hoc GITHUB_OUTPUT missing `signing_mode=adhoc_info_plist_bound`:\n{gh_output_text}"
        );

        let gh_summary_text =
            fs::read_to_string(&gh_summary_d).expect("read ad-hoc GITHUB_STEP_SUMMARY");
        assert!(
            gh_summary_text.contains("Ad-hoc"),
            "ad-hoc GITHUB_STEP_SUMMARY missing `Ad-hoc` notice:\n{gh_summary_text}"
        );

        for target in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
            let staged_bin = case_d_dir
                .join("target")
                .join(target)
                .join("dist")
                .join("cortex");
            let strict = Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict"])
                .arg(&staged_bin)
                .output()
                .expect("run codesign --verify --strict on staged binary");
            assert!(
                strict.status.success(),
                "staged `{target}` binary failed codesign --verify --strict:\nstderr={}",
                String::from_utf8_lossy(&strict.stderr)
            );

            let inspect = Command::new("/usr/bin/codesign")
                .args(["-dvvv"])
                .arg(&staged_bin)
                .output()
                .expect("run codesign -dvvv on staged binary");
            assert!(
                inspect.status.success(),
                "staged `{target}` binary failed codesign -dvvv"
            );
            let cs_stderr = String::from_utf8_lossy(&inspect.stderr);
            assert!(
                cs_stderr.contains("Identifier=com.cortex.serve"),
                "staged `{target}` binary missing Identifier=com.cortex.serve:\n{cs_stderr}"
            );
            assert!(
                cs_stderr.contains("Info.plist entries="),
                "staged `{target}` binary missing bound Info.plist entries:\n{cs_stderr}"
            );
            assert!(
                !cs_stderr.contains("Info.plist=not bound"),
                "staged `{target}` binary still has unbound Info.plist:\n{cs_stderr}"
            );
        }
    }
}

#[test]
fn install_sh_preserves_developer_id_signed_binaries_and_never_downgrades() {
    let install_sh = fs::read_to_string(install_script_path()).expect("read scripts/install.sh");
    let start_marker = "SHOULD_BIND=\"$(printf '%s\\n' \"$CS_INFO\" | LC_ALL=C awk '";
    let (_, after_start) = install_sh
        .split_once(start_marker)
        .expect("locate SHOULD_BIND awk program in scripts/install.sh");
    let (awk_program, remainder) = after_start
        .split_once("')\"")
        .expect("locate end of SHOULD_BIND awk program in scripts/install.sh");
    assert!(
        !remainder.contains(start_marker),
        "expected a single SHOULD_BIND awk guard in scripts/install.sh"
    );
    assert!(
        !awk_program.trim().is_empty(),
        "extracted SHOULD_BIND awk program must not be empty"
    );

    let cases: &[(&str, &str, &str)] = &[
        (
            "developer_id_signed_and_bound",
            "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Hash type=sha256 size=32
Signature size=9024
Authority=Developer ID Application: Example Corp (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Apr 10, 2026 at 12:00:00 PM
Info.plist entries=10
TeamIdentifier=ABCDE12345
Runtime Version=15.0.0
Sealed Resources=none
",
            "0",
        ),
        (
            "developer_id_signed_with_unbound_plist_never_downgraded",
            "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=12345 flags=0x10000(runtime) hashes=380+2 location=embedded
Authority=Developer ID Application: Example Corp (ABCDE12345)
TeamIdentifier=ABCDE12345
Info.plist=not bound
",
            "0",
        ),
        (
            "non_empty_team_identifier_alone_never_downgraded",
            "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Signature=adhoc
TeamIdentifier=ABCDE12345
Info.plist=not bound
",
            "0",
        ),
        (
            "already_bound_adhoc_preserved",
            "\
Executable=/tmp/cortex
Identifier=com.cortex.serve
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=12345 flags=0x2(adhoc) hashes=380+2 location=embedded
Signature=adhoc
Info.plist entries=10
TeamIdentifier=not set
Sealed Resources=none
",
            "0",
        ),
        (
            "linker_adhoc_unbound_requires_binding",
            "\
Executable=/tmp/cortex
Identifier=cortex-55554944abcd1234
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=12345 flags=0x20002(adhoc,linker-signed) hashes=380+2 location=embedded
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set
Sealed Resources=none
",
            "1",
        ),
        (
            "completely_unsigned_requires_binding",
            "/tmp/cortex: code object is not signed at all\n",
            "1",
        ),
        ("empty_output_fails_safe", "", "0"),
        (
            "unrecognized_output_fails_safe",
            "codesign: unrecognized metadata format\nInfo.plist=not bound\n",
            "0",
        ),
    ];

    for (name, fixture, expected) in cases {
        let out = run_with_stdin(
            "awk",
            &[awk_program],
            fixture.as_bytes(),
            &[("LC_ALL", "C")],
        );
        assert!(
            out.status.success(),
            "awk failed for fixture `{name}`: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let actual = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(
            actual, *expected,
            "SHOULD_BIND mismatch for fixture `{name}`: expected `{expected}`, got `{actual}`"
        );
    }
}
