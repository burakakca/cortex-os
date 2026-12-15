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
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
