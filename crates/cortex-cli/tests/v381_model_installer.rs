//! `v3.8.1` (`ADR-0007`) pinned model installer integration tests:
//! - `file://` and air-gapped `--from-dir` installs for `darwin-arm64`, `linux-gnu-x86_64`
//!   (synthetic `.tgz` with sibling symlink + regular `.so`, AND raw `.so`), `linux-gnu-arm64`,
//!   and `linux-musl-x86_64`.
//! - `0700`/`0600` perms, canonical `sha256.manifest`, model-scoped `toolchains.lock.json`,
//!   and strict immutability of global `$CORTEX_HOME/toolchains.lock.json`.
//! - Fail-closed `EXIT 74` on placeholders and 1-byte corruption across weights, tokenizer, `.tgz`, `.so`.
//! - Tamper/boundary `EXIT 78` on symlink dir/file, subagent `CORTEX_ORIGIN_TRACE_ID`, non-TTY
//!   custom `--lockfile` model install, invalid `<model_id>` traversal, and symlinked `extract_member`.
//! - Atomic rollback (`AX-001`) and `StatelessZeroDb` guard (`heavy_inits == 0`).

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use clap::Parser;
use cortex_cli::cli::Cli;
use cortex_cli::exit_codes::{
    CLI_USAGE_ERROR, CORTEX_ERR_CHECKSUM_MISMATCH, POLICY_TAMPER_DETECTED,
};
use cortex_cli::model_install::{
    ModelInstallOptions, ModelLockSource, install_model_artifacts,
};
use cortex_cli::runtime_init::{CommandInitPolicy, SubcommandLazyResource};
use cortex_cli::toolchain::sha256_hex;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cx-v381-mi-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp root");
    dir
}

fn build_synthetic_ort_tgz(
    work_dir: &Path,
    pkg_dir: &str,
    so_ver_name: &str,
    so_bytes: &[u8],
    tgz_path: &Path,
) -> String {
    let lib_dir = work_dir.join(pkg_dir).join("lib");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::write(lib_dir.join(so_ver_name), so_bytes).unwrap();
    // Upstream Microsoft ORT tarballs include a sibling symlink `libonnxruntime.so -> libonnxruntime.so.<ver>`.
    symlink(so_ver_name, lib_dir.join("libonnxruntime.so")).unwrap();
    let st = Command::new("tar")
        .args(["-czf"])
        .arg(tgz_path)
        .arg("-C")
        .arg(work_dir)
        .arg(pkg_dir)
        .status()
        .expect("create synthetic ORT tgz");
    assert!(st.success(), "tar -czf must succeed");
    let tgz_bytes = fs::read(tgz_path).unwrap();
    sha256_hex(&tgz_bytes)
}

fn assert_dir_0700(path: &Path) {
    let meta = fs::symlink_metadata(path).expect("lstat dir");
    assert!(meta.file_type().is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700, "{}", path.display());
}

fn assert_file_0600(path: &Path) {
    let meta = fs::symlink_metadata(path).expect("lstat file");
    assert!(meta.file_type().is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{}", path.display());
}

#[test]
fn darwin_linux_gnu_tgz_and_raw_so_and_musl_file_and_from_dir_installs() {
    let root = fresh_temp_dir("triple-target");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();

    let safetensors = b"MOCK_SAFETENSORS_E5_SMALL_V1";
    let qint8 = b"MOCK_ORT_QINT8_ONNX_V1";
    let unfused = b"MOCK_TRACT_UNFUSED_QINT8_ONNX_V1";
    let sp_model = b"MOCK_SENTENCEPIECE_BPE_MODEL_V1";
    let ort_x64_so = b"\x7fELF_MOCK_ORT_X86_64_1_31_0";
    let ort_arm_so = b"\x7fELF_MOCK_ORT_AARCH64_1_31_0";

    fs::write(src.join("model.safetensors"), safetensors).unwrap();
    fs::write(src.join("model_qint8.onnx"), qint8).unwrap();
    fs::write(src.join("model_unfused_qint8.onnx"), unfused).unwrap();
    fs::write(src.join("sentencepiece.bpe.model"), sp_model).unwrap();
    fs::write(src.join("raw-ort-x64.so"), ort_x64_so).unwrap();

    let ort_x64_tgz = src.join("onnxruntime-linux-x64-1.31.0.tgz");
    let ort_x64_tgz_sha = build_synthetic_ort_tgz(
        &root.join("tar-x64"),
        "onnxruntime-linux-x64-1.31.0",
        "libonnxruntime.so.1.31.0",
        ort_x64_so,
        &ort_x64_tgz,
    );
    let ort_arm_tgz = src.join("onnxruntime-linux-aarch64-1.31.0.tgz");
    let ort_arm_tgz_sha = build_synthetic_ort_tgz(
        &root.join("tar-arm64"),
        "onnxruntime-linux-aarch64-1.31.0",
        "libonnxruntime.so.1.31.0",
        ort_arm_so,
        &ort_arm_tgz,
    );

    let lock_path = root.join("custom.lock.json");
    fs::write(
        &lock_path,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": format!("file://{}", src.join("model.safetensors").display()),
                            "sha256": sha256_hex(safetensors),
                            "max_bytes": 536870912
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(sp_model),
                            "max_bytes": 16777216
                        },
                        "model_qint8.onnx": {
                            "url": format!("file://{}", src.join("model_qint8.onnx").display()),
                            "sha256": sha256_hex(qint8),
                            "max_bytes": 536870912
                        },
                        "model_unfused_qint8.onnx": {
                            "url": format!("file://{}", src.join("model_unfused_qint8.onnx").display()),
                            "sha256": sha256_hex(unfused),
                            "max_bytes": 536870912
                        },
                        "libonnxruntime.so:linux-gnu-x86_64": {
                            "url": format!("file://{}", ort_x64_tgz.display()),
                            "archive_sha256": ort_x64_tgz_sha,
                            "extract_member": "onnxruntime-linux-x64-1.31.0/lib/libonnxruntime.so.1.31.0",
                            "sha256": sha256_hex(ort_x64_so),
                            "max_bytes": 134217728
                        },
                        "libonnxruntime.so:linux-gnu-arm64": {
                            "url": format!("file://{}", ort_arm_tgz.display()),
                            "archive_sha256": ort_arm_tgz_sha,
                            "extract_member": "onnxruntime-linux-aarch64-1.31.0/lib/libonnxruntime.so.1.31.0",
                            "sha256": sha256_hex(ort_arm_so),
                            "max_bytes": 134217728
                        }
                    }
                },
                "nli-cross-encoder-v1": {
                    "version": "0.1.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": format!("file://{}", src.join("model.safetensors").display()),
                            "sha256": sha256_hex(safetensors)
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(sp_model)
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. darwin-arm64 via file:// with a pre-existing sentinel global `$CORTEX_HOME/toolchains.lock.json`
    //    proving global lockfile is NEVER overwritten!
    let ch_darwin = root.join("ch-darwin");
    fs::create_dir_all(&ch_darwin).unwrap();
    let global_lock = ch_darwin.join("toolchains.lock.json");
    let global_sentinel = b"{\"sentinel\":\"MUST_NEVER_BE_OVERWRITTEN\"}\n";
    fs::write(&global_lock, global_sentinel).unwrap();

    let rec_darwin = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_path.clone()),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(ch_darwin.clone()),
        dest_root_override: None,
    })
    .expect("darwin-arm64 file:// install");
    assert_dir_0700(&ch_darwin);
    assert_dir_0700(&ch_darwin.join("models"));
    assert_dir_0700(&rec_darwin.installed_dir);
    assert_file_0600(&rec_darwin.installed_dir.join("model.safetensors"));
    assert_file_0600(&rec_darwin.installed_dir.join("sentencepiece.bpe.model"));
    assert_file_0600(&rec_darwin.manifest_path);
    assert_file_0600(&rec_darwin.lockfile_path);
    assert_eq!(fs::read(&global_lock).unwrap(), global_sentinel);

    let expected_manifest = format!(
        "{}  model.safetensors\n{}  sentencepiece.bpe.model\n",
        sha256_hex(safetensors),
        sha256_hex(sp_model)
    );
    assert_eq!(fs::read_to_string(&rec_darwin.manifest_path).unwrap(), expected_manifest);

    let scoped_json: Value =
        serde_json::from_str(&fs::read_to_string(&rec_darwin.lockfile_path).unwrap()).unwrap();
    assert_eq!(scoped_json["schema_version"], "3.8.0");
    assert!(scoped_json.get("tools").is_none());
    let models_obj = scoped_json["models"].as_object().unwrap();
    assert_eq!(models_obj.len(), 1);
    assert!(models_obj.contains_key("multilingual-e5-small"));

    // 2. linux-gnu-x86_64 via file:// (.tgz with sibling symlink safely ignored + regular .so extracted!)
    let ch_gnu_tgz = root.join("ch-gnu-tgz");
    let rec_gnu = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_path.clone()),
        platform_override: Some("linux-gnu-x86_64".to_string()),
        from_dir: None,
        cortex_home_override: Some(ch_gnu_tgz.clone()),
        dest_root_override: None,
    })
    .expect("linux-gnu-x86_64 tgz install");
    assert!(!ch_gnu_tgz.join("toolchains.lock.json").exists());
    assert_file_0600(&rec_gnu.installed_dir.join("model_qint8.onnx"));
    assert_file_0600(&rec_gnu.installed_dir.join("sentencepiece.bpe.model"));
    assert_file_0600(&rec_gnu.installed_dir.join("libonnxruntime.so"));
    assert_eq!(fs::read(rec_gnu.installed_dir.join("libonnxruntime.so")).unwrap(), ort_x64_so);
    let gnu_manifest = fs::read_to_string(&rec_gnu.manifest_path).unwrap();
    assert_eq!(
        gnu_manifest,
        format!(
            "{}  libonnxruntime.so\n{}  model_qint8.onnx\n{}  sentencepiece.bpe.model\n",
            sha256_hex(ort_x64_so),
            sha256_hex(qint8),
            sha256_hex(sp_model)
        )
    );

    // 2b. linux-gnu-arm64 via --from-dir containing the .tgz archive basename
    let ch_gnu_arm = root.join("ch-gnu-arm");
    let rec_arm = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_path.clone()),
        platform_override: Some("linux-gnu-arm64".to_string()),
        from_dir: Some(src.clone()),
        cortex_home_override: Some(ch_gnu_arm.clone()),
        dest_root_override: None,
    })
    .expect("linux-gnu-arm64 --from-dir (.tgz) install");
    assert_eq!(fs::read(rec_arm.installed_dir.join("libonnxruntime.so")).unwrap(), ort_arm_so);

    // 2c. linux-gnu-x86_64 via --from-dir containing plain `libonnxruntime.so`
    let plain_from_dir = root.join("plain-from-dir");
    fs::create_dir_all(&plain_from_dir).unwrap();
    fs::write(plain_from_dir.join("model_qint8.onnx"), qint8).unwrap();
    fs::write(plain_from_dir.join("sentencepiece.bpe.model"), sp_model).unwrap();
    fs::write(plain_from_dir.join("libonnxruntime.so"), ort_x64_so).unwrap();
    let ch_gnu_plain = root.join("ch-gnu-plain");
    let rec_plain = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_path.clone()),
        platform_override: Some("linux-gnu-x86_64".to_string()),
        from_dir: Some(plain_from_dir),
        cortex_home_override: Some(ch_gnu_plain),
        dest_root_override: None,
    })
    .expect("linux-gnu-x86_64 --from-dir (plain .so) install");
    assert_eq!(fs::read(rec_plain.installed_dir.join("libonnxruntime.so")).unwrap(), ort_x64_so);

    // 2d. linux-gnu-x86_64 direct raw `.so` pin (`archive_sha256: None, extract_member: None`)
    let raw_so_lock = root.join("raw-so.lock.json");
    fs::write(
        &raw_so_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model_qint8.onnx": {
                            "url": format!("file://{}", src.join("model_qint8.onnx").display()),
                            "sha256": sha256_hex(qint8)
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(sp_model)
                        },
                        "libonnxruntime.so:linux-gnu-x86_64": {
                            "url": format!("file://{}", src.join("raw-ort-x64.so").display()),
                            "sha256": sha256_hex(ort_x64_so)
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let ch_raw_so = root.join("ch-raw-so");
    let rec_raw = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(raw_so_lock),
        platform_override: Some("linux-gnu-x86_64".to_string()),
        from_dir: None,
        cortex_home_override: Some(ch_raw_so),
        dest_root_override: None,
    })
    .expect("linux-gnu-x86_64 direct raw .so install");
    assert_file_0600(&rec_raw.installed_dir.join("libonnxruntime.so"));
    assert_eq!(fs::read(rec_raw.installed_dir.join("libonnxruntime.so")).unwrap(), ort_x64_so);

    // 3. linux-musl-x86_64 via --from-dir (no ORT dylib required)
    let ch_musl = root.join("ch-musl");
    let rec_musl = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_path.clone()),
        platform_override: Some("linux-musl-x86_64".to_string()),
        from_dir: Some(src.clone()),
        cortex_home_override: Some(ch_musl.clone()),
        dest_root_override: None,
    })
    .expect("linux-musl-x86_64 --from-dir install");
    assert_file_0600(&rec_musl.installed_dir.join("model_unfused_qint8.onnx"));
    assert_file_0600(&rec_musl.installed_dir.join("sentencepiece.bpe.model"));
    assert!(!rec_musl.installed_dir.join("libonnxruntime.so").exists());
    assert!(!ch_musl.join("toolchains.lock.json").exists());

    // 4. Generic `<model_id>` (`nli-cross-encoder-v1`) installs to `$CORTEX_HOME/models/nli-cross-encoder-v1/`
    let rec_generic = install_model_artifacts(&ModelInstallOptions {
        model_id: "nli-cross-encoder-v1".to_string(),
        lock_source: ModelLockSource::File(lock_path),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: Some(src),
        cortex_home_override: Some(ch_darwin.clone()),
        dest_root_override: None,
    })
    .expect("generic model_id install");
    assert_eq!(rec_generic.installed_dir, ch_darwin.join("models/nli-cross-encoder-v1"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fail_closed_exit_74_on_placeholders_partial_archive_pin_and_1byte_corruption() {
    let root = fresh_temp_dir("exit74");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();

    let weights = b"VALID_WEIGHTS_BYTES";
    let tok = b"VALID_TOKENIZER_BYTES";
    let so = b"VALID_ORT_SO_BYTES";
    fs::write(src.join("model.safetensors"), weights).unwrap();
    fs::write(src.join("model_qint8.onnx"), weights).unwrap();
    fs::write(src.join("sentencepiece.bpe.model"), tok).unwrap();

    let tgz = src.join("ort.tgz");
    let tgz_sha = build_synthetic_ort_tgz(&root.join("tar-src"), "ort", "libonnxruntime.so.1.31.0", so, &tgz);

    // 1. Placeholder `REPLACE_WITH_SHA256_*` -> EXIT 74
    let placeholder_lock = root.join("placeholder.lock.json");
    fs::write(
        &placeholder_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": format!("file://{}", src.join("model.safetensors").display()),
                            "sha256": "REPLACE_WITH_SHA256_SAFETENSORS"
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(tok)
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let err = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(placeholder_lock),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(root.join("ch-ph")),
        dest_root_override: None,
    })
    .expect_err("placeholder must fail closed");
    assert_eq!(err.exit_code().code(), CORTEX_ERR_CHECKSUM_MISMATCH);

    // 2. Partial archive pin (`archive_sha256` without `extract_member`) -> EXIT 74
    let partial_pin_lock = root.join("partial.lock.json");
    fs::write(
        &partial_pin_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model_qint8.onnx": {
                            "url": format!("file://{}", src.join("model_qint8.onnx").display()),
                            "sha256": sha256_hex(weights)
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(tok)
                        },
                        "libonnxruntime.so:linux-gnu-x86_64": {
                            "url": format!("file://{}", tgz.display()),
                            "archive_sha256": tgz_sha,
                            "sha256": sha256_hex(so)
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let err = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(partial_pin_lock),
        platform_override: Some("linux-gnu-x86_64".to_string()),
        from_dir: None,
        cortex_home_override: Some(root.join("ch-partial")),
        dest_root_override: None,
    })
    .expect_err("incomplete archive pin must fail closed");
    assert_eq!(err.exit_code().code(), CORTEX_ERR_CHECKSUM_MISMATCH);

    // 3. 1-byte corrupted weights, tokenizer, .tgz, and extracted .so -> all EXIT 74
    let mut bad_weights = weights.to_vec();
    bad_weights[0] ^= 0x01;
    let bad_w_path = src.join("bad_weights.safetensors");
    fs::write(&bad_w_path, &bad_weights).unwrap();

    let mut bad_tok = tok.to_vec();
    bad_tok[0] ^= 0x01;
    let bad_t_path = src.join("bad_tok.model");
    fs::write(&bad_t_path, &bad_tok).unwrap();

    let mut bad_tgz_bytes = fs::read(&tgz).unwrap();
    let last = bad_tgz_bytes.len() - 1;
    bad_tgz_bytes[last] ^= 0x01;
    let bad_tgz_path = src.join("bad.tgz");
    fs::write(&bad_tgz_path, &bad_tgz_bytes).unwrap();

    let mut bad_so = so.to_vec();
    bad_so[0] ^= 0x01;
    let valid_tgz_bad_so = src.join("valid_tgz_bad_so.tgz");
    let valid_tgz_bad_so_sha = build_synthetic_ort_tgz(
        &root.join("tar-bad-so"),
        "ort",
        "libonnxruntime.so.1.31.0",
        &bad_so,
        &valid_tgz_bad_so,
    );

    let cases = [
        (
            "darwin-arm64",
            json!({
                "model.safetensors": { "url": format!("file://{}", bad_w_path.display()), "sha256": sha256_hex(weights) },
                "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) }
            }),
        ),
        (
            "darwin-arm64",
            json!({
                "model.safetensors": { "url": format!("file://{}", src.join("model.safetensors").display()), "sha256": sha256_hex(weights) },
                "sentencepiece.bpe.model": { "url": format!("file://{}", bad_t_path.display()), "sha256": sha256_hex(tok) }
            }),
        ),
        (
            "linux-gnu-x86_64",
            json!({
                "model_qint8.onnx": { "url": format!("file://{}", src.join("model_qint8.onnx").display()), "sha256": sha256_hex(weights) },
                "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) },
                "libonnxruntime.so:linux-gnu-x86_64": {
                    "url": format!("file://{}", bad_tgz_path.display()),
                    "archive_sha256": tgz_sha,
                    "extract_member": "ort/lib/libonnxruntime.so.1.31.0",
                    "sha256": sha256_hex(so)
                }
            }),
        ),
        (
            "linux-gnu-x86_64",
            json!({
                "model_qint8.onnx": { "url": format!("file://{}", src.join("model_qint8.onnx").display()), "sha256": sha256_hex(weights) },
                "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) },
                "libonnxruntime.so:linux-gnu-x86_64": {
                    "url": format!("file://{}", valid_tgz_bad_so.display()),
                    "archive_sha256": valid_tgz_bad_so_sha,
                    "extract_member": "ort/lib/libonnxruntime.so.1.31.0",
                    "sha256": sha256_hex(so)
                }
            }),
        ),
    ];

    for (idx, (plat, artifacts)) in cases.into_iter().enumerate() {
        let lp = root.join(format!("corrupt-{idx}.lock.json"));
        fs::write(
            &lp,
            json!({
                "schema_version": "3.8.0",
                "models": { "multilingual-e5-small": { "version": "1.0.0", "artifacts": artifacts } }
            })
            .to_string(),
        )
        .unwrap();
        let err = install_model_artifacts(&ModelInstallOptions {
            model_id: "multilingual-e5-small".to_string(),
            lock_source: ModelLockSource::File(lp),
            platform_override: Some(plat.to_string()),
            from_dir: None,
            cortex_home_override: Some(root.join(format!("ch-c-{idx}"))),
            dest_root_override: None,
        })
        .expect_err("corrupted artifact must fail closed");
        assert_eq!(err.exit_code().code(), CORTEX_ERR_CHECKSUM_MISMATCH, "case {idx}");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tamper_and_boundary_exit_78_symlinks_subagent_non_tty_and_invalid_model_id() {
    let root = fresh_temp_dir("exit78");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    let weights = b"WEIGHTS_78";
    let tok = b"TOK_78";
    fs::write(src.join("model.safetensors"), weights).unwrap();
    fs::write(src.join("sentencepiece.bpe.model"), tok).unwrap();

    // 1. Symlinked file in file:// -> EXIT 78
    let sym_w = src.join("sym_model.safetensors");
    symlink(src.join("model.safetensors"), &sym_w).unwrap();
    let sym_lock = root.join("sym.lock.json");
    fs::write(
        &sym_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": { "url": format!("file://{}", sym_w.display()), "sha256": sha256_hex(weights) },
                        "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let err_sym_file = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(sym_lock),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(root.join("ch-sym-file")),
        dest_root_override: None,
    })
    .expect_err("symlinked file:// must fail EXIT 78");
    assert_eq!(err_sym_file.exit_code().code(), POLICY_TAMPER_DETECTED);

    // 2. Symlinked --from-dir AND symlinked `$CORTEX_HOME/models` -> EXIT 78
    let good_lock = root.join("good.lock.json");
    fs::write(
        &good_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": { "url": format!("file://{}", src.join("model.safetensors").display()), "sha256": sha256_hex(weights) },
                        "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let sym_from_dir = root.join("sym-from-dir");
    symlink(&src, &sym_from_dir).unwrap();
    let err_sym_dir = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(good_lock.clone()),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: Some(sym_from_dir),
        cortex_home_override: Some(root.join("ch-sym-from")),
        dest_root_override: None,
    })
    .expect_err("symlinked --from-dir must fail EXIT 78");
    assert_eq!(err_sym_dir.exit_code().code(), POLICY_TAMPER_DETECTED);

    let ch_sym_models = root.join("ch-sym-models");
    fs::create_dir_all(&ch_sym_models).unwrap();
    let real_models = root.join("real-models");
    fs::create_dir_all(&real_models).unwrap();
    symlink(&real_models, ch_sym_models.join("models")).unwrap();
    let err_sym_dest = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(good_lock.clone()),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: Some(src.clone()),
        cortex_home_override: Some(ch_sym_models),
        dest_root_override: None,
    })
    .expect_err("symlinked models dir must fail EXIT 78");
    assert_eq!(err_sym_dest.exit_code().code(), POLICY_TAMPER_DETECTED);

    // 3. Symlinked extract_member inside .tgz -> EXIT 78
    let evil_tar_src = root.join("evil-tar-src");
    let evil_tgz = src.join("evil-ort.tgz");
    let evil_tgz_sha = build_synthetic_ort_tgz(
        &evil_tar_src,
        "ort",
        "libonnxruntime.so.1.31.0",
        b"SO_DATA",
        &evil_tgz,
    );
    let evil_tgz_lock = root.join("evil-tgz.lock.json");
    fs::write(
        &evil_tgz_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model_qint8.onnx": { "url": format!("file://{}", src.join("model.safetensors").display()), "sha256": sha256_hex(weights) },
                        "sentencepiece.bpe.model": { "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(tok) },
                        "libonnxruntime.so:linux-gnu-x86_64": {
                            "url": format!("file://{}", evil_tgz.display()),
                            "archive_sha256": evil_tgz_sha,
                            "extract_member": "ort/lib/libonnxruntime.so",
                            "sha256": sha256_hex(b"SO_DATA")
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let err_sym_member = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(evil_tgz_lock),
        platform_override: Some("linux-gnu-x86_64".to_string()),
        from_dir: None,
        cortex_home_override: Some(root.join("ch-sym-member")),
        dest_root_override: None,
    })
    .expect_err("extract_member pointing to symlink inside .tgz must fail EXIT 78");
    assert_eq!(err_sym_member.exit_code().code(), POLICY_TAMPER_DETECTED);

    // 4. Invalid `<model_id>` traversal via API & CLI -> EXIT 78
    for bad_id in ["../escape", ".hidden", "a/b", "a\\b"] {
        let api_err = install_model_artifacts(&ModelInstallOptions {
            model_id: bad_id.to_string(),
            lock_source: ModelLockSource::File(good_lock.clone()),
            platform_override: Some("darwin-arm64".to_string()),
            from_dir: None,
            cortex_home_override: Some(root.join("ch-bad-id")),
            dest_root_override: None,
        })
        .expect_err(bad_id);
        assert_eq!(api_err.exit_code().code(), POLICY_TAMPER_DETECTED);

        let cli_out = Command::new(cortex_bin())
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .args(["toolchain", "install", bad_id, "--lockfile"])
            .arg(&good_lock)
            .output()
            .expect("spawn cortex");
        let stderr = String::from_utf8_lossy(&cli_out.stderr);
        assert_eq!(
            cli_out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "bad_id={bad_id}, stderr={stderr}"
        );
        assert!(stderr.contains("unsafe model identifier"), "bad_id={bad_id}, stderr={stderr}");
    }

    // 5. Subagent `CORTEX_ORIGIN_TRACE_ID` CLI invocation -> EXIT 78
    let subagent_out = Command::new(cortex_bin())
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-v381-trace")
        .args(["toolchain", "install", "multilingual-e5-small"])
        .output()
        .expect("spawn subagent cortex");
    let sub_err = String::from_utf8_lossy(&subagent_out.stderr);
    assert_eq!(subagent_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    assert!(sub_err.contains("SelfCorroborationForbidden"), "stderr={sub_err}");

    // 6. Non-TTY custom `--lockfile` model install -> EXIT 78 (headless without `/dev/tty`)
    let mut headless_cmd = Command::new(cortex_bin());
    headless_cmd
        .env("CORTEX_HOME", root.join("ch-headless"))
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .args(["toolchain", "install", "multilingual-e5-small", "--lockfile"])
        .arg(&good_lock)
        .args(["--from-dir"])
        .arg(&src);
    let headless_out = pty_helper::run_headless_no_tty(&mut headless_cmd);
    let headless_err = String::from_utf8_lossy(&headless_out.stderr);
    assert_eq!(
        headless_out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "non-TTY custom --lockfile model install must exit 78, stderr={headless_err}"
    );
    assert!(
        headless_err.contains("/dev/tty") || headless_err.contains("SelfCorroborationForbidden"),
        "expected /dev/tty or quarantine rejection, got: {headless_err}"
    );
    assert!(!root.join("ch-headless/models/multilingual-e5-small").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn atomic_rollback_preserves_prior_healthy_install_and_cleans_stage_dirs() {
    let root = fresh_temp_dir("rollback");
    let ch = root.join("ch");
    let src_v1 = root.join("src-v1");
    let src_v2 = root.join("src-v2");
    fs::create_dir_all(&src_v1).unwrap();
    fs::create_dir_all(&src_v2).unwrap();

    let w1 = b"HEALTHY_V1_WEIGHTS";
    let t1 = b"HEALTHY_V1_TOKENIZER";
    fs::write(src_v1.join("model.safetensors"), w1).unwrap();
    fs::write(src_v1.join("sentencepiece.bpe.model"), t1).unwrap();

    let lock_v1 = root.join("v1.lock.json");
    fs::write(
        &lock_v1,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": { "url": format!("file://{}", src_v1.join("model.safetensors").display()), "sha256": sha256_hex(w1) },
                        "sentencepiece.bpe.model": { "url": format!("file://{}", src_v1.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(t1) }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let rec1 = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_v1),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(ch.clone()),
        dest_root_override: None,
    })
    .expect("v1 install");

    // Attempt v2 upgrade where 1st artifact matches and 2nd artifact fails SHA-256 -> EXIT 74.
    let w2 = b"NEW_V2_WEIGHTS";
    let t2_corrupt = b"CORRUPT_V2_TOKENIZER";
    fs::write(src_v2.join("model.safetensors"), w2).unwrap();
    fs::write(src_v2.join("sentencepiece.bpe.model"), t2_corrupt).unwrap();
    let lock_v2 = root.join("v2.lock.json");
    fs::write(
        &lock_v2,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "2.0.0",
                    "artifacts": {
                        "model.safetensors": { "url": format!("file://{}", src_v2.join("model.safetensors").display()), "sha256": sha256_hex(w2) },
                        "sentencepiece.bpe.model": { "url": format!("file://{}", src_v2.join("sentencepiece.bpe.model").display()), "sha256": sha256_hex(b"EXPECTED_DIFFERENT_V2_TOK") }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let err_v2 = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(lock_v2),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(ch.clone()),
        dest_root_override: None,
    })
    .expect_err("corrupted 2nd artifact must fail");
    assert_eq!(err_v2.exit_code().code(), CORTEX_ERR_CHECKSUM_MISMATCH);

    // Prior healthy v1 install is 100% preserved and zero `.stage-*` / `.dl-*` / `.old-*` leftovers exist.
    assert_eq!(fs::read(rec1.installed_dir.join("model.safetensors")).unwrap(), w1);
    assert_eq!(fs::read(rec1.installed_dir.join("sentencepiece.bpe.model")).unwrap(), t1);
    let entries: Vec<String> = fs::read_dir(ch.join("models"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["multilingual-e5-small".to_string()]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stateless_zero_db_policy_and_cli_flags_preserved() {
    for argv in [
        &["cortex", "toolchain", "install", "multilingual-e5-small"][..],
        &["cortex", "toolchain", "install", "multilingual-e5-small", "--from-dir", "/tmp/models"][..],
        &["cortex", "toolchain", "install", "--all", "--include-models"][..],
    ] {
        let parsed = Cli::try_parse_from(argv).expect("parse toolchain install");
        let cmd = parsed.command.expect("subcommand");
        assert_eq!(cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
        let gate: SubcommandLazyResource<()> = SubcommandLazyResource::new(cmd.init_policy());
        assert_eq!(gate.init_call_count(), 0);
    }

    // `--from-dir` conflicts with `--archive`
    assert!(
        Cli::try_parse_from([
            "cortex",
            "toolchain",
            "install",
            "multilingual-e5-small",
            "--from-dir",
            "/tmp/d",
            "--archive",
            "/tmp/a.tgz",
        ])
        .is_err()
    );

    // Running offline `cortex toolchain install multilingual-e5-small --from-dir <empty>` resolves
    // the compile-time embedded lockfile with 0 network I/O, 0 SQLite DBs, and 0 global lockfiles.
    let root = fresh_temp_dir("zero-db");
    let ch = root.join("ch");
    let empty_from = root.join("empty-from-dir");
    fs::create_dir_all(&ch).unwrap();
    fs::create_dir_all(&empty_from).unwrap();
    let out = Command::new(cortex_bin())
        .env("CORTEX_HOME", &ch)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .args(["toolchain", "install", "multilingual-e5-small", "--from-dir"])
        .arg(&empty_from)
        .output()
        .expect("run cortex toolchain install");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("embedded toolchains.lock.json")
            || stderr.contains("--from-dir")
            || stderr.contains("CORTEX_ERR_CHECKSUM_MISMATCH"),
        "expected offline embedded lockfile resolution, got status={:?} stderr={stderr}",
        out.status.code()
    );
    assert!(!ch.join("cortex.sqlite").exists());
    assert!(!ch.join("cortex_code.sqlite").exists());
    assert!(!ch.join("events.sqlite").exists());
    assert!(!ch.join("toolchains.lock.json").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn plan08_all_models_scip_delegation_hints_and_archive_rejection() {
    let root = fresh_temp_dir("plan08-cli");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();

    let weights = b"PLAN08_MOCK_SAFETENSORS";
    let tok = b"PLAN08_MOCK_TOKENIZER";
    fs::write(src.join("model.safetensors"), weights).unwrap();
    fs::write(src.join("sentencepiece.bpe.model"), tok).unwrap();

    let two_models_lock = root.join("two-models.lock.json");
    fs::write(
        &two_models_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": format!("file://{}", src.join("model.safetensors").display()),
                            "sha256": sha256_hex(weights)
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(tok)
                        }
                    }
                },
                "nli-cross-encoder-v1": {
                    "version": "0.1.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": format!("file://{}", src.join("model.safetensors").display()),
                            "sha256": sha256_hex(weights)
                        },
                        "sentencepiece.bpe.model": {
                            "url": format!("file://{}", src.join("sentencepiece.bpe.model").display()),
                            "sha256": sha256_hex(tok)
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. `--all` installs all lockfile models cleanly (and `--include-models` remains a no-op alias).
    for (tag, extra_args) in [("all", &[][..]), ("all-compat", &["--include-models"][..])] {
        let ch = root.join(format!("ch-{tag}"));
        let mut cmd = Command::new(cortex_bin());
        cmd.env("CORTEX_HOME", &ch)
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .args(["toolchain", "install", "--all"])
            .args(extra_args)
            .args(["--lockfile"])
            .arg(&two_models_lock)
            .args(["--platform", "darwin-arm64", "--json"]);
        let out = pty_helper::run_with_pty_pin(&mut cmd);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "tag={tag} stdout={stdout} stderr={stderr}");
        let receipts: Vec<Value> = serde_json::from_str(&stdout).expect("json receipts array");
        assert_eq!(receipts.len(), 2, "expected 2 installed models, got {stdout}");
        for model_id in ["multilingual-e5-small", "nli-cross-encoder-v1"] {
            let mdir = ch.join("models").join(model_id);
            assert_dir_0700(&mdir);
            assert_file_0600(&mdir.join("model.safetensors"));
            assert_file_0600(&mdir.join("sentencepiece.bpe.model"));
            assert_file_0600(&mdir.join("sha256.manifest"));
            assert_file_0600(&mdir.join("toolchains.lock.json"));
        }
        assert!(!ch.join("toolchains.lock.json").exists());
    }

    // 2. `--all` with an empty `models: {}` lockfile fails closed with EXIT 64.
    let empty_lock = root.join("empty-models.lock.json");
    fs::write(&empty_lock, json!({ "schema_version": "3.8.0", "models": {} }).to_string()).unwrap();
    let mut empty_cmd = Command::new(cortex_bin());
    empty_cmd
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .args(["toolchain", "install", "--all", "--lockfile"])
        .arg(&empty_lock);
    let empty_out = pty_helper::run_headless_no_tty(&mut empty_cmd);
    assert_eq!(
        empty_out.status.code(),
        Some(CLI_USAGE_ERROR as i32),
        "empty --all lockfile must return EXIT 64, stderr={}",
        String::from_utf8_lossy(&empty_out.stderr)
    );

    // 3. All 4 SCIP indexer names return EXIT 64 with their 1-line ecosystem install hint,
    //    even headless with `--lockfile` (SCIP check runs BEFORE `--lockfile` TTY PIN gate).
    for (bin, expected_hint) in [
        ("rust-analyzer", "rustup component add rust-analyzer"),
        ("scip-typescript", "npm install -g @sourcegraph/scip-typescript"),
        ("scip-python", "npm install -g @sourcegraph/scip-python"),
        ("scip-go", "go install github.com/sourcegraph/scip-go/cmd/scip-go@latest"),
    ] {
        let mut scip_cmd = Command::new(cortex_bin());
        scip_cmd
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .args(["toolchain", "install", bin, "--lockfile"])
            .arg(&two_models_lock);
        let scip_out = pty_helper::run_headless_no_tty(&mut scip_cmd);
        let scip_err = String::from_utf8_lossy(&scip_out.stderr);
        assert_eq!(
            scip_out.status.code(),
            Some(CLI_USAGE_ERROR as i32),
            "SCIP indexer `{bin}` must return EXIT 64, stderr={scip_err}"
        );
        assert!(
            scip_err.contains(expected_hint),
            "SCIP indexer `{bin}` stderr missing hint `{expected_hint}`: {scip_err}"
        );
    }

    // 4. Legacy `--archive` fails cleanly with EXIT 64 pointing to `--from-dir <DIR>`.
    let fake_archive = root.join("fake.tgz");
    fs::write(&fake_archive, b"FAKE_ARCHIVE").unwrap();
    for args in [
        vec!["toolchain", "install", "multilingual-e5-small", "--archive"],
        vec!["toolchain", "install", "--all", "--archive"],
    ] {
        let mut arch_cmd = Command::new(cortex_bin());
        arch_cmd
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .args(&args)
            .arg(&fake_archive);
        let arch_out = pty_helper::run_headless_no_tty(&mut arch_cmd);
        let arch_err = String::from_utf8_lossy(&arch_out.stderr);
        assert_eq!(
            arch_out.status.code(),
            Some(CLI_USAGE_ERROR as i32),
            "args={args:?} must return EXIT 64, stderr={arch_err}"
        );
        assert!(
            arch_err.contains("--from-dir"),
            "args={args:?} stderr should point to --from-dir: {arch_err}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
