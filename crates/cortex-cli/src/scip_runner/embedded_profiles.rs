//! Embedded canonical macOS Seatbelt profile and Linux `bwrap` SCIP sandbox wrapper
//! (`MP-V33-01`, `SERAPH-S3-01`, `#34`, `#70`, `H4`, `M13-APFS`).
//!
//! Security sandbox profiles/scripts are compiled directly into the binary via `include_str!`
//! from the single canonical on-disk sources (`profiles/scip-macos-seatbelt.sb` and
//! `scripts/cortex-scip-linux-sandbox.sh`) and NEVER resolved from `workspace_root` or `current_dir()`.

#![forbid(unsafe_code)]

/// Embedded canonical macOS XNU Seatbelt SCIP sandbox profile (`#34`, `#43`, `M13-APFS`, `ADR-0012`).
/// Uses `(deny default)`, drops `/dev/tty` write, denies host secrets, `~/.cargo/credentials*`,
/// `~/.zsh_history`, `~/.gemini`, `~/.config/opencode`, `~/.pi`, `~/.cortex`, custom `CORTEX_HOME`,
/// and `ORIG_WORKSPACE_DIR` (case-insensitive `.env*`, `.git`, `.cortex`, `.agents`, `ws_cap.token`),
/// re-opening ONLY system prefixes, safe toolchain caches, ecosystem indexer prefixes, and the
/// per-workspace SCIP dirs.
pub const EMBEDDED_MACOS_SEATBELT_PROFILE: &str =
    include_str!("../../../../profiles/scip-macos-seatbelt.sb");

/// Embedded canonical Linux `bwrap` + `fuse-overlayfs` SCIP sandbox wrapper (`#34`, `#70`, `H4`).
/// Enforces `bwrap --new-session --die-with-parent --clearenv`, minimal explicit read-only system
/// binds (NEVER `--ro-bind / /`), `--tmpfs` masking over `ORIG_WORKSPACE_DIR` / `CORTEX_HOME` /
/// harness dirs, sentinel disambiguation between sandbox failure and indexer non-zero exit, and
/// non-dereference regular-file copy (`cp -P`) of `index.scip`.
pub const EMBEDDED_LINUX_SANDBOX_SCRIPT: &str =
    include_str!("../../../../scripts/cortex-scip-linux-sandbox.sh");
