//! Side effects of the Full-Power Setup behind an injectable [`Host`]: the verified human
//! `/dev/tty` exchange, the metadata-only model probe, and the pinned in-process installer.

#![forbid(unsafe_code)]

use super::{E5_MODEL_ID, ModelPart};
use crate::ipc::constant_time_eq;
use crate::model_install::{ModelInstallOptions, ModelLockSource, install_model_artifacts};
use crate::neural_embed::artifacts::{
    CORTEX_NEURAL_MODEL_DIR_ENV, has_local_neural_model_files, target_weights_filename,
};
use crate::neural_embed::{EmbedderSelectionMode, resolve_embedder_selection_mode};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

const MAX_ANSWER_BYTES: u64 = 64;
const MAX_DRAIN_BYTES: u64 = 64 * 1024;
const ACTION_LABEL: &str = "cortex init --full-power";

/// Classifies `/dev/tty` failures so security tamper exits fail closed (`EXIT 78`) while
/// headless terminal absence skips SCIP confirmation cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TtyError {
    Unavailable(String),
    Tamper(String),
}

pub(crate) fn classify_tty_error(msg: String) -> TtyError {
    if msg.contains("POLICY_TAMPER_DETECTED")
        || msg.contains("SelfCorroborationForbidden")
        || msg.contains("not a character device")
    {
        TtyError::Tamper(msg)
    } else {
        TtyError::Unavailable(msg)
    }
}

/// Side effects the step needs from the outside world.
pub(crate) trait Host {
    /// Whether stdin and stdout are an interactive terminal (gates the unrequested offer).
    fn interactive(&mut self) -> bool;
    /// Whether a verified human `/dev/tty` can be opened (`Err` = security tamper -> `EXIT 78`).
    fn tty_available(&mut self) -> Result<bool, String>;
    /// Show `lines`, then ask for a fresh CSPRNG PIN; Enter or a mismatch declines.
    fn pin(&mut self, lines: &[String]) -> Result<bool, TtyError>;
    /// Show `lines`, then ask `[y/N]`.
    fn yes_no(&mut self, lines: &[String]) -> Result<bool, TtyError>;
    fn probe_model(&mut self, cortex_home: Option<&Path>) -> ModelPart;
    fn install_model(&mut self, cortex_home: Option<PathBuf>) -> Result<(), String>;
}

/// Run the PIN exchange over arbitrary streams. Enter skips; a mismatch declines.
pub(crate) fn pin_exchange<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    lines: &[String],
    pin: &str,
) -> Result<bool, String> {
    let question = format!("Type {pin} to enable, or press Enter to skip: ");
    let answer = prompt(reader, writer, lines, &question)?;
    if answer.is_empty() {
        return Ok(false);
    }
    let ok = constant_time_eq(answer.as_bytes(), pin.as_bytes());
    if !ok {
        let _ = writeln!(writer, "PIN did not match; skipped.");
    }
    Ok(ok)
}

pub(crate) fn yes_no_exchange<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    lines: &[String],
) -> Result<bool, String> {
    let answer = prompt(reader, writer, lines, "Enable? [y/N]: ")?;
    Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn prompt<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    lines: &[String],
    question: &str,
) -> Result<String, String> {
    for line in lines {
        writeln!(writer, "{line}").map_err(|e| format!("failed writing to /dev/tty: {e}"))?;
    }
    write!(writer, "{question}")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("failed writing to /dev/tty: {e}"))?;
    let mut answer = Vec::new();
    let read = Read::by_ref(reader)
        .take(MAX_ANSWER_BYTES)
        .read_until(b'\n', &mut answer)
        .map_err(|e| format!("failed reading from /dev/tty: {e}"))?;
    if read as u64 == MAX_ANSWER_BYTES && answer.last() != Some(&b'\n') {
        // Overlong answer: drain the rest of the line so it cannot leak into a later prompt,
        // and treat it as no answer.
        let mut rest = Vec::new();
        let _ = Read::by_ref(reader)
            .take(MAX_DRAIN_BYTES)
            .read_until(b'\n', &mut rest);
        return Ok(String::new());
    }
    Ok(String::from_utf8_lossy(&answer).trim().to_string())
}

/// Install destination used by `cortex toolchain install` (and by the runtime when
/// `CORTEX_NEURAL_MODEL_DIR` is unset).
fn installer_model_dir(cortex_home: &Path) -> PathBuf {
    cortex_home.join("models").join(E5_MODEL_ID)
}

/// Metadata-only probe (no digest verification) for e5 files where the installer writes them.
pub(crate) fn probe_model(cortex_home: Option<&Path>) -> ModelPart {
    if !cfg!(feature = "embed-runtime") {
        return ModelPart::Skipped("this cortex build has no neural runtime (embed-runtime)");
    }
    if matches!(
        resolve_embedder_selection_mode(None),
        Ok(EmbedderSelectionMode::Deterministic)
    ) {
        return ModelPart::Skipped("CORTEX_EMBEDDER=deterministic disables the neural embedder");
    }
    if std::env::var_os(CORTEX_NEURAL_MODEL_DIR_ENV).is_some_and(|v| !v.is_empty()) {
        return ModelPart::Skipped(
            "CORTEX_NEURAL_MODEL_DIR overrides the install location; install there manually",
        );
    }
    let Some(home) = cortex_home else {
        return ModelPart::Skipped("cortex home unresolved");
    };
    let require_ort = cfg!(all(target_os = "linux", target_env = "gnu"));
    if has_local_neural_model_files(
        &installer_model_dir(home),
        target_weights_filename(),
        require_ort,
    ) {
        return ModelPart::Present;
    }
    ModelPart::Offer
}

/// Real host: `/dev/tty` with human, non-subagent ancestry re-verified on every exchange, the
/// metadata-only model probe, and the pinned in-process installer. Under `cfg(test)` it is never
/// interactive, never opens `/dev/tty`, and never downloads, so `cargo test` in a terminal cannot
/// block or reach the network.
#[derive(Default)]
pub(crate) struct SystemHost {
    cached_tty: Option<(BufReader<std::fs::File>, std::fs::File)>,
}

const UNIT_TEST_DISABLED: &str = "disabled in unit tests";

impl SystemHost {
    fn open_tty() -> Result<(BufReader<std::fs::File>, std::fs::File), TtyError> {
        if cfg!(test) {
            return Err(TtyError::Unavailable(UNIT_TEST_DISABLED.into()));
        }
        crate::ipc::peer_process::ensure_human_non_subagent_process(ACTION_LABEL)
            .map_err(classify_tty_error)?;
        let tty = crate::tty_challenge::open_controlling_tty(ACTION_LABEL)
            .map_err(classify_tty_error)?;
        let reader = BufReader::new(
            tty.try_clone()
                .map_err(|e| TtyError::Unavailable(format!("failed cloning /dev/tty: {e}")))?,
        );
        Ok((reader, tty))
    }

    fn take_or_open_tty(&mut self) -> Result<(BufReader<std::fs::File>, std::fs::File), TtyError> {
        let cached = self.cached_tty.take();
        if cfg!(test) {
            return Err(TtyError::Unavailable(UNIT_TEST_DISABLED.into()));
        }
        crate::ipc::peer_process::ensure_human_non_subagent_process(ACTION_LABEL)
            .map_err(classify_tty_error)?;
        if let Some(pair) = cached {
            return Ok(pair);
        }
        let tty = crate::tty_challenge::open_controlling_tty(ACTION_LABEL)
            .map_err(classify_tty_error)?;
        let reader = BufReader::new(
            tty.try_clone()
                .map_err(|e| TtyError::Unavailable(format!("failed cloning /dev/tty: {e}")))?,
        );
        Ok((reader, tty))
    }
}

impl Host for SystemHost {
    fn interactive(&mut self) -> bool {
        !cfg!(test) && io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    fn tty_available(&mut self) -> Result<bool, String> {
        if self.cached_tty.is_some() {
            if let Err(err) =
                crate::ipc::peer_process::ensure_human_non_subagent_process(ACTION_LABEL)
                    .map_err(classify_tty_error)
            {
                self.cached_tty = None;
                return match err {
                    TtyError::Tamper(msg) => Err(msg),
                    TtyError::Unavailable(_) => Ok(false),
                };
            }
            return Ok(true);
        }
        match Self::open_tty() {
            Ok(pair) => {
                self.cached_tty = Some(pair);
                Ok(true)
            }
            Err(TtyError::Unavailable(_)) => Ok(false),
            Err(TtyError::Tamper(msg)) => Err(msg),
        }
    }

    fn pin(&mut self, lines: &[String]) -> Result<bool, TtyError> {
        let (mut reader, mut tty) = self.take_or_open_tty()?;
        let pin = crate::tty_challenge::generate_csprng_4digit_pin()
            .map_err(|e| TtyError::Unavailable(format!("CSPRNG /dev/tty PIN error: {e}")))?;
        pin_exchange(&mut reader, &mut tty, lines, &pin).map_err(TtyError::Unavailable)
    }

    fn yes_no(&mut self, lines: &[String]) -> Result<bool, TtyError> {
        let (mut reader, mut tty) = self.take_or_open_tty()?;
        yes_no_exchange(&mut reader, &mut tty, lines).map_err(TtyError::Unavailable)
    }

    fn probe_model(&mut self, cortex_home: Option<&Path>) -> ModelPart {
        probe_model(cortex_home)
    }

    fn install_model(&mut self, cortex_home: Option<PathBuf>) -> Result<(), String> {
        if cfg!(test) {
            return Err(UNIT_TEST_DISABLED.into());
        }
        eprintln!("cortex init: installing pinned {E5_MODEL_ID} (SHA-256 verified)...");
        let opts = ModelInstallOptions {
            model_id: E5_MODEL_ID.to_string(),
            lock_source: ModelLockSource::Embedded,
            platform_override: None,
            from_dir: None,
            cortex_home_override: cortex_home,
            dest_root_override: None,
        };
        install_model_artifacts(&opts)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
