//! Actionable `stderr` advisories for human-in-the-loop governance commands (`DF-314-17`).
//!
//! Preserves the fail-closed `Sensitivity::LocalOnly` default and `cloud_llm` privacy wall
//! while alerting human operators when a newly promoted rule or recorded decision remains
//! hidden from default `cloud_llm` harnesses.

#![forbid(unsafe_code)]

use crate::ipc::verify_local_endpoint_from_config;
use cortex_core::Sensitivity;
use std::path::Path;

/// Return `true` iff `locked_egress_mode` locks `egress_mode = "strictly_local"`.
pub(crate) fn is_strictly_local_egress(locked_egress_mode: Option<&str>) -> bool {
    locked_egress_mode.is_some_and(|mode| mode.trim().eq_ignore_ascii_case("strictly_local"))
}

/// Pure formatter for the `DF-314-17` `local_only` cloud-visibility advisory.
///
/// Emits a concise `stderr` hint ONLY when:
/// - `sensitivity == Sensitivity::LocalOnly`,
/// - no verified local-LLM endpoint is configured (`!local_endpoint_verified`), AND
/// - `policy.lock.json` does not lock `egress_mode = "strictly_local"`.
pub(crate) fn format_local_only_cloud_advisory(
    command_label: &str,
    sensitivity: Sensitivity,
    local_endpoint_verified: bool,
    locked_egress_mode: Option<&str>,
) -> Option<String> {
    if sensitivity != Sensitivity::LocalOnly
        || local_endpoint_verified
        || is_strictly_local_egress(locked_egress_mode)
    {
        return None;
    }
    Some(format!(
        "advisory ({command_label}): saved with `sensitivity=local_only` (fail-closed default); hidden from default `cloud_llm` harnesses (Antigravity, Claude Code, Cursor, OpenCode, Pi). Pass `--sensitivity shareable` (or `public`) when intended for cloud agents."
    ))
}

/// Emit the `DF-314-17` `local_only` cloud-visibility advisory to `stderr` (never `stdout`,
/// keeping `--json` output strictly machine-parseable) when applicable.
pub(crate) fn maybe_emit_local_only_cloud_advisory(
    workspace: &Path,
    command_label: &str,
    sensitivity: Sensitivity,
    locked_egress_mode: Option<&str>,
) {
    if sensitivity != Sensitivity::LocalOnly || is_strictly_local_egress(locked_egress_mode) {
        return;
    }
    let local_endpoint_verified = verify_local_endpoint_from_config(workspace);
    if let Some(advisory) = format_local_only_cloud_advisory(
        command_label,
        sensitivity,
        local_endpoint_verified,
        locked_egress_mode,
    ) {
        eprintln!("{advisory}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_only_advisory_emits_under_cloud_default_without_local_endpoint() {
        for locked_mode in [None, Some("cloud_llm"), Some(" CLOUD_LLM ")] {
            let msg = format_local_only_cloud_advisory(
                "cortex approve",
                Sensitivity::LocalOnly,
                false,
                locked_mode,
            )
            .expect("advisory must emit for default local_only under cloud_llm");
            assert!(msg.contains("cortex approve"), "{msg}");
            assert!(msg.contains("sensitivity=local_only"), "{msg}");
            assert!(msg.contains("cloud_llm"), "{msg}");
            assert!(msg.contains("--sensitivity shareable"), "{msg}");
            assert!(msg.contains("public"), "{msg}");
            assert!(msg.contains("Antigravity"), "{msg}");
            assert!(msg.contains("Claude Code"), "{msg}");
            assert!(msg.contains("Cursor"), "{msg}");
            assert!(msg.contains("OpenCode"), "{msg}");
            assert!(msg.contains("Pi"), "{msg}");
        }
    }

    #[test]
    fn local_only_advisory_suppressed_for_shareable_public_local_endpoint_or_strictly_local() {
        assert!(
            format_local_only_cloud_advisory("cortex approve", Sensitivity::Shareable, false, None)
                .is_none()
        );
        assert!(
            format_local_only_cloud_advisory("cortex decide", Sensitivity::Public, false, None)
                .is_none()
        );
        assert!(
            format_local_only_cloud_advisory("cortex approve", Sensitivity::LocalOnly, true, None)
                .is_none()
        );
        assert!(
            format_local_only_cloud_advisory(
                "cortex decide",
                Sensitivity::LocalOnly,
                false,
                Some("strictly_local"),
            )
            .is_none()
        );
        assert!(
            format_local_only_cloud_advisory(
                "cortex decide",
                Sensitivity::LocalOnly,
                false,
                Some(" STRICTLY_LOCAL "),
            )
            .is_none()
        );
    }
}
