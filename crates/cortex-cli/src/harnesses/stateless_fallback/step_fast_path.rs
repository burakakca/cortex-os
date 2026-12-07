//! Two-phase per-step `PreInvocation` fast-path deduplication (`Wave 1 / Track 1C`, `Wave 4 / DF-O`).

#![forbid(unsafe_code)]

use super::dedup::{
    compute_seen_entry_mac, compute_session_scope_hex, current_origin_trace_id, current_unix_time,
    is_timestamp_fresh, load_or_create_dedup_key, normalize_compaction_epoch, normalize_session_id,
    read_verified_marker, resolve_private_dedup_dir, write_marker_atomic,
};
use crate::ipc::{constant_time_eq, current_euid};
use std::fs;
use std::path::Path;

/// Fast-path decision for harnesses whose `PreInvocation` hook fires on every internal model
/// invocation step with `invocationNum` (e.g., Google Antigravity, OpenCode `context`)
/// (`Wave 1 / Track 1C`, `DF-314-27`). Per-prompt hooks omitting `invocationNum` always run recall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepFastPathDecision {
    /// Same session, identical `(prompt_hash, active_paths_hash, compaction_epoch)` within TTL
    /// -> skip binary-hashing, UDS IPC, and recall completely (`< 1 ms`).
    SkipUnchangedStep,
    /// Run full recall normally (`implicit_reset_epoch` retained for API compatibility).
    RunRecall { implicit_reset_epoch: Option<String> },
}

pub(super) struct StepFastPathInput<'a> {
    pub(super) ws: &'a Path,
    pub(super) session_id_opt: Option<&'a str>,
    pub(super) invocation_num_opt: Option<u64>,
    pub(super) query: &'a str,
    pub(super) compaction_epoch_opt: Option<&'a str>,
    pub(super) active_paths: &'a [String],
}

fn compute_active_paths_hash(active_paths: &[String]) -> String {
    if active_paths.is_empty() {
        return "0".to_string();
    }
    let mut sorted: Vec<&str> = active_paths
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if sorted.is_empty() {
        return "0".to_string();
    }
    sorted.sort_unstable();
    sorted.dedup();
    let mut h = blake3::Hasher::new();
    for p in sorted {
        h.update(p.as_bytes());
        h.update(b"\0");
    }
    h.finalize().to_hex().as_str()[..16].to_string()
}

fn compute_epoch_key(compaction_epoch_opt: Option<&str>) -> String {
    match normalize_compaction_epoch(compaction_epoch_opt) {
        None => "0".to_string(),
        Some(ep) => blake3::hash(ep.as_bytes()).to_hex().as_str()[..12].to_string(),
    }
}

fn is_one_shot_compaction_reset(compaction_epoch_opt: Option<&str>) -> bool {
    normalize_compaction_epoch(compaction_epoch_opt) == Some("reset=1")
}

fn parse_step_state_triple(state: &str) -> (&str, &str, &str) {
    let mut it = state.splitn(3, ':');
    let p = it.next().unwrap_or(state);
    let paths = it.next().unwrap_or("0");
    let epoch = it.next().unwrap_or("0");
    (p, paths, epoch)
}

pub(super) fn check_pre_invocation_step_fast_path_in_dir(
    dir: &Path,
    euid: u32,
    input: &StepFastPathInput<'_>,
    now_secs: u64,
) -> StepFastPathDecision {
    let Some(sid) = normalize_session_id(input.session_id_opt) else {
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    };
    let canonical_ws = fs::canonicalize(input.ws).unwrap_or_else(|_| input.ws.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, trace_opt.as_deref());
    let prefix = format!("cortex-step-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));

    // One-shot compaction flags (`compacted: true` -> `"reset=1"`) MUST immediately invalidate
    // any pre-compaction marker so even a killed post-compaction recall can never fall back to
    // skipping via a stale pre-compaction `.seen` marker on the next step.
    if is_one_shot_compaction_reset(input.compaction_epoch_opt) {
        let _ = fs::remove_file(&marker);
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    }

    if input.invocation_num_opt.is_none() {
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    }
    let Some(dk) = load_or_create_dedup_key(dir, euid) else {
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    };
    let prompt_hash =
        blake3::hash(input.query.trim().as_bytes()).to_hex().as_str()[..24].to_string();
    let paths_hash = compute_active_paths_hash(input.active_paths);
    let epoch_key = compute_epoch_key(input.compaction_epoch_opt);

    if let Some(raw) = read_verified_marker(&marker, 256, euid) {
        let mut parts = raw.trim().split('\t');
        if let (Some(prev_inv_s), Some(prev_state), Some(ts_s), Some(mac), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) && let (Ok(_prev_inv), Ok(prev_ts)) = (prev_inv_s.parse::<u64>(), ts_s.parse::<u64>())
            && is_timestamp_fresh(prev_ts, now_secs)
            && constant_time_eq(
                compute_seen_entry_mac(&dk, &scope_hex, prev_inv_s, prev_state, prev_ts).as_bytes(),
                mac.as_bytes(),
            )
        {
            let (prev_prompt_hash, prev_paths_hash, prev_epoch_key) =
                parse_step_state_triple(prev_state);
            if prev_prompt_hash == prompt_hash
                && prev_paths_hash == paths_hash
                && prev_epoch_key == epoch_key
            {
                // `DF-O`: Same prompt, active_paths & compaction epoch within TTL -> skip
                // unchanged step even if per-turn `invocationNum` restarts (`6 -> 1`) after a
                // reactive background-task wakeup!
                return StepFastPathDecision::SkipUnchangedStep;
            }
            if input.compaction_epoch_opt.is_some() && prev_epoch_key != epoch_key {
                // Any explicit compaction epoch transition (including one-shot `compactionId`)
                // immediately invalidates the prior pre-compaction marker so a killed recall can
                // never fall back to skipping via a stale pre-compaction marker.
                let _ = fs::remove_file(&marker);
            }
        }
    }

    StepFastPathDecision::RunRecall {
        implicit_reset_epoch: None,
    }
}

pub(super) fn commit_pre_invocation_step_fast_path_in_dir(
    dir: &Path,
    euid: u32,
    input: &StepFastPathInput<'_>,
    now_secs: u64,
    now_nanos: u32,
) {
    let Some(sid) = normalize_session_id(input.session_id_opt) else {
        return;
    };
    let canonical_ws = fs::canonicalize(input.ws).unwrap_or_else(|_| input.ws.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, trace_opt.as_deref());
    let Some(dk) = load_or_create_dedup_key(dir, euid) else {
        return;
    };
    let prompt_hash =
        blake3::hash(input.query.trim().as_bytes()).to_hex().as_str()[..24].to_string();
    let paths_hash = compute_active_paths_hash(input.active_paths);
    // One-shot `reset=1` commits under baseline epoch `"0"` so the immediately following Step 2
    // (`compacted: false` -> `"0"`) skips cleanly after a successful post-compaction recall.
    let epoch_key = if is_one_shot_compaction_reset(input.compaction_epoch_opt) {
        "0".to_string()
    } else {
        compute_epoch_key(input.compaction_epoch_opt)
    };
    let state_pair = format!("{prompt_hash}:{paths_hash}:{epoch_key}");
    let prefix = format!("cortex-step-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));
    // `Wave 4 / DF-O`: When `invocationNum` is absent on Step 1 of a turn, record
    // `(0, prompt_hash, paths_hash, epoch_key)` so Step 2 (`invocationNum: Some(1)`) hits `SkipUnchangedStep`.
    let inv_str = input.invocation_num_opt.unwrap_or(0).to_string();
    let mac = compute_seen_entry_mac(&dk, &scope_hex, &inv_str, &state_pair, now_secs);
    write_marker_atomic(
        dir,
        &marker,
        &prefix,
        format!("{inv_str}\t{state_pair}\t{now_secs}\t{mac}\n").as_bytes(),
        now_secs,
        now_nanos,
    );
}

#[cfg(test)]
pub(super) fn evaluate_pre_invocation_step_fast_path_in_dir(
    dir: &Path,
    euid: u32,
    input: &StepFastPathInput<'_>,
    now_secs: u64,
    now_nanos: u32,
) -> StepFastPathDecision {
    let decision = check_pre_invocation_step_fast_path_in_dir(dir, euid, input, now_secs);
    commit_pre_invocation_step_fast_path_in_dir(dir, euid, input, now_secs, now_nanos);
    decision
}

/// Read-only per-step `PreInvocation` fast-path check using the user-private `0700` dedup
/// directory. Never writes `.seen` markers before recall finishes so killed/timed-out Step 1
/// invocations can never poison Step 2 into skipping recall.
pub fn check_pre_invocation_step_fast_path(
    ws: &Path,
    session_id_opt: Option<&str>,
    invocation_num_opt: Option<u64>,
    query: &str,
    compaction_epoch_opt: Option<&str>,
    active_paths: &[String],
) -> StepFastPathDecision {
    if normalize_session_id(session_id_opt).is_none() {
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    }
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else {
        return StepFastPathDecision::RunRecall {
            implicit_reset_epoch: None,
        };
    };
    let (now_secs, _) = current_unix_time();
    let input = StepFastPathInput {
        ws,
        session_id_opt,
        invocation_num_opt,
        query,
        compaction_epoch_opt,
        active_paths,
    };
    check_pre_invocation_step_fast_path_in_dir(&dir, euid, &input, now_secs)
}

/// Commit the HMAC-authenticated per-step `PreInvocation` `.seen` marker strictly AFTER recall
/// completes (never called on unrecovered IPC timeout or killed hook processes).
pub fn commit_pre_invocation_step_fast_path(
    ws: &Path,
    session_id_opt: Option<&str>,
    invocation_num_opt: Option<u64>,
    query: &str,
    compaction_epoch_opt: Option<&str>,
    active_paths: &[String],
) {
    if normalize_session_id(session_id_opt).is_none() {
        return;
    }
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else {
        return;
    };
    let (now_secs, now_nanos) = current_unix_time();
    let input = StepFastPathInput {
        ws,
        session_id_opt,
        invocation_num_opt,
        query,
        compaction_epoch_opt,
        active_paths,
    };
    commit_pre_invocation_step_fast_path_in_dir(&dir, euid, &input, now_secs, now_nanos);
}

/// Backward-compatible combined check + commit helper for callers/tests.
pub fn evaluate_pre_invocation_step_fast_path(
    ws: &Path,
    session_id_opt: Option<&str>,
    invocation_num_opt: Option<u64>,
    query: &str,
    compaction_epoch_opt: Option<&str>,
    active_paths: &[String],
) -> StepFastPathDecision {
    let decision = check_pre_invocation_step_fast_path(
        ws,
        session_id_opt,
        invocation_num_opt,
        query,
        compaction_epoch_opt,
        active_paths,
    );
    commit_pre_invocation_step_fast_path(
        ws,
        session_id_opt,
        invocation_num_opt,
        query,
        compaction_epoch_opt,
        active_paths,
    );
    decision
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn df314_27_opencode_step2_skips_while_per_prompt_hooks_without_invocation_num_never_skip() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-step-df314-27-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let dedup_dir = base.join("dedup");
        let ws = base.join("repo");
        fs::create_dir_all(&ws).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dedup_dir)
            .unwrap();
        let _ = fs::set_permissions(&dedup_dir, fs::Permissions::from_mode(0o700));
        let euid = current_euid();
        let (now, _) = current_unix_time();

        // 1. OpenCode multi-step session (`invocationNum` tracked per prompt):
        //    Step 1 runs recall and commits -> Step 2 skips in <1ms -> active_paths change runs recall.
        let oc_sid = Some("oc-sess-1");
        let oc_step1 = StepFastPathInput {
            ws: &ws,
            session_id_opt: oc_sid,
            invocation_num_opt: Some(1),
            query: "refactor hook payload extraction",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &oc_step1, now),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );
        commit_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &oc_step1, now, 1);

        let oc_step2 = StepFastPathInput {
            invocation_num_opt: Some(2),
            ..oc_step1
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &oc_step2, now + 1),
            StepFastPathDecision::SkipUnchangedStep
        );

        let new_paths = ["crates/cortex-cli/src/harnesses/opencode.rs".to_string()];
        let oc_step3_paths = StepFastPathInput {
            invocation_num_opt: Some(3),
            active_paths: &new_paths,
            ..oc_step1
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &oc_step3_paths, now + 2),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );

        // 2. Per-prompt hooks (`Claude`, `Cursor`, `Pi`, `Gemini`) omit `invocationNum` (`None`):
        //    repeated user prompts like `"continue"` MUST NEVER skip recall even after commit.
        let claude_sid = Some("claude-sess-1");
        let prompt_turn1 = StepFastPathInput {
            ws: &ws,
            session_id_opt: claude_sid,
            invocation_num_opt: None,
            query: "continue",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &prompt_turn1, now),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );
        commit_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &prompt_turn1, now, 2);

        for offset in [1u64, 2u64] {
            let repeated_continue = StepFastPathInput {
                ws: &ws,
                session_id_opt: claude_sid,
                invocation_num_opt: None,
                query: "continue",
                compaction_epoch_opt: None,
                active_paths: &[],
            };
            assert_eq!(
                check_pre_invocation_step_fast_path_in_dir(
                    &dedup_dir,
                    euid,
                    &repeated_continue,
                    now + offset,
                ),
                StepFastPathDecision::RunRecall {
                    implicit_reset_epoch: None
                },
                "per-prompt hook without invocationNum must never skip repeated \"continue\""
            );
            commit_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &repeated_continue,
                now + offset,
                offset as u32 + 2,
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
