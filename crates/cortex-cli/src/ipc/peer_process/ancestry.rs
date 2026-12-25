//! Layered OS peer process and ancestor inspection for `CORTEX_ORIGIN_TRACE_ID` (`#15`, `C2`).
//!
//! Security guarantees (`ADR-0005`, `AX-002`):
//! - Walks up to `MAX_PEER_ANCESTOR_HOPS` (`8`) ancestors, inspecting environment variables at
//!   every same-UID hop for `CORTEX_ORIGIN_TRACE_ID` (`FoundTrace` immediately on detection).
//! - Direct PID-1 reparenting (`hop == 1`) is ALWAYS `Unverified`.
//! - Multi-hop PID-1 reparenting (`hop >= 2`) NEVER blindly returns `Clean`: it verifies that the
//!   ancestor whose `ppid <= 1` is a genuine trusted user session root (`trusted_roots`) AND
//!   rejects detached `setsid` orphan sessions (`tty_nr == 0`) as well as generic reparented
//!   shells/interpreters.

#![forbid(unsafe_code)]

#[cfg(test)]
pub(crate) use super::trusted_roots::load_admin_trusted_session_roots_from;
pub(crate) use super::trusted_roots::{
    OsPlatform, has_unsafe_exe_path, is_systemd_user_root, is_trusted_session_root_with_home,
    load_admin_trusted_session_roots,
};

use crate::ipc::current_euid;
use cortex_sys::proc::{self, ProcInfo};
use std::collections::HashSet;
use std::io;
use std::path::Path;

pub const MAX_PEER_ENV_BYTES: usize = 256 * 1024;
pub const MAX_PEER_ANCESTOR_HOPS: usize = 8;
const ORIGIN_TRACE_ENV_KEY: &str = "CORTEX_ORIGIN_TRACE_ID";

/// Prefix set on `origin_trace_id` when OS peer ancestry is unverified (`ADR-0005`, `ADR-0027`).
pub const UNVERIFIED_ANCESTRY_TRACE_PREFIX: &str = "__unverified_ancestry__:";
/// Fallback unprivileged-peer trace sentinel derived from [`UNVERIFIED_ANCESTRY_TRACE_PREFIX`].
pub const UNPRIVILEGED_PEER_TRACE: &str = "__unverified_ancestry__:unprivileged_peer";
/// Reserved-prefix downgrade sentinel derived from [`UNVERIFIED_ANCESTRY_TRACE_PREFIX`].
pub const RESERVED_CLIENT_TRACE: &str = "__unverified_ancestry__:reserved_client_trace";
/// Reserved `SessionDedupCache` scope prefix for live-attested `ReauthenticatedOrphanParent`
/// sessions (`ADR-20261222-29EB87`).
pub const REAUTH_DEDUP_SCOPE_PREFIX: &str = "__reauth__:";
/// Reserved `SessionDedupCache` scope prefix for subagent-tagged calls under a live-attested
/// `ReauthenticatedOrphanParent` (`ADR-20261222-29EB87`).
pub const REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX: &str = "__reauth_sub__:";

/// Internal trace-scope prefixes reserved exclusively for server-side session classification
/// and `SessionDedupCache` isolation (`ADR-20261222-29EB87`). Client-supplied `origin_trace_id`
/// values matching any of these prefixes are always rejected fail-closed.
pub const RESERVED_INTERNAL_TRACE_PREFIXES: &[&str] = &[
    UNVERIFIED_ANCESTRY_TRACE_PREFIX,
    REAUTH_DEDUP_SCOPE_PREFIX,
    REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX,
];

/// Return `true` when `trace` (trimmed) starts with any reserved internal scope prefix.
pub fn is_reserved_internal_trace_prefix(trace: &str) -> bool {
    let trimmed = trace.trim();
    RESERVED_INTERNAL_TRACE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

/// Explicit 4-state OS peer ancestry classification decoupling human-only authority (Tier A),
/// active scoped grant consumption and recall visibility (Tier B), and `PROVISIONAL`-only
/// workspace-bound agent inputs (Tier C) (`ADR-0005`, `ADR-0027`, `ADR-20261222-29EB87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAncestryTier {
    /// Tier A + B + C: zero `CORTEX_ORIGIN_TRACE_ID` across all inspected hops and a verified
    /// non-orphan OS session root (`PeerTraceInspection::Clean`).
    VerifiedHumanParent,
    /// Tier C only (Tier B requires live-verified `ReauthSessionAttestation`; Tier A denied):
    /// every same-UID hop up to PID 1 or Linux `systemd --user` succeeded with a clean
    /// environment (`all_hops_env_clean == true`), with a distinct parent/ancestor host
    /// (`root_candidate.pid != peer.pid`) carrying a start-time token and safe executable path.
    CleanEnvOrphan { root_candidate: ProcInfo },
    /// Quarantined subagent carrying explicit `CORTEX_ORIGIN_TRACE_ID` (`FoundTrace`).
    QuarantinedSubagent { trace_id: String },
    /// Unverifiable ancestry (`all_hops_env_clean == false`, direct self-reparenting, `> 8` hops,
    /// cycles, env errors, foreign UIDs, deleted/unsafe exe, or missing peer credentials).
    Unverified { reason: String },
}

/// Classify a completed [`PeerAncestryInspection`] into the 4-state [`PeerAncestryTier`].
pub fn classify_peer_ancestry_tier(inspection: &PeerAncestryInspection) -> PeerAncestryTier {
    match &inspection.verdict {
        PeerTraceInspection::FoundTrace(trace) => PeerAncestryTier::QuarantinedSubagent {
            trace_id: trace.clone(),
        },
        PeerTraceInspection::Clean => PeerAncestryTier::VerifiedHumanParent,
        PeerTraceInspection::Unverified(reason) => {
            if inspection.all_hops_env_clean
                && let Some(peer) = inspection.chain.first()
                && let Some(root_candidate) = inspection.orphan_reauth_candidate.as_ref()
                && root_candidate.pid != peer.pid
                && root_candidate
                    .exe_path
                    .as_deref()
                    .is_some_and(|exe| !has_unsafe_exe_path(exe))
            {
                PeerAncestryTier::CleanEnvOrphan {
                    root_candidate: root_candidate.clone(),
                }
            } else {
                PeerAncestryTier::Unverified {
                    reason: reason.clone(),
                }
            }
        }
    }
}

/// Outcome of OS-level inspection of a peer process and its ancestor tree for `CORTEX_ORIGIN_TRACE_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTraceInspection {
    /// Non-empty `CORTEX_ORIGIN_TRACE_ID` detected in peer or an ancestor process environment.
    FoundTrace(String),
    /// Peer process environment and ancestry were verified clean.
    Clean,
    /// OS inspection failed or reached an untrusted/reparented/orphan boundary (fail closed).
    Unverified(String),
}

/// Detailed OS-level process ancestry inspection result (`ADR-0027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAncestryInspection {
    /// Fail-closed quarantine verdict (`Clean`, `FoundTrace`, or `Unverified`).
    pub verdict: PeerTraceInspection,
    /// Inspected process ancestry chain from peer (`chain[0]`) upward toward the root.
    pub chain: Vec<ProcInfo>,
    /// True ONLY when every same-UID hop up to PID 1 / daemon / UID 0 succeeded `read_info`
    /// AND `read_origin_trace == Ok(None)`. Always `false` on `FoundTrace`, `>8` hops, cycles,
    /// `>256 KiB` env errors, `EACCES`, foreign non-root UIDs, or invalid PIDs.
    pub all_hops_env_clean: bool,
    /// Sole PID-1 root ancestor (or Linux direct child under verified `systemd --user`) eligible
    /// for `ReauthSessionAttestation` matching when `verdict` is `Unverified` at PID 1 /
    /// `systemd --user` with `all_hops_env_clean == true`. Always `None` on `Clean`, `FoundTrace`,
    /// `>8` hops, cycles, env errors, or foreign UIDs.
    pub orphan_reauth_candidate: Option<ProcInfo>,
}

pub(crate) trait ProcInspector {
    fn read_info(&mut self, pid: u32) -> io::Result<ProcInfo>;
    fn read_origin_trace(&mut self, pid: u32) -> io::Result<Option<String>>;
}

struct LiveOsInspector;

impl ProcInspector for LiveOsInspector {
    fn read_info(&mut self, pid: u32) -> io::Result<ProcInfo> {
        proc::read_proc_info(pid)
    }

    fn read_origin_trace(&mut self, pid: u32) -> io::Result<Option<String>> {
        let env = proc::read_proc_environ(pid, MAX_PEER_ENV_BYTES)?;
        Ok(extract_origin_trace_from_pairs(&env))
    }
}

/// Extract non-empty trimmed `CORTEX_ORIGIN_TRACE_ID` from parsed `(key, value)` pairs.
pub(crate) fn extract_origin_trace_from_pairs(pairs: &[(String, String)]) -> Option<String> {
    for (k, v) in pairs {
        if k == ORIGIN_TRACE_ENV_KEY {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Extract non-empty trimmed `CORTEX_ORIGIN_TRACE_ID` from NUL-delimited `KEY=VALUE` env bytes.
#[cfg(test)]
pub(crate) fn extract_origin_trace_from_nul_env(raw: &[u8]) -> Option<String> {
    let pairs = proc::parse_nul_delimited_environ(raw);
    extract_origin_trace_from_pairs(&pairs)
}

/// Parse macOS `KERN_PROCARGS2` buffer and extract `CORTEX_ORIGIN_TRACE_ID`.
#[cfg(test)]
pub(crate) fn parse_macos_procargs2_origin_trace(buf: &[u8]) -> Result<Option<String>, String> {
    let pairs = proc::parse_macos_procargs2_environ(buf)?;
    Ok(extract_origin_trace_from_pairs(&pairs))
}

/// Parse parent PID from Linux `/proc/<pid>/stat` content safely.
#[cfg(test)]
pub(crate) fn parse_linux_proc_stat_ppid(stat_content: &str) -> Option<u32> {
    proc::parse_linux_proc_stat(stat_content).map(|s| s.ppid)
}

fn is_detached_setsid_session(info: &ProcInfo) -> bool {
    info.sid != 0 && info.pid == info.sid && !info.has_controlling_tty
}

fn verify_pid1_root_chain(
    chain: &[ProcInfo],
    hop: usize,
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    home_dir: Option<&Path>,
) -> PeerTraceInspection {
    if hop <= 1 || chain.len() < 2 {
        return PeerTraceInspection::Unverified(
            "peer process reparented to PID 1 (unverifiable ancestry)".to_string(),
        );
    }

    let peer = &chain[0];
    let parent = &chain[1];
    let root_ancestor = chain.last().expect("chain.len() >= 2");
    let root_trusted = is_trusted_session_root_with_home(
        root_ancestor,
        expected_uid,
        platform,
        extra_trusted_roots,
        home_dir,
    );
    let parent_trusted = if parent.pid == root_ancestor.pid {
        root_trusted
    } else if parent.ppid <= 1
        && (is_detached_setsid_session(peer) || is_detached_setsid_session(parent))
    {
        is_trusted_session_root_with_home(
            parent,
            expected_uid,
            platform,
            extra_trusted_roots,
            home_dir,
        )
    } else {
        false
    };

    // Explicitly reject detached `setsid()` orphan sessions (`tty_nr == 0`) reparented to PID 1.
    if (is_detached_setsid_session(peer) || is_detached_setsid_session(parent))
        && parent.ppid <= 1
        && !parent_trusted
    {
        return PeerTraceInspection::Unverified(format!(
            "detached orphan session reparented to PID 1 (peer={}, parent={})",
            peer.pid, parent.pid
        ));
    }

    if is_detached_setsid_session(root_ancestor) && !root_trusted {
        return PeerTraceInspection::Unverified(format!(
            "detached orphan session at PID-1 ancestor PID {} (exe={:?})",
            root_ancestor.pid, root_ancestor.exe_path
        ));
    }

    if !root_trusted {
        return PeerTraceInspection::Unverified(format!(
            "untrusted PID-1 ancestor PID {} (exe={:?}, comm={:?}) at hop {}",
            root_ancestor.pid,
            root_ancestor.exe_path,
            root_ancestor.comm,
            hop - 1
        ));
    }

    // Linux `systemd --user` runs with `PR_SET_CHILD_SUBREAPER`; any orphaned process reparents
    // to `systemd --user`, so we MUST unconditionally require its direct child in the chain to be
    // a verified trusted session root (never allowing untrusted shells/interpreters merely because
    // `setsid` was skipped or a PTY was allocated).
    if platform == OsPlatform::Linux && is_systemd_user_root(root_ancestor) {
        if chain.len() == 2 {
            return PeerTraceInspection::Unverified(
                "peer process directly reparented to systemd --user".to_string(),
            );
        }
        let child_under_systemd = &chain[chain.len() - 2];
        if !is_trusted_session_root_with_home(
            child_under_systemd,
            expected_uid,
            platform,
            extra_trusted_roots,
            home_dir,
        ) {
            return PeerTraceInspection::Unverified(format!(
                "untrusted child PID {} (exe={:?}, comm={:?}) under systemd --user",
                child_under_systemd.pid, child_under_systemd.exe_path, child_under_systemd.comm
            ));
        }
    }

    let root_has_session_or_tty = root_ancestor.uid == 0
        || (root_ancestor.sid != 0 && root_ancestor.pid == root_ancestor.sid)
        || (root_ancestor.pgid != 0 && root_ancestor.pid == root_ancestor.pgid)
        || root_ancestor.has_controlling_tty
        || chain.iter().any(|p| p.has_controlling_tty);
    if !root_has_session_or_tty {
        return PeerTraceInspection::Unverified(format!(
            "PID-1 session root PID {} lacks session leadership and controlling TTY",
            root_ancestor.pid
        ));
    }

    PeerTraceInspection::Clean
}

fn select_orphan_reauth_candidate(
    chain: &[ProcInfo],
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    home_dir: Option<&Path>,
) -> Option<ProcInfo> {
    let root = chain.last()?;
    let candidate = if platform == OsPlatform::Linux
        && is_systemd_user_root(root)
        && is_trusted_session_root_with_home(
            root,
            expected_uid,
            platform,
            extra_trusted_roots,
            home_dir,
        ) {
        if chain.len() < 2 {
            return None;
        }
        &chain[chain.len() - 2]
    } else {
        root
    };
    if candidate.pid > 1 && candidate.uid == expected_uid && candidate.start_time_token.is_some() {
        Some(candidate.clone())
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn inspect_ancestry_with<I: ProcInspector>(
    peer_pid: u32,
    daemon_pid: u32,
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    inspector: &mut I,
) -> PeerTraceInspection {
    let home = cortex_sys::uid::home_dir_for_uid(expected_uid);
    inspect_ancestry_with_home(
        peer_pid,
        daemon_pid,
        expected_uid,
        platform,
        extra_trusted_roots,
        home.as_deref(),
        inspector,
    )
}

#[cfg(test)]
pub(crate) fn inspect_ancestry_with_home<I: ProcInspector>(
    peer_pid: u32,
    daemon_pid: u32,
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    home_dir: Option<&Path>,
    inspector: &mut I,
) -> PeerTraceInspection {
    inspect_ancestry_detailed_with_home(
        peer_pid,
        daemon_pid,
        expected_uid,
        platform,
        extra_trusted_roots,
        home_dir,
        inspector,
    )
    .verdict
}

fn unverified_inspection(reason: String, chain: Vec<ProcInfo>) -> PeerAncestryInspection {
    PeerAncestryInspection {
        verdict: PeerTraceInspection::Unverified(reason),
        chain,
        all_hops_env_clean: false,
        orphan_reauth_candidate: None,
    }
}

fn all_chain_hops_match_uid(chain: &[ProcInfo], expected_uid: u32) -> bool {
    !chain.is_empty()
        && chain
            .iter()
            .all(|node| expected_uid == 0 || node.uid == expected_uid)
}

fn clean_inspection(chain: Vec<ProcInfo>, expected_uid: u32) -> PeerAncestryInspection {
    let all_hops_env_clean = all_chain_hops_match_uid(&chain, expected_uid);
    PeerAncestryInspection {
        verdict: PeerTraceInspection::Clean,
        chain,
        all_hops_env_clean,
        orphan_reauth_candidate: None,
    }
}

pub(crate) fn inspect_ancestry_detailed_with_home<I: ProcInspector>(
    peer_pid: u32,
    daemon_pid: u32,
    expected_uid: u32,
    platform: OsPlatform,
    extra_trusted_roots: &[String],
    home_dir: Option<&Path>,
    inspector: &mut I,
) -> PeerAncestryInspection {
    if peer_pid <= 1 || peer_pid > i32::MAX as u32 {
        return unverified_inspection(format!("invalid peer PID {peer_pid}"), Vec::new());
    }

    let mut seen = HashSet::new();
    let mut chain: Vec<ProcInfo> = Vec::with_capacity(MAX_PEER_ANCESTOR_HOPS + 1);
    let mut cur_pid = peer_pid;

    for hop in 0..=MAX_PEER_ANCESTOR_HOPS {
        if cur_pid <= 1 {
            let verdict = verify_pid1_root_chain(
                &chain,
                hop,
                expected_uid,
                platform,
                extra_trusted_roots,
                home_dir,
            );
            let all_hops_env_clean = all_chain_hops_match_uid(&chain, expected_uid);
            let orphan_reauth_candidate =
                if matches!(verdict, PeerTraceInspection::Unverified(_)) && all_hops_env_clean {
                    select_orphan_reauth_candidate(
                        &chain,
                        expected_uid,
                        platform,
                        extra_trusted_roots,
                        home_dir,
                    )
                } else {
                    None
                };
            return PeerAncestryInspection {
                verdict,
                chain,
                all_hops_env_clean,
                orphan_reauth_candidate,
            };
        }
        if !seen.insert(cur_pid) {
            return unverified_inspection(
                format!("process ancestry cycle at PID {cur_pid}"),
                chain,
            );
        }
        if hop > 0 && cur_pid == daemon_pid {
            return clean_inspection(chain, expected_uid);
        }

        let info = match inspector.read_info(cur_pid) {
            Ok(info) => info,
            Err(read_err) => {
                return unverified_inspection(
                    format!("failed inspecting PID {cur_pid} at hop {hop}: {read_err}"),
                    chain,
                );
            }
        };

        // On Linux (`CLOCK_BOOTTIME` monotonic start ticks), verify every hop (including UID-0
        // session ancestors) has a birth token and never started strictly after its child.
        if platform == OsPlatform::Linux {
            let Some(parent_start) = info.start_time_token else {
                return unverified_inspection(
                    format!("missing start_time_token at PID {cur_pid} hop {hop}"),
                    chain,
                );
            };
            if let Some(child) = chain.last()
                && let Some(child_start) = child.start_time_token
                && parent_start > child_start
            {
                return unverified_inspection(
                    format!(
                        "non-monotonic start_time_token at PID {cur_pid} hop {hop} (parent {parent_start} > child {child_start})"
                    ),
                    chain,
                );
            }
        }

        if hop > 0 && expected_uid != 0 && info.uid != expected_uid {
            if info.uid == 0 {
                return clean_inspection(chain, expected_uid);
            }
            return unverified_inspection(
                format!(
                    "unexpected foreign UID {} at PID {cur_pid} hop {hop}",
                    info.uid
                ),
                chain,
            );
        }

        match inspector.read_origin_trace(cur_pid) {
            Ok(Some(trace)) => {
                return PeerAncestryInspection {
                    verdict: PeerTraceInspection::FoundTrace(trace),
                    chain,
                    all_hops_env_clean: false,
                    orphan_reauth_candidate: None,
                };
            }
            Ok(None) => {}
            Err(env_err) => {
                return unverified_inspection(
                    format!("failed reading PID {cur_pid} environment at hop {hop}: {env_err}"),
                    chain,
                );
            }
        }

        // Re-verify process identity after reading environment to detect mid-walk PID recycling or
        // binary replacement; require a concrete start_time_token so missing tokens fail closed.
        match inspector.read_info(cur_pid) {
            Ok(post_info)
                if info.start_time_token.is_some()
                    && post_info.uid == info.uid
                    && post_info.ppid == info.ppid
                    && post_info.start_time_token == info.start_time_token
                    && post_info.exe_path == info.exe_path => {}
            Ok(_) => {
                return unverified_inspection(
                    format!(
                        "PID {cur_pid} identity mutated or lacked start_time_token during hop {hop} environment check"
                    ),
                    chain,
                );
            }
            Err(recheck_err) => {
                return unverified_inspection(
                    format!(
                        "failed re-verifying PID {cur_pid} at hop {hop} after env check: {recheck_err}"
                    ),
                    chain,
                );
            }
        }

        let next_pid = info.ppid;
        chain.push(info);
        cur_pid = next_pid;
    }

    unverified_inspection(
        format!(
            "process ancestry exceeded {MAX_PEER_ANCESTOR_HOPS} hops without reaching verified root"
        ),
        chain,
    )
}

/// Inspect OS process environment and layered ancestry of `peer_pid` up to
/// `MAX_PEER_ANCESTOR_HOPS` (`8`) ancestors, returning detailed ancestry metadata (`ADR-0027`).
pub fn inspect_peer_process_ancestry(peer_pid: u32) -> PeerAncestryInspection {
    #[cfg(target_os = "macos")]
    let platform = OsPlatform::MacOs;
    #[cfg(target_os = "linux")]
    let platform = OsPlatform::Linux;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = peer_pid;
        return PeerAncestryInspection {
            verdict: PeerTraceInspection::Unverified("OS peer inspection unsupported".to_string()),
            chain: Vec::new(),
            all_hops_env_clean: false,
            orphan_reauth_candidate: None,
        };
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let extra_roots = load_admin_trusted_session_roots();
        let mut inspector = LiveOsInspector;
        let expected_uid = current_euid();
        let home = cortex_sys::uid::home_dir_for_uid(expected_uid);
        inspect_ancestry_detailed_with_home(
            peer_pid,
            std::process::id(),
            expected_uid,
            platform,
            &extra_roots,
            home.as_deref(),
            &mut inspector,
        )
    }
}

/// Inspect OS process environment and layered ancestry of `peer_pid` up to
/// `MAX_PEER_ANCESTOR_HOPS` (`8`) ancestors for `CORTEX_ORIGIN_TRACE_ID` (`#15`, `C2`).
pub fn inspect_peer_process_origin_trace(peer_pid: u32) -> PeerTraceInspection {
    inspect_peer_process_ancestry(peer_pid).verdict
}

/// Inspect the current process and its OS ancestors, returning detailed ancestry metadata
/// (`ADR-0027`). Checks `CORTEX_ORIGIN_TRACE_ID` in the current process environment first so
/// `FoundTrace` always takes precedence over any ancestor state.
pub fn inspect_current_process_ancestry() -> PeerAncestryInspection {
    if let Some(val) = std::env::var_os(ORIGIN_TRACE_ENV_KEY) {
        let trimmed = val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return PeerAncestryInspection {
                verdict: PeerTraceInspection::FoundTrace(trimmed),
                chain: Vec::new(),
                all_hops_env_clean: false,
                orphan_reauth_candidate: None,
            };
        }
    }
    inspect_peer_process_ancestry(std::process::id())
}

/// Inspect the current process and its OS ancestors, preserving `Unverified` failures so callers
/// never fail open on 9-hop chains, PID-1 reparenting, or `> 256 KiB` ancestor environments.
pub fn inspect_current_process_quarantine() -> PeerTraceInspection {
    inspect_current_process_ancestry().verdict
}

/// Shared fail-closed subagent quarantine check (`#2`, `#25`, `#30`, `C2`).
/// Returns `Ok(())` ONLY when `CORTEX_ORIGIN_TRACE_ID` is absent in the current process and
/// verified absent across a trusted OS process ancestry.
pub fn ensure_human_non_subagent_process(cmd_label: &str) -> Result<(), String> {
    match inspect_current_process_quarantine() {
        PeerTraceInspection::Clean => Ok(()),
        PeerTraceInspection::FoundTrace(trace) => Err(format!(
            "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={trace}) cannot invoke `{cmd_label}`."
        )),
        PeerTraceInspection::Unverified(reason) => Err(format!(
            "SelfCorroborationForbidden: unable to verify non-subagent ancestry for `{cmd_label}` ({reason})."
        )),
    }
}

/// Inspect the current process and its OS ancestors for `CORTEX_ORIGIN_TRACE_ID` (`#8`, `#15`).
pub fn inspect_current_process_origin_trace() -> Option<String> {
    match inspect_current_process_quarantine() {
        PeerTraceInspection::FoundTrace(trace) => Some(trace),
        PeerTraceInspection::Unverified(reason) => {
            Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}"))
        }
        PeerTraceInspection::Clean => None,
    }
}

/// Inspect the current process and its OS ancestors for Tier-C `PROVISIONAL`-only client flows
/// (`mcp-stdio`, `recall`, `ingest-hook`), deriving strictly from
/// `classify_peer_ancestry_tier(&inspect_current_process_ancestry())` (`ADR-20261222-29EB87`).
///
/// Returns `None` for both `VerifiedHumanParent` and `CleanEnvOrphan` (letting the daemon and
/// live offline grant classifiers enforce Tier-B `ReauthSessionAttestation` independently),
/// `Some(trace_id)` for `QuarantinedSubagent`, and `Some("__unverified_ancestry__:<reason>")`
/// for `Unverified`.
pub fn inspect_current_process_tier_c_origin_trace() -> Option<String> {
    let inspection = inspect_current_process_ancestry();
    match classify_peer_ancestry_tier(&inspection) {
        PeerAncestryTier::VerifiedHumanParent | PeerAncestryTier::CleanEnvOrphan { .. } => None,
        PeerAncestryTier::QuarantinedSubagent { trace_id } => Some(trace_id),
        PeerAncestryTier::Unverified { reason } => {
            Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}"))
        }
    }
}

/// Fail-closed Tier-C process gate for `PROVISIONAL`-only agent inputs (`cortex_teach_rule`,
/// `cortex_request_access`) derived from `classify_peer_ancestry_tier(&inspect_current_process_ancestry())`
/// (`ADR-20261222-29EB87`).
pub fn ensure_tier_c_provisional_process(cmd_label: &str) -> Result<(), String> {
    let inspection = inspect_current_process_ancestry();
    match classify_peer_ancestry_tier(&inspection) {
        PeerAncestryTier::VerifiedHumanParent | PeerAncestryTier::CleanEnvOrphan { .. } => Ok(()),
        PeerAncestryTier::QuarantinedSubagent { trace_id } => Err(format!(
            "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={trace_id}) cannot invoke `{cmd_label}`."
        )),
        PeerAncestryTier::Unverified { reason } => Err(format!(
            "SelfCorroborationForbidden: unable to verify clean process ancestry for `{cmd_label}` ({reason})."
        )),
    }
}
