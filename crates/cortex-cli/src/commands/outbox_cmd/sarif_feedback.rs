//! SARIF `2.1.0` candidate staging for `cortex feedback --from-sarif`.

#![forbid(unsafe_code)]

use cortex_core::sarif::{decode_sarif_artifact_uri_to_rel_path, is_non_violation_sarif_rule_id};
use cortex_core::{EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};
use rusqlite::params;
use serde_json::{Value, json};

pub(super) fn stage_sarif_feedback_candidates(
    conn: &rusqlite::Connection,
    ns: &str,
    model_id: &str,
    now_iso: &str,
    doc: &Value,
) -> usize {
    let mut staged_count = 0usize;
    let Some(runs) = doc.get("runs").and_then(Value::as_array) else {
        return 0;
    };
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for res in results {
            let level = res
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .trim()
                .to_ascii_lowercase();
            if level == "none" || level == "pass" {
                continue;
            }
            let rule_id = res
                .get("ruleId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown-rule");
            if is_non_violation_sarif_rule_id(rule_id) {
                continue;
            }
            let msg = res
                .pointer("/message/text")
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_uri = res
                .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            let uri = decode_sarif_artifact_uri_to_rel_path(raw_uri, "unknown");
            let line = res
                .pointer("/locations/0/physicalLocation/region/startLine")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1);
            let dismissed = res
                .get("suppressions")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || res
                    .pointer("/properties/dismissed")
                    .and_then(Value::as_bool)
                    == Some(true);
            let fp = blake3::hash(format!("{rule_id}:{uri}:{line}:{msg}").as_bytes()).to_hex();
            let short = &fp.as_str()[..12];
            let outbox_id = format!("OUTBOX-SARIF-{short}");
            let cand_uid = format!("PROV-SARIF-{}", short.to_ascii_uppercase());
            let payload = json!({
                "source": "sarif_feedback",
                "rule_id": rule_id,
                "uri": uri,
                "line": line,
                "dismissed": dismissed,
                "message": msg,
            })
            .to_string();
            let _ = conn.execute(
                "INSERT OR IGNORE INTO outbox_queue (outbox_id, namespace, event_type, payload_json, sensitivity, status, attempts, created_at, updated_at) VALUES (?1, ?2, 'RULE_CANDIDATE', ?3, 'local_only', 'PENDING', 0, ?4, ?4)",
                params![outbox_id, ns, payload, now_iso],
            );
            if cortex_core::db::get_node_by_namespace_and_uid(conn, ns, &cand_uid)
                .ok()
                .flatten()
                .is_none()
            {
                let _ = cortex_core::db::insert_node(
                    conn,
                    &NewNode {
                        uid: cand_uid,
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: format!("SARIF feedback candidate ({rule_id})"),
                        body: format!("[{rule_id}] {uri}:{line} (dismissed={dismissed}): {msg}"),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some(model_id.to_string()),
                        valid_from: now_iso.to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: now_iso.to_string(),
                    },
                );
            }
            staged_count += 1;
        }
    }
    staged_count
}
