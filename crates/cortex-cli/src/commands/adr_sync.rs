//! Local `cortex adr stamp --staged --db` SQLite/HITL synchronization helper.

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::common::read_nofollow_utf8_bounded;
use crate::serve::monotonic_iso8601_after;
use cortex_core::{parse_markdown_adr, CortexEngine, EpistemicStatus, HitlAction, IndexedNode};
use std::path::Path;

pub fn sync_and_approve_locally_stamped_adr(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
) -> Result<(), String> {
    let existing_opt = {
        let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        cortex_core::db::get_node_by_uid(&conn, uid).map_err(|e| e.to_string())?
    };
    let sync_ts = existing_opt
        .as_ref()
        .map_or_else(|| now_iso.to_string(), |ex| monotonic_iso8601_after(&ex.valid_from));
    let synced = engine
        .sync_markdown_file(md_full_path, ns, &sync_ts)
        .map_err(|e| format!("sync_markdown_file failed: {e}"))?;
    let short_hex = short_nonce_hex();

    if synced.node.epistemic_status == EpistemicStatus::Provisional {
        let promo_ts = monotonic_iso8601_after(&synced.node.valid_from);
        let mutation_id = format!("HITL-ADR-{short_hex}");
        {
            let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
            cortex_core::db::request_hitl_mutation(
                &conn,
                &mutation_id,
                &synced.node.uid,
                synced.node.rev_seq,
                HitlAction::PromoteTeachRule,
                "local_human_adr_stamp",
                "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                &promo_ts,
            )
            .map_err(|e| e.to_string())?;
        }
        engine
            .approve_teach_rule(&mutation_id, &promo_ts, "Approved via local `cortex adr stamp --staged`")
            .map_err(|e| e.to_string())?;
    } else {
        let raw_md = read_nofollow_utf8_bounded(md_full_path, 1024 * 1024)?;
        let parsed = parse_markdown_adr(&raw_md)?;
        let new_body = if parsed.body.is_empty() { synced.node.body.clone() } else { parsed.body };
        let new_title = parsed
            .frontmatter
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| synced.node.title.clone());

        let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let has_hitl = cortex_core::db::has_approved_hitl_for_uid(&conn, &synced.node.uid)
            .map_err(|e| e.to_string())?;
        let content_changed = synced.node.title != new_title || synced.node.body != new_body;
        if !has_hitl || content_changed {
            let mod_ts = monotonic_iso8601_after(&synced.node.valid_from);
            let mutation_id = format!("HITL-ADR-MOD-{short_hex}");
            cortex_core::db::request_hitl_mutation(
                &conn,
                &mutation_id,
                &synced.node.uid,
                synced.node.rev_seq,
                HitlAction::ModifyConstitutional,
                "local_human_adr_stamp",
                "Local human developer re-stamped staged ADR (`cortex adr stamp --staged`)",
                &mod_ts,
            )
            .map_err(|e| e.to_string())?;
            cortex_core::db::approve_hitl_mutation(&conn, &mutation_id, &mod_ts)
                .map_err(|e| e.to_string())?;
            if content_changed {
                conn.execute(
                    "UPDATE nodes SET title = ?2, body = ?3, valid_from = ?4, updated_at = ?4, rev_seq = rev_seq + 1, change_reason = 'local_adr_stamp_refresh' WHERE uid = ?1",
                    rusqlite::params![synced.node.uid, new_title, new_body, mod_ts],
                )
                .map_err(|e| e.to_string())?;
                if let Ok(Some(updated)) = cortex_core::db::get_node_by_uid(&conn, &synced.node.uid) {
                    let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
                    let _ = engine.rcu().upsert_node(
                        Some(&conn),
                        IndexedNode::from_record(&updated),
                        vec,
                        &mod_ts,
                    );
                }
            }
        }
    }
    Ok(())
}
