//! Startup model-drift reconciliation and stderr label sanitization helpers for [`crate::CortexEngine`].

#![forbid(unsafe_code)]

use rusqlite::Connection;

pub(crate) fn sanitize_stderr_label(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Atomically reconcile `cortex_meta.model_id` inside `BEGIN IMMEDIATE` and purge stale
/// `shadow_rule_candidates` rows when opening under a mismatched neural E5 embedder.
pub(crate) fn reconcile_model_id_and_purge_shadow_on_drift(
    conn: &Connection,
    active_model_id: &str,
    is_neural_e5: bool,
) -> anyhow::Result<usize> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> rusqlite::Result<(usize, String)> {
        // Re-read `cortex_meta.model_id` inside `BEGIN IMMEDIATE` so concurrent
        // openers racing on a model upgrade never wipe freshly staged rows written
        // under the new neural model.
        let live_model_id: String = conn.query_row(
            "SELECT model_id FROM cortex_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        if live_model_id == active_model_id {
            return Ok((0, live_model_id));
        }
        let deleted = if is_neural_e5 {
            conn.execute("DELETE FROM shadow_rule_candidates", [])?
        } else {
            0
        };
        conn.execute(
            "UPDATE cortex_meta SET model_id = ?1 WHERE id = 1",
            rusqlite::params![active_model_id],
        )?;
        Ok((deleted, live_model_id))
    })();
    match tx_res {
        Ok((deleted, prev_model_id)) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err.into());
            }
            if deleted > 0 {
                eprintln!(
                    "cortex-core: purged {deleted} shadow_rule_candidates row(s) after neural model_id change ({} -> {})",
                    sanitize_stderr_label(&prev_model_id),
                    sanitize_stderr_label(active_model_id),
                );
            }
            Ok(deleted)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err.into())
        }
    }
}
