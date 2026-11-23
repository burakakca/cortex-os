//! Zero-CDN embedded dark-mode HTML/CSS/JS SPA assets for `cortex ui` (`#9`, `#10`).

#![forbid(unsafe_code)]

pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CORTEX-OS Admin Console</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border)}
.brand{font-weight:700;color:var(--acc)}
.csrf-box{display:flex;gap:8px;align-items:center}
input,button,select{background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font:inherit}
button{cursor:pointer;background:#21262d}
button:hover{border-color:var(--acc)}
button.ok{border-color:var(--ok);color:var(--ok)}
button.bad{border-color:var(--bad);color:var(--bad)}
nav{display:flex;gap:8px;padding:10px 20px;border-bottom:1px solid var(--border);background:var(--panel)}
nav button.active{border-color:var(--acc);color:var(--acc)}
main{padding:20px;max-width:1280px;margin:0 auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px}
.k{color:var(--muted);font-size:12px}
.v{font-size:20px;font-weight:700;margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-size:12px}
.pill{display:inline-block;padding:2px 6px;border-radius:4px;border:1px solid var(--border);font-size:11px}
.status-msg{margin:8px 0;padding:8px 12px;border-radius:6px;background:var(--panel);border:1px solid var(--border)}
.hidden{display:none}
</style>
</head>
<body>
<header>
  <div class="brand">CORTEX-OS Local Admin Console (127.0.0.1)</div>
  <div class="csrf-box">
    <label for="csrfInput" class="k">X-Cortex-CSRF:</label>
    <input id="csrfInput" type="password" size="34" placeholder="Paste stdout CSRF token" autocomplete="off">
    <button id="saveCsrfBtn">Set Token</button>
    <button id="refreshBtn">Refresh</button>
  </div>
</header>
<nav id="tabs">
  <button data-tab="overview" class="active">Overview</button>
  <button data-tab="hitl">HITL Queue</button>
  <button data-tab="nodes">Nodes</button>
  <button data-tab="rules">Rules</button>
  <button data-tab="events">Violations &amp; Events</button>
  <button data-tab="finops">FinOps</button>
</nav>
<main>
  <div id="statusBar" class="status-msg hidden"></div>
  <section id="view"></section>
</main>
<script src="/app.js"></script>
</body>
</html>
"#;

pub const APP_JS: &str = r##"(() => {
  let activeTab = "overview";
  // Keep CSRF token strictly in ephemeral JS closure memory (never Web Storage).
  let csrfToken = "";
  const csrfInput = document.getElementById("csrfInput");
  const statusBar = document.getElementById("statusBar");
  const view = document.getElementById("view");

  function showStatus(msg, isErr) {
    statusBar.textContent = msg;
    statusBar.style.borderColor = isErr ? "var(--bad)" : "var(--ok)";
    statusBar.classList.remove("hidden");
  }

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function makeTable(headers, rows) {
    const tbl = document.createElement("table");
    const thead = document.createElement("thead");
    const tr = document.createElement("tr");
    headers.forEach((h) => tr.appendChild(el("th", h)));
    thead.appendChild(tr);
    tbl.appendChild(thead);
    const tbody = document.createElement("tbody");
    rows.forEach((r) => {
      const row = document.createElement("tr");
      r.forEach((cell) => {
        const td = document.createElement("td");
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = cell === undefined || cell === null ? "" : String(cell);
        row.appendChild(td);
      });
      tbody.appendChild(row);
    });
    tbl.appendChild(tbody);
    return tbl;
  }

  async function apiGet(path) {
    if (!csrfToken) throw new Error("Set X-Cortex-CSRF token from terminal stdout first.");
    const res = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { "X-Cortex-CSRF": csrfToken },
    });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  async function apiPost(path, body) {
    if (!csrfToken) throw new Error("Set X-Cortex-CSRF token from terminal stdout first.");
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Cortex-CSRF": csrfToken,
      },
      body: JSON.stringify(body),
    });
    const txt = await res.text();
    if (!res.ok) throw new Error(txt);
    return JSON.parse(txt);
  }

  async function handleHitlAction(mutationId, isReject) {
    try {
      const actionKind = isReject ? "reject" : "approve";
      const targetSensitivity = "local_only";
      const ch = await apiPost("/api/hitl/challenge", {
        mutation_id: mutationId,
        action_kind: actionKind,
        target_sensitivity: targetSensitivity,
      });
      const reviewer = window.prompt("Reviewer ID:", "local_human_tty") || "local_human_tty";
      const pin = window.prompt(
        "Enter the 4-digit PIN printed to controlling /dev/tty (challenge " +
          ch.challenge_hex.slice(0, 12) +
          "...):",
        ""
      );
      if (!pin) return;
      if (isReject) {
        const reason = window.prompt("Rejection reason:", "rejected in admin UI") || "rejected";
        const out = await apiPost("/api/hitl/reject", {
          mutation_id: mutationId,
          challenge_hex: ch.challenge_hex,
          reviewer_id: reviewer,
          auth_kind: "tty_pin",
          proof_payload: pin.trim(),
          reason,
        });
        showStatus("Rejected " + out.mutation_id + " (" + out.status + ")", false);
      } else {
        const out = await apiPost("/api/hitl/promote", {
          mutation_id: mutationId,
          challenge_hex: ch.challenge_hex,
          reviewer_id: reviewer,
          auth_kind: "tty_pin",
          proof_payload: pin.trim(),
          target_sensitivity: targetSensitivity,
        });
        showStatus(
          "Mutation " + out.mutation_id + ": " + out.status + " (" + out.approvals_count + "/" + out.required_quorum + ")",
          false
        );
      }
      await render();
    } catch (e) {
      showStatus("HITL action failed: " + e.message, true);
    }
  }

  async function render() {
    view.replaceChildren();
    if (!csrfToken) {
      showStatus("Paste X-Cortex-CSRF token from terminal stdout and click Set Token.", false);
      return;
    }
    try {
      if (activeTab === "overview") {
        const ov = await apiGet("/api/overview");
        const grid = el("div", null, "grid");
        [
          ["Active Nodes", ov.active_nodes],
          ["Provisional", ov.provisional_nodes],
          ["Deprecated", ov.deprecated_nodes],
          ["Pending HITL", ov.pending_hitl_count],
          ["Rules", ov.rules_count],
          ["ADRs", ov.adr_count],
          ["Next WAL Seq", ov.next_wal_seq],
          ["Schema", ov.schema_version],
        ].forEach(([k, v]) => {
          const c = el("div", null, "card");
          c.appendChild(el("div", k, "k"));
          c.appendChild(el("div", v, "v"));
          grid.appendChild(c);
        });
        view.appendChild(grid);
      } else if (activeTab === "hitl") {
        const items = await apiGet("/api/hitl");
        view.appendChild(
          makeTable(
            ["Mutation", "Target UID", "Action", "Risk", "Approvals", "Actor", "Reason", "Controls"],
            items.map((it) => {
              const box = el("div");
              const appBtn = el("button", "Approve", "ok");
              appBtn.onclick = () => handleHitlAction(it.mutation_id, false);
              const rejBtn = el("button", "Reject", "bad");
              rejBtn.style.marginLeft = "6px";
              rejBtn.onclick = () => handleHitlAction(it.mutation_id, true);
              box.appendChild(appBtn);
              box.appendChild(rejBtn);
              return [
                it.mutation_id,
                it.target_uid + " (r" + it.target_rev_seq + ")",
                it.requested_action,
                it.target_reversibility,
                it.approvals_count,
                it.actor,
                it.reason,
                box,
              ];
            })
          )
        );
      } else if (activeTab === "nodes") {
        const nodes = await apiGet("/api/nodes");
        view.appendChild(
          makeTable(
            ["UID", "Type", "Epistemic", "Stage", "Sensitivity", "WAL", "Title"],
            nodes.map((n) => [
              n.uid,
              n.node_type,
              n.epistemic_status,
              n.stage_status,
              n.sensitivity,
              n.wal_seq,
              n.title,
            ])
          )
        );
      } else if (activeTab === "rules") {
        const rules = await apiGet("/api/rules");
        view.appendChild(
          makeTable(
            ["ID", "Kind", "Severity", "Source", "Summary"],
            rules.map((r) => [r.id, r.kind, r.severity, r.source_path, r.summary])
          )
        );
      } else if (activeTab === "events") {
        const data = await apiGet("/api/events");
        view.appendChild(el("h3", "Violation Heatmap"));
        view.appendChild(
          makeTable(
            ["Rule / UID", "Harness", "Denials", "Total Events"],
            (data.heatmap || []).map((h) => [h.rule_or_uid, h.harness, h.denials, h.total_events])
          )
        );
        view.appendChild(el("h3", "Recent Governance Events"));
        view.appendChild(
          makeTable(
            ["Time", "Harness", "Kind", "Decision", "Exit", "Target"],
            (data.events || []).map((e) => [
              e.created_at,
              e.harness,
              e.event_kind,
              e.decision,
              e.exit_code,
              e.rule_or_uid || "-",
            ])
          )
        );
      } else if (activeTab === "finops") {
        const rep = await apiGet("/api/finops");
        const st = rep.token_stats || {};
        const grid = el("div", null, "grid");
        [
          ["Invocations", st.total_invocations || 0],
          ["Estimated Tokens", st.total_estimated_tokens || 0],
          ["Saved Tokens (Dedup)", st.total_saved_tokens_dedup || 0],
          ["Est. USD Saved (@$3/1M)", "$" + Number(rep.estimated_usd_saved_at_3_per_m || 0).toFixed(4)],
          ["Governance Denials", st.governance_denials || 0],
        ].forEach(([k, v]) => {
          const c = el("div", null, "card");
          c.appendChild(el("div", k, "k"));
          c.appendChild(el("div", v, "v"));
          grid.appendChild(c);
        });
        view.appendChild(grid);
        view.appendChild(
          makeTable(
            ["Surface", "Invocations", "Estimated Tokens", "Saved Dedup", "Truncated"],
            (rep.top_surfaces || []).map((s) => [
              s.surface,
              s.invocations,
              s.estimated_tokens,
              s.saved_tokens_dedup,
              s.truncated_count,
            ])
          )
        );
      }
    } catch (e) {
      showStatus("Error: " + e.message, true);
    }
  }

  document.getElementById("saveCsrfBtn").onclick = () => {
    csrfToken = csrfInput.value.trim();
    csrfInput.value = "";
    showStatus("X-Cortex-CSRF token loaded into page memory.", false);
    render();
  };
  document.getElementById("refreshBtn").onclick = render;
  document.querySelectorAll("#tabs button").forEach((btn) => {
    btn.onclick = () => {
      activeTab = btn.dataset.tab;
      document.querySelectorAll("#tabs button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      render();
    };
  });
  render();
})();
"##;
