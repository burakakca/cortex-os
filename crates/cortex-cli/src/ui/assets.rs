//! Zero-CDN embedded dark-mode HTML/CSS assets for `cortex ui`.

#![forbid(unsafe_code)]

pub use super::assets_js::APP_JS;

pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CORTEX-OS Admin Console</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2128;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border)}
.brand{font-weight:700;color:var(--acc)}
.csrf-box{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
input,button,select,textarea{background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font:inherit}
button{cursor:pointer;background:#21262d}
button:hover{border-color:var(--acc)}
button.ok{border-color:var(--ok);color:var(--ok)}
button.bad{border-color:var(--bad);color:var(--bad)}
button.warn{border-color:var(--warn);color:var(--warn)}
nav{display:flex;flex-wrap:wrap;gap:8px;padding:10px 20px;border-bottom:1px solid var(--border);background:var(--panel)}
nav button.active{border-color:var(--acc);color:var(--acc)}
main{padding:20px;max-width:1360px;margin:0 auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px}
.k{color:var(--muted);font-size:12px}
.v{font-size:20px;font-weight:700;margin-top:4px;word-break:break-word}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:16px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
th{color:var(--muted);font-size:12px}
tr.selected{background:var(--panel2)}
.pill{display:inline-block;padding:2px 6px;border-radius:4px;border:1px solid var(--border);font-size:11px;margin-right:4px}
.pill.ok{border-color:var(--ok);color:var(--ok)}
.pill.warn{border-color:var(--warn);color:var(--warn)}
.pill.bad{border-color:var(--bad);color:var(--bad)}
.status-msg{margin:8px 0 14px;padding:8px 12px;border-radius:6px;background:var(--panel);border:1px solid var(--border)}
.notice{margin:0 0 14px;padding:10px 12px;border-radius:6px;background:var(--panel2);border:1px solid var(--warn);color:var(--fg);font-size:13px}
.split{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(340px,1fr);gap:16px;align-items:start}
@media(max-width:980px){.split{grid-template-columns:1fr}}
.drawer{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;position:sticky;top:12px}
.drawer h3{margin:0 0 10px;font-size:15px;color:var(--acc)}
.drawer pre{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;white-space:pre-wrap;word-break:break-word;max-height:280px;overflow:auto;margin:6px 0 12px}
.rel-list{list-style:none;padding:0;margin:6px 0 12px}
.rel-list li{padding:6px 8px;border:1px solid var(--border);border-radius:6px;margin-bottom:6px;background:var(--bg);font-size:12px}
.btn-row{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.modal-backdrop{position:fixed;inset:0;background:rgba(1,4,9,0.75);display:flex;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:18px;width:100%;max-width:560px;max-height:90vh;overflow:auto}
.modal h3{margin:0 0 10px;color:var(--acc)}
.field{margin-bottom:12px}
.field label{display:block;color:var(--muted);font-size:12px;margin-bottom:4px}
.field input,.field select,.field textarea{width:100%}
.code-box{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:8px;font-size:12px;white-space:pre-wrap;word-break:break-all}
.hidden{display:none}
</style>
</head>
<body>
<header>
  <div class="brand">CORTEX-OS Local Admin Console</div>
  <div class="csrf-box">
    <label for="csrfInput" class="k">X-Cortex-CSRF:</label>
    <input id="csrfInput" type="password" size="34" placeholder="Paste stdout CSRF token and press Enter" autocomplete="off">
    <button id="saveCsrfBtn" type="button">Set Token</button>
    <button id="refreshBtn" type="button">Refresh</button>
  </div>
</header>
<nav id="tabs">
  <button data-tab="overview" class="active">Overview</button>
  <button data-tab="hitl">HITL Queue</button>
  <button data-tab="nodes">Nodes</button>
  <button data-tab="rules">Rules</button>
  <button data-tab="grants">Grants</button>
  <button data-tab="shadow">Shadow Buffer</button>
  <button data-tab="adr-health">ADR Health</button>
  <button data-tab="policy">Policy Lock</button>
  <button data-tab="events">Violations &amp; Events</button>
  <button data-tab="finops">FinOps</button>
</nav>
<main>
  <div id="statusBar" class="status-msg hidden"></div>
  <section id="view"></section>
</main>
<div id="hitlModalBackdrop" class="modal-backdrop hidden" role="dialog" aria-modal="true">
  <div id="hitlModal" class="modal"></div>
</div>
<script src="/app.js"></script>
</body>
</html>
"#;
