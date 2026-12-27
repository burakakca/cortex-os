//! Zero-CDN client JavaScript for `cortex ui` (DOM `textContent`-only, zero `innerHTML`,
//! zero `window.prompt`, zero Web Storage persistence, single-use `#bootstrap=` exchange,
//! HITL review drawer, inline approval modal with sensitivity toggle, and WebAuthn passkeys).

#![forbid(unsafe_code)]

pub const APP_JS: &str = r##"(() => {
  let activeTab = "overview";
  // Keep CSRF token strictly in ephemeral JS closure memory (never cookies or browser storage).
  let csrfToken = "";
  let selectedHitlId = null;
  let cachedPolicy = null;
  let renderSeq = 0;

  const csrfInput = document.getElementById("csrfInput");
  const statusBar = document.getElementById("statusBar");
  const view = document.getElementById("view");
  const modalBackdrop = document.getElementById("hitlModalBackdrop");
  const modalBox = document.getElementById("hitlModal");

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

  function renderEnforcesCell(enforces) {
    const items = Array.isArray(enforces)
      ? enforces.map((u) => String(u || "").trim()).filter(Boolean)
      : [];
    if (!items.length) return "-";
    const wrap = el("span");
    items.forEach((uid) => wrap.appendChild(el("span", uid, "pill")));
    return wrap;
  }

  function renderEnforcementBadgePill(badge, status) {
    const label = badge || status || "-";
    const cls =
      status === "enforced_in_ci"
        ? "pill ok"
        : status === "advisory"
          ? "pill warn"
          : "pill";
    return el("span", label, cls);
  }

  function makeTable(headers, rows, rowClickHandlers) {
    const tbl = document.createElement("table");
    const thead = document.createElement("thead");
    const tr = document.createElement("tr");
    headers.forEach((h) => tr.appendChild(el("th", h)));
    thead.appendChild(tr);
    tbl.appendChild(thead);
    const tbody = document.createElement("tbody");
    rows.forEach((r, idx) => {
      const row = document.createElement("tr");
      if (rowClickHandlers && rowClickHandlers[idx]) {
        const cfg = rowClickHandlers[idx];
        if (cfg.selected) row.className = "selected";
        if (cfg.onClick) {
          row.style.cursor = "pointer";
          row.onclick = cfg.onClick;
        }
      }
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

  function b64uEncode(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function b64uDecode(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function apiGet(path) {
    if (!csrfToken) throw new Error("Set X-Cortex-CSRF token from terminal stdout first.");
    const res = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { "X-Cortex-CSRF": csrfToken },
    });
    const txt = await res.text();
    if (!res.ok) throw new Error(txt);
    return JSON.parse(txt);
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

  async function loadPolicyContext() {
    try {
      cachedPolicy = await apiGet("/api/policy");
    } catch (_) {
      cachedPolicy = null;
    }
    return cachedPolicy;
  }

  function shellSafeArg(raw) {
    const s = String(raw || "");
    if (/^[A-Za-z0-9_.:-]+$/.test(s)) return s;
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }

  function escapeVisibleForReview(raw) {
    const s = String(raw || "");
    let out = "";
    let hidden = 0;
    for (const ch of s) {
      const cp = ch.codePointAt(0);
      const isControl =
        (cp <= 0x1f && cp !== 0x0a && cp !== 0x09) ||
        (cp >= 0x7f && cp <= 0x9f);
      const isBidiOrInvisible =
        cp === 0x00ad ||
        cp === 0x061c ||
        (cp >= 0x200b && cp <= 0x200f) ||
        (cp >= 0x2028 && cp <= 0x202e) ||
        cp === 0x2060 ||
        (cp >= 0x2066 && cp <= 0x2069) ||
        cp === 0xfeff ||
        (cp >= 0xe0000 && cp <= 0xe0fff);
      if (isControl || isBidiOrInvisible) {
        hidden += 1;
        out += "<U+" + cp.toString(16).toUpperCase().padStart(4, "0") + ">";
      } else {
        out += ch;
      }
    }
    return { text: out, hidden };
  }

  function closeModal() {
    modalBox.replaceChildren();
    modalBackdrop.classList.add("hidden");
  }

  modalBackdrop.onclick = (e) => {
    if (e.target === modalBackdrop) closeModal();
  };
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !modalBackdrop.classList.contains("hidden")) {
      closeModal();
    }
  });

  function parseRelatedCandidates(raw) {
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (_) {
      return [{ uid: "raw", title: String(raw), kind: "unparsed", cosine: 0 }];
    }
  }

  function buildHitlReviewDrawer(item) {
    const drawer = el("div", null, "drawer");
    if (!item) {
      drawer.appendChild(el("h3", "HITL Review Drawer"));
      drawer.appendChild(el("div", "Select a pending mutation to inspect full review evidence.", "k"));
      return drawer;
    }
    drawer.appendChild(el("h3", "Review: " + item.mutation_id));
    const meta = el("div", null, "field");
    meta.appendChild(el("span", item.requested_action, "pill"));
    meta.appendChild(el("span", item.target_reversibility, "pill warn"));
    meta.appendChild(el("span", "approvals: " + item.approvals_count, "pill"));
    drawer.appendChild(meta);

    drawer.appendChild(el("div", "Target UID: " + item.target_uid + " (rev " + item.target_rev_seq + ")", "k"));
    drawer.appendChild(el("div", "Actor: " + item.actor + " | Created: " + item.created_at, "k"));
    if (item.supersedes_uid) {
      drawer.appendChild(el("div", "Supersedes UID: " + item.supersedes_uid, "pill warn"));
    }

    const escTitle = escapeVisibleForReview(item.target_title || "(empty)");
    const escReason = escapeVisibleForReview(item.reason || "(empty)");
    const escBody = escapeVisibleForReview(item.target_body || "(empty)");
    const totalHidden = escTitle.hidden + escReason.hidden + escBody.hidden;
    if (totalHidden > 0) {
      drawer.appendChild(
        el(
          "div",
          "WARNING: " + totalHidden + " hidden/control/Bidi character(s) detected and rendered visibly as <U+XXXX>.",
          "notice"
        )
      );
    }

    drawer.appendChild(el("div", "Target Title", "k"));
    drawer.appendChild(el("pre", escTitle.text));

    drawer.appendChild(el("div", "Reason", "k"));
    drawer.appendChild(el("pre", escReason.text));

    drawer.appendChild(el("div", "Target Body", "k"));
    drawer.appendChild(el("pre", escBody.text));

    const related = parseRelatedCandidates(item.related_candidates_json);
    if (related.length > 0) {
      const hasConflict = related.some((c) => {
        const k = String(c.kind || "").toLowerCase();
        return k.includes("constitutional") || k.includes("conflict") || k.includes("shadow_variant");
      });
      if (hasConflict) {
        drawer.appendChild(
          el(
            "div",
            "Review warning: related evidence includes constitutional, ADR unit conflict, or shadow-variant entries.",
            "notice"
          )
        );
      }
      drawer.appendChild(el("div", "Related Review Evidence (" + related.length + ")", "k"));
      const ul = el("ul", null, "rel-list");
      related.forEach((c) => {
        const li = el("li");
        const kind = c.kind ? "[" + c.kind + "] " : "";
        const score = typeof c.cosine === "number" ? " (cos=" + c.cosine.toFixed(2) + ")" : "";
        const relTitle = escapeVisibleForReview(c.title || "").text;
        li.textContent = kind + (c.uid || "?") + score + ": " + relTitle;
        ul.appendChild(li);
      });
      drawer.appendChild(ul);
    }

    const btns = el("div", null, "btn-row");
    const appBtn = el("button", "Approve...", "ok");
    appBtn.onclick = () => openHitlModal(item, false);
    const rejBtn = el("button", "Reject...", "bad");
    rejBtn.onclick = () => openHitlModal(item, true);
    btns.appendChild(appBtn);
    btns.appendChild(rejBtn);
    drawer.appendChild(btns);
    return drawer;
  }

  async function openHitlModal(item, isReject) {
    const policy = cachedPolicy || (await loadPolicyContext());
    const teamMode = Boolean(policy && policy.team_mode);
    let creds = [];
    try {
      const wa = await apiGet("/api/webauthn/credentials");
      creds = Array.isArray(wa.credentials) ? wa.credentials : [];
    } catch (_) {
      creds = [];
    }

    modalBox.replaceChildren();
    modalBox.appendChild(
      el("h3", (isReject ? "Reject HITL Mutation: " : "Approve HITL Mutation: ") + item.mutation_id)
    );
    modalBox.appendChild(
      el(
        "div",
        "Target: " + item.target_uid + " (rev " + item.target_rev_seq + ") — " + (item.target_title || ""),
        "k"
      )
    );

    const isPromote = !isReject && item.requested_action === "PROMOTE_TEACH_RULE";
    let sensSelect = null;
    if (isPromote) {
      const fSens = el("div", null, "field");
      fSens.appendChild(el("label", "Target Sensitivity (bound to challenge)"));
      sensSelect = el("select");
      const optLocal = el("option", "local_only (default — isolated from cloud agents)");
      optLocal.value = "local_only";
      const optShare = el("option", "shareable (visible to cloud agents)");
      optShare.value = "shareable";
      sensSelect.appendChild(optLocal);
      sensSelect.appendChild(optShare);
      fSens.appendChild(sensSelect);
      modalBox.appendChild(fSens);
    }

    const fMethod = el("div", null, "field");
    fMethod.appendChild(el("label", "Verification Method"));
    const methodSelect = el("select");
    if (!teamMode) {
      const optPin = el("option", "/dev/tty 4-digit PIN (solo repo)");
      optPin.value = "tty_pin";
      methodSelect.appendChild(optPin);
    }
    const optWa = el("option", "WebAuthn Passkey (UP + UV hardware/biometric)");
    optWa.value = "webauthn";
    methodSelect.appendChild(optWa);
    fMethod.appendChild(methodSelect);
    modalBox.appendChild(fMethod);

    if (teamMode) {
      const notice = el("div", null, "notice");
      notice.textContent =
        "Team governance (_genesis/maintainers.toml) is active: unsigned /dev/tty PIN is disabled even at quorum 1. Use a registered WebAuthn passkey below or Ed25519 SSHSIG on the CLI.";
      modalBox.appendChild(notice);
    }

    const fRev = el("div", null, "field");
    fRev.appendChild(el("label", "Reviewer / Maintainer ID"));
    const revInput = el("input");
    revInput.type = "text";
    revInput.value = teamMode && creds.length > 0 ? creds[0].maintainer_id : "local_human_tty";
    fRev.appendChild(revInput);
    modalBox.appendChild(fRev);

    let reasonInput = null;
    if (isReject) {
      const fReas = el("div", null, "field");
      fReas.appendChild(el("label", "Rejection Reason"));
      reasonInput = el("input");
      reasonInput.type = "text";
      reasonInput.value = "rejected in admin UI";
      fReas.appendChild(reasonInput);
      modalBox.appendChild(fReas);
    }

    const pinSection = el("div", null, "field");
    const challengeInfo = el("div", "Click 'Request /dev/tty PIN Challenge' to print a 4-digit PIN to your terminal.", "k");
    const pinInput = el("input");
    pinInput.type = "password";
    pinInput.placeholder = "4-digit PIN from controlling /dev/tty";
    pinInput.autocomplete = "off";
    pinSection.appendChild(challengeInfo);
    pinSection.appendChild(pinInput);
    modalBox.appendChild(pinSection);

    const waSection = el("div", null, "field");
    if (window.location.hostname !== "localhost") {
      const hostTip = el("div", null, "notice");
      hostTip.textContent =
        "Browser WebAuthn passkeys typically require http://localhost:" +
        window.location.port +
        " (IP literals cannot act as WebAuthn rpId). Open http://localhost:" +
        window.location.port +
        " and paste X-Cortex-CSRF from terminal stdout, or use CLI SSHSIG.";
      waSection.appendChild(hostTip);
    }
    const matchingCreds = creds.filter((c) => c.rp_id === window.location.hostname);
    waSection.appendChild(
      el(
        "div",
        matchingCreds.length > 0
          ? "Registered passkeys for " + window.location.hostname + ": " +
              matchingCreds.map((c) => c.label + " (" + c.maintainer_id + ")").join(", ")
          : "No passkeys matching rp_id='" + window.location.hostname + "' found in webauthn_creds.json (total stored: " + creds.length + ").",
        "k"
      )
    );
    const cliFallback = el("div", null, "code-box");
    function updateCliFallback() {
      const midArg = shellSafeArg(item.mutation_id);
      if (isReject) {
        cliFallback.textContent =
          "CLI SSHSIG fallback: cortex reject " + midArg + " --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'";
      } else {
        const sensFlag = sensSelect && sensSelect.value === "shareable" ? " --sensitivity shareable" : "";
        cliFallback.textContent =
          "CLI SSHSIG fallback: cortex approve " + midArg + " --reviewer <HANDLE> --sign-key <SSH_KEY>" + sensFlag;
      }
    }
    updateCliFallback();
    waSection.appendChild(cliFallback);
    modalBox.appendChild(waSection);

    const modalStatus = el("div", "", "k");
    modalBox.appendChild(modalStatus);

    let activeChallenge = null;
    const reqPinBtn = el("button", "Request /dev/tty PIN Challenge", "warn");
    const submitBtn = el("button", isReject ? "Confirm Reject" : "Confirm Approve", isReject ? "bad" : "ok");
    const cancelBtn = el("button", "Cancel");
    cancelBtn.onclick = closeModal;

    function syncMethodUi() {
      const isWa = methodSelect.value === "webauthn";
      pinSection.classList.toggle("hidden", isWa);
      reqPinBtn.classList.toggle("hidden", isWa);
      waSection.classList.toggle("hidden", !isWa);
      if (isWa && revInput.value.trim() === "local_human_tty") {
        const picked = matchingCreds[0] || creds[0];
        if (picked && picked.maintainer_id) revInput.value = picked.maintainer_id;
      }
      submitBtn.textContent = isWa
        ? isReject
          ? "Sign & Reject with Passkey"
          : "Sign & Approve with Passkey"
        : isReject
        ? "Confirm Reject"
        : "Confirm Approve";
    }
    methodSelect.onchange = () => {
      activeChallenge = null;
      syncMethodUi();
    };
    if (sensSelect) {
      sensSelect.onchange = () => {
        activeChallenge = null;
        updateCliFallback();
        challengeInfo.textContent = "Sensitivity changed — request a new /dev/tty PIN challenge before confirming.";
      };
    }
    syncMethodUi();

    reqPinBtn.onclick = async () => {
      try {
        modalStatus.textContent = "";
        const targetSensitivity = sensSelect ? sensSelect.value : "local_only";
        const ch = await apiPost("/api/hitl/challenge", {
          mutation_id: item.mutation_id,
          action_kind: isReject ? "reject" : "approve",
          target_sensitivity: targetSensitivity,
        });
        if (!ch.tty_pin_required) {
          activeChallenge = null;
          challengeInfo.textContent =
            "Controlling /dev/tty PIN is unavailable for this session (quorum > 1, team mode, or detached terminal). Use a WebAuthn passkey or CLI SSHSIG.";
          modalStatus.textContent = "TTY PIN challenge not issued by server.";
          return;
        }
        activeChallenge = ch;
        challengeInfo.textContent =
          "Challenge " +
          activeChallenge.challenge_hex.slice(0, 12) +
          "... issued (60s TTL). Enter the 4-digit PIN printed to your terminal /dev/tty.";
        pinInput.focus();
      } catch (e) {
        modalStatus.textContent = "Challenge error: " + e.message;
      }
    };

    submitBtn.onclick = async () => {
      try {
        const targetSensitivity = sensSelect ? sensSelect.value : "local_only";
        const reviewer = revInput.value.trim() || "local_human_tty";
        if (methodSelect.value === "webauthn") {
          if (!navigator.credentials || typeof navigator.credentials.get !== "function") {
            throw new Error("WebAuthn navigator.credentials.get is unavailable in this browser context.");
          }
          const ch = await apiPost("/api/hitl/challenge", {
            mutation_id: item.mutation_id,
            action_kind: isReject ? "reject" : "approve",
            target_sensitivity: targetSensitivity,
          });
          const allowCredentials = matchingCreds.map((c) => ({
            type: "public-key",
            id: b64uDecode(c.credential_id_b64u),
          }));
          const publicKey = {
            challenge: new TextEncoder().encode(ch.challenge_hex),
            rpId: window.location.hostname,
            userVerification: "required",
            timeout: 55000,
          };
          if (allowCredentials.length > 0) publicKey.allowCredentials = allowCredentials;
          const assertion = await navigator.credentials.get({ publicKey });
          if (!assertion || !assertion.response) {
            throw new Error("Passkey assertion was cancelled.");
          }
          const payload = JSON.stringify({
            credential_id: b64uEncode(assertion.rawId),
            client_data_json: b64uEncode(assertion.response.clientDataJSON),
            authenticator_data: b64uEncode(assertion.response.authenticatorData),
            signature: b64uEncode(assertion.response.signature),
          });
          if (isReject) {
            const out = await apiPost("/api/hitl/reject", {
              mutation_id: item.mutation_id,
              challenge_hex: ch.challenge_hex,
              reviewer_id: reviewer,
              auth_kind: "webauthn_veto",
              proof_payload: payload,
              reason: (reasonInput && reasonInput.value.trim()) || "rejected via passkey",
            });
            closeModal();
            showStatus("Rejected " + out.mutation_id + " (" + out.status + ")", false);
          } else {
            const out = await apiPost("/api/hitl/promote", {
              mutation_id: item.mutation_id,
              challenge_hex: ch.challenge_hex,
              reviewer_id: reviewer,
              auth_kind: "webauthn",
              proof_payload: payload,
              target_sensitivity: targetSensitivity,
            });
            closeModal();
            showStatus(
              "Mutation " + out.mutation_id + ": " + out.status + " (" + out.approvals_count + "/" + out.required_quorum + ", sensitivity=" + out.sensitivity + ")",
              false
            );
          }
        } else {
          if (!activeChallenge) {
            throw new Error("Request a /dev/tty PIN challenge first.");
          }
          const pin = pinInput.value.trim();
          if (!pin) throw new Error("Enter the 4-digit PIN printed to your terminal.");
          if (isReject) {
            const out = await apiPost("/api/hitl/reject", {
              mutation_id: item.mutation_id,
              challenge_hex: activeChallenge.challenge_hex,
              reviewer_id: reviewer,
              auth_kind: "tty_pin",
              proof_payload: pin,
              reason: (reasonInput && reasonInput.value.trim()) || "rejected in admin UI",
            });
            closeModal();
            showStatus("Rejected " + out.mutation_id + " (" + out.status + ")", false);
          } else {
            const out = await apiPost("/api/hitl/promote", {
              mutation_id: item.mutation_id,
              challenge_hex: activeChallenge.challenge_hex,
              reviewer_id: reviewer,
              auth_kind: "tty_pin",
              proof_payload: pin,
              target_sensitivity: targetSensitivity,
            });
            closeModal();
            showStatus(
              "Mutation " + out.mutation_id + ": " + out.status + " (" + out.approvals_count + "/" + out.required_quorum + ", sensitivity=" + out.sensitivity + ")",
              false
            );
          }
        }
        await render(false);
      } catch (e) {
        modalStatus.textContent = "Action failed: " + e.message;
      }
    };

    const submitOnEnter = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitBtn.click();
      }
    };
    pinInput.addEventListener("keydown", submitOnEnter);
    if (reasonInput) reasonInput.addEventListener("keydown", submitOnEnter);

    const actions = el("div", null, "btn-row");
    actions.appendChild(reqPinBtn);
    actions.appendChild(submitBtn);
    actions.appendChild(cancelBtn);
    modalBox.appendChild(actions);
    modalBackdrop.classList.remove("hidden");
    if (methodSelect.value === "tty_pin") reqPinBtn.focus();
    else revInput.focus();
  }

  async function render(preserveStatus) {
    const mySeq = ++renderSeq;
    view.replaceChildren();
    if (!csrfToken) {
      if (!preserveStatus) {
        showStatus("Paste X-Cortex-CSRF token from terminal stdout and press Enter (or open the one-time login link).", false);
      }
      return;
    }
    try {
      if (activeTab === "overview") {
        const ov = await apiGet("/api/overview");
        if (mySeq !== renderSeq) return;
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
        if (mySeq !== renderSeq) return;
        if (items.length === 0) {
          view.appendChild(el("div", "No pending HITL mutations.", "card"));
          return;
        }
        const hasRedacted = items.some(
          (it) =>
            it.target_title === "[REDACTED: local_only]" ||
            it.target_body === "[REDACTED: local_only]"
        );
        if (hasRedacted) {
          view.appendChild(
            el(
              "div",
              "H12 browser isolation active: local_only pending HITL content is redacted in browser DOMs. Review full unredacted text on /dev/tty via `cortex tui` or `cortex approve <MUTATION_ID>`.",
              "notice"
            )
          );
        }
        let selected = items.find((it) => it.mutation_id === selectedHitlId) || items[0];
        selectedHitlId = selected.mutation_id;
        const split = el("div", null, "split");
        const listPane = el("div");
        const handlers = items.map((it) => ({
          selected: it.mutation_id === selected.mutation_id,
          onClick: () => {
            selectedHitlId = it.mutation_id;
            render(false);
          },
        }));
        listPane.appendChild(
          makeTable(
            ["Mutation", "Target UID", "Title", "Action", "Risk", "Approvals", "Controls"],
            items.map((it) => {
              const box = el("div");
              const appBtn = el("button", "Approve", "ok");
              appBtn.onclick = (e) => {
                e.stopPropagation();
                selectedHitlId = it.mutation_id;
                openHitlModal(it, false);
              };
              const rejBtn = el("button", "Reject", "bad");
              rejBtn.style.marginLeft = "6px";
              rejBtn.onclick = (e) => {
                e.stopPropagation();
                selectedHitlId = it.mutation_id;
                openHitlModal(it, true);
              };
              box.appendChild(appBtn);
              box.appendChild(rejBtn);
              return [
                it.mutation_id,
                it.target_uid + " (r" + it.target_rev_seq + ")",
                it.target_title || "-",
                it.requested_action,
                it.target_reversibility,
                it.approvals_count,
                box,
              ];
            }),
            handlers
          )
        );
        split.appendChild(listPane);
        split.appendChild(buildHitlReviewDrawer(selected));
        view.appendChild(split);
      } else if (activeTab === "nodes") {
        const nodes = await apiGet("/api/nodes");
        if (mySeq !== renderSeq) return;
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
        if (mySeq !== renderSeq) return;
        view.appendChild(
          makeTable(
            ["ID", "Kind", "Severity", "Enforces", "Source", "Summary"],
            rules.map((r) => [
              r.id,
              r.kind,
              r.severity,
              renderEnforcesCell(r.enforces),
              r.source_path,
              r.summary,
            ])
          )
        );
      } else if (activeTab === "grants") {
        const data = await apiGet("/api/grants");
        if (mySeq !== renderSeq) return;
        if (data.status && data.status !== "ok") {
          view.appendChild(
            el(
              "div",
              "Grant store status: " + data.status + (data.detail ? " — " + data.detail : ""),
              "notice"
            )
          );
        }
        if (data.redacted_h12 || data.redacted_tier2b) {
          view.appendChild(
            el(
              "div",
              "H12 browser isolation active: grant reasons and Tier-2B/non-workspace target paths are redacted. Inspect and approve grants on /dev/tty via `cortex inbox` or `cortex grant approve <ID>`.",
              "notice"
            )
          );
        }
        view.appendChild(el("h3", "Pending Tier-2 Access Requests (" + (data.pending || []).length + ")"));
        view.appendChild(
          makeTable(
            ["Request ID", "Tier", "Capability", "Target", "Duration", "Expires", "CLI Command"],
            (data.pending || []).map((r) => [
              r.request_id,
              r.tier,
              r.capability,
              r.target,
              r.suggested_duration,
              r.expires_at,
              "cortex grant approve " + shellSafeArg(r.request_id) + (String(r.tier).toLowerCase().includes("sensitive") ? " --ack-secret-risk" : ""),
            ])
          )
        );
        view.appendChild(el("h3", "Active & Overdue Grants (" + (data.active || []).length + ")"));
        view.appendChild(
          makeTable(
            ["Grant ID", "Status", "Tier", "Capability", "Target", "Duration", "Due / Expires"],
            (data.active || []).map((g) => [
              g.grant_id,
              g.status,
              g.tier,
              g.capability,
              g.target,
              g.duration_label,
              g.expires_or_review_at,
            ])
          )
        );
      } else if (activeTab === "shadow") {
        const data = await apiGet("/api/shadow");
        if (mySeq !== renderSeq) return;
        if (data.redacted) {
          view.appendChild(
            el(
              "div",
              "H12 browser isolation active: raw user-transcript shadow excerpts are redacted in browser DOMs. Inspect full text on /dev/tty via `cortex consolidate --show-shadow <ID>`.",
              "notice"
            )
          );
        }
        const grid = el("div", null, "grid");
        [
          ["Corroborated (hits >= 2)", data.corroborated_count || 0],
          ["Single-Hit", data.single_hit_count || 0],
          ["Total Active", (data.candidates || []).length],
        ].forEach(([k, v]) => {
          const c = el("div", null, "card");
          c.appendChild(el("div", k, "k"));
          c.appendChild(el("div", v, "v"));
          grid.appendChild(c);
        });
        view.appendChild(grid);
        view.appendChild(
          makeTable(
            ["Candidate ID", "Hits", "Trust", "Score", "Expires", "Excerpt", "CLI Inspect"],
            (data.candidates || []).map((c) => [
              c.candidate_id,
              c.hit_count,
              c.verified ? "verified" : "unverified",
              Number(c.decision_score || 0).toFixed(2),
              c.expires_at,
              c.excerpt,
              "cortex consolidate --show-shadow " + shellSafeArg(c.candidate_id),
            ])
          )
        );
      } else if (activeTab === "adr-health") {
        const rep = await apiGet("/api/adr-health");
        if (mySeq !== renderSeq) return;
        const s = rep.summary || {};
        const badges = rep.enforcement_badges || [];
        const findings = rep.findings || [];
        const grid = el("div", null, "grid");
        [
          ["Status", rep.ok ? "OK" : "FAILED"],
          ["Total ADRs", s.total_files || 0],
          ["Active Sealed", s.active_sealed_adrs || 0],
          ["Provisional", s.provisional_adrs || 0],
          ["Enforced in CI", s.enforced_in_ci_adrs || 0],
          ["Advisory", s.advisory_enforced_adrs || 0],
          ["Errors", s.error_count || 0],
          ["Warnings", s.warning_count || 0],
          ["DB Sync", s.db_sync_status || "-"],
          ["SCIP", s.scip_status || "-"],
        ].forEach(([k, v]) => {
          const c = el("div", null, "card");
          c.appendChild(el("div", k, "k"));
          c.appendChild(el("div", v, "v"));
          grid.appendChild(c);
        });
        view.appendChild(grid);
        if (badges.length) {
          view.appendChild(el("h3", "Enforcement Badges (" + badges.length + ")"));
          view.appendChild(
            makeTable(
              ["UID", "Badge", "Blocking Rules", "Advisory Rules"],
              badges.map((b) => [
                b.uid,
                renderEnforcementBadgePill(b.badge, b.status),
                (b.enforcing_rules || []).join(", ") || "-",
                (b.advisory_rules || []).join(", ") || "-",
              ])
            )
          );
        }
        view.appendChild(el("h3", "Findings (" + findings.length + ")"));
        view.appendChild(
          makeTable(
            ["Severity", "Code", "UID", "Path", "Message"],
            findings.map((f) => [
              f.severity,
              f.code,
              f.uid || "-",
              f.path || "-",
              f.message,
            ])
          )
        );
      } else if (activeTab === "policy") {
        const pol = await apiGet("/api/policy");
        if (mySeq !== renderSeq) return;
        cachedPolicy = pol;
        const lock = pol.policy_lock || {};
        const quorumText =
          pol.quorum_two_way_door == null || pol.quorum_one_way_door == null
            ? "UNSATISFIABLE"
            : pol.quorum_two_way_door + " / " + pol.quorum_one_way_door;
        const grid = el("div", null, "grid");
        [
          ["Policy Lock", lock.present ? (lock.verified ? "VERIFIED" : "TAMPERED") : "Absent"],
          ["Schema", lock.schema_version || "-"],
          ["Team Mode", pol.team_mode ? "Enabled" : "Solo"],
          ["Active Maintainers", pol.active_maintainers_count || 0],
          ["Quorum (2-way / 1-way)", quorumText],
          ["Browser H12 Isolation", pol.local_endpoint_verified ? "Verified Local" : "Redacted (Default)"],
        ].forEach(([k, v]) => {
          const c = el("div", null, "card");
          c.appendChild(el("div", k, "k"));
          c.appendChild(el("div", v, "v"));
          grid.appendChild(c);
        });
        view.appendChild(grid);
        if (lock.error) {
          view.appendChild(el("div", "Policy lock verification error: " + lock.error, "notice"));
        }
        if (pol.maintainers_error) {
          view.appendChild(el("div", "Maintainers verification error: " + pol.maintainers_error, "notice"));
        }
        if (lock.effective_controls) {
          view.appendChild(el("h3", "Effective Policy Controls"));
          const pre = el("pre", JSON.stringify(lock.effective_controls, null, 2), "code-box");
          view.appendChild(pre);
        }
        if ((pol.maintainers || []).length > 0) {
          view.appendChild(el("h3", "Maintainers"));
          view.appendChild(
            makeTable(
              ["ID", "Name", "Role", "Active"],
              pol.maintainers.map((m) => [m.id, m.name, m.role, m.active ? "yes" : "no"])
            )
          );
        }
      } else if (activeTab === "events") {
        const data = await apiGet("/api/events");
        if (mySeq !== renderSeq) return;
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
        if (mySeq !== renderSeq) return;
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
      if (mySeq !== renderSeq) return;
      showStatus("Error: " + e.message, true);
    }
  }

  function applyCsrfFromInput() {
    const val = csrfInput.value.trim();
    if (!val) return;
    csrfToken = val;
    csrfInput.value = "";
    cachedPolicy = null;
    showStatus("X-Cortex-CSRF token loaded into page memory.", false);
    render(false);
  }

  document.getElementById("saveCsrfBtn").onclick = applyCsrfFromInput;
  csrfInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      applyCsrfFromInput();
    }
  });
  document.getElementById("refreshBtn").onclick = () => {
    cachedPolicy = null;
    render(false);
  };
  document.querySelectorAll("#tabs button").forEach((btn) => {
    btn.onclick = () => {
      activeTab = btn.dataset.tab;
      document.querySelectorAll("#tabs button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      render(false);
    };
  });

  async function bootstrapFromHash() {
    const rawHash = window.location.hash || "";
    if (!rawHash.startsWith("#bootstrap=")) return false;
    // Immediately scrub any #bootstrap=... fragment before any network call.
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    const m = /^#bootstrap=([0-9a-f]{64})$/.exec(rawHash);
    if (!m) {
      showStatus("Invalid one-time login link; paste X-Cortex-CSRF token from terminal stdout.", true);
      csrfInput.focus();
      return true;
    }
    try {
      const res = await fetch("/api/auth/bootstrap", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nonce: m[1] }),
      });
      if (!res.ok) {
        if (!csrfToken) {
          showStatus("One-time login link expired or already used; paste X-Cortex-CSRF token from terminal stdout.", true);
          csrfInput.focus();
          return true;
        }
        return false;
      }
      const data = await res.json();
      if (!csrfToken && data && typeof data.csrf_token === "string" && data.csrf_token.length > 0) {
        csrfToken = data.csrf_token;
        showStatus("Authenticated via one-time login link (nonce burned).", false);
      }
      return false;
    } catch (e) {
      if (!csrfToken) {
        showStatus("One-time login exchange failed: " + e.message, true);
        csrfInput.focus();
        return true;
      }
      return false;
    }
  }

  (async () => {
    const hadBootstrapError = await bootstrapFromHash();
    await render(hadBootstrapError);
  })();
})();
"##;
