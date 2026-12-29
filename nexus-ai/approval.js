/* Approval Center: human review & remediation planning only.
 * Never executes, applies, or deploys any proposed patch.
 */
document.addEventListener("DOMContentLoaded", () => {
  const API = window.NEXUS_API;
  const anchor = document.querySelector(".real-bar");
  if (!anchor) return;

  anchor.insertAdjacentHTML(
    "afterend",
    '<div class="stats-row glass real-bar approval-toolbar">' +
      '<button type="button" class="btn-ghost" id="demoBtn">Run Level 2 demo (simulated)</button>' +
      '<button type="button" class="btn-ghost" id="histBtn">Approval history</button>' +
      '<span class="approval-gate-note">Read-only planning gate · zero auto-execution</span>' +
      "</div>" +
      '<article class="diag-card glass" id="approvalCard" hidden></article>'
  );

  const card = document.getElementById("approvalCard");
  const authFetch = (path, opts) =>
    window.NEXUS_AUTH ? window.NEXUS_AUTH.fetch(path, opts) : fetch(API + path, Object.assign({ credentials: "include" }, opts));

  const add = (parent, tag, text, cls) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = text;
    parent.appendChild(el);
    return el;
  };

  const api = async (path, opts) => {
    const r = await authFetch(path, opts);
    let body = {};
    const ct = r.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      body = await r.json().catch(() => ({}));
    } else {
      const txt = await r.text().catch(() => "");
      body = { detail: txt || `HTTP ${r.status}` };
    }
    if (!r.ok) {
      if (r.status === 401 && window.NEXUS_AUTH && !window.NEXUS_AUTH.isAuthenticated()) {
        window.NEXUS_AUTH.openLogin("Please sign in to access approval packages.");
      }
      throw new Error(typeof body.detail === "string" ? body.detail : `Request failed (HTTP ${r.status})`);
    }
    return body;
  };

  const fail = (e) => {
    card.hidden = false;
    const prev = card.querySelector(".approval-error-box");
    if (prev) prev.remove();
    const box = add(card, "div", "Error: " + (e && e.message ? e.message : String(e)), "warn-banner approval-error-box");
    card.prepend(box);
  };

  function renderValue(parent, v) {
    if (Array.isArray(v)) {
      if (!v.length) {
        add(parent, "p", "None", "approval-muted");
        return;
      }
      const ul = add(parent, "ul", null, "alt-list approval-list");
      v.forEach((item) => {
        const li = add(ul, "li");
        if (item && typeof item === "object") renderValue(li, item);
        else add(li, "span", String(item));
      });
      return;
    }
    if (v && typeof v === "object") {
      const grid = add(parent, "div", null, "approval-kv-grid");
      Object.entries(v).forEach(([k, x]) => {
        const row = add(grid, "div", null, "approval-kv-row");
        add(row, "span", k, "approval-kv-key");
        const valWrap = add(row, "div", null, "approval-kv-val");
        if (typeof x === "string" && x.includes("@@")) {
          add(valWrap, "pre", x, "code-pre approval-diff");
        } else if (Array.isArray(x) || (x && typeof x === "object")) {
          renderValue(valWrap, x);
        } else {
          add(valWrap, "span", String(x));
        }
      });
      return;
    }
    const text = String(v);
    if (text.includes("@@") || text.includes("PROPOSAL (rule-generated")) {
      add(parent, "pre", text, "code-pre approval-diff");
    } else {
      const p = add(parent, "p", text, "approval-text");
      p.style.whiteSpace = "pre-wrap";
    }
  }

  function statusBadgeClass(status) {
    if (status === "APPROVED" || status === "READY_FOR_TEST") return "sev-badge";
    if (status === "REJECTED" || status === "INTEGRITY_FAILURE" || String(status).includes("INVALIDATED")) return "sev-badge critical";
    if (status === "WAITING FOR HUMAN APPROVAL" || status === "CHANGES REQUESTED" || status === "APPROVAL EXPIRED" || status === "REVOKED") return "sev-badge high";
    return "sev-badge uncertain";
  }

  function render(p) {
    card.hidden = false;
    card.textContent = "";

    const head = add(card, "div", null, "diag-head approval-head");
    const left = add(head, "div");
    add(left, "span", `Human Approval Center · ${p.id}`, "diag-kicker");
    add(left, "h2", p.package["Root cause diagnosis"] || "Remediation Review Package", "diag-title");
    add(head, "span", p.status, statusBadgeClass(p.status));

    add(card, "p", p.notice, "approval-notice");

    const banner = add(card, "div", "Checking authentication mode...", "approval-auth-banner");
    api("/auth-mode")
      .then((m) => {
        const user = window.NEXUS_AUTH && window.NEXUS_AUTH.getUser();
        if (m.mode === "account" && user) {
          banner.textContent = `Authenticated reviewer: ${user.name} (${user.role}). Decisions are signed into the hash-chained audit ledger.`;
          banner.classList.add("is-verified");
        } else if (m.mode === "demo") {
          banner.textContent = "DEMO MODE: decisions are NOT authenticated (NEXUS_DEMO_MODE=1). Do not use in production.";
          banner.classList.add("is-warn");
        } else if (m.mode === "static-token") {
          banner.textContent = "STATIC TOKEN MODE: enter your configured reviewer token below to decide.";
          banner.classList.add("is-warn");
        } else {
          banner.textContent = "APPROVALS DISABLED: create an account or set NEXUS_DEMO_MODE=1 for local demos.";
          banner.classList.add("is-warn");
        }
      })
      .catch(() => {
        banner.textContent = "Could not verify authentication mode.";
      });

    // Evidence classification chips (DIRECT, SUPPORTING, INDIRECT, CONTEXTUAL, CONTRADICTORY, SYNTHETIC)
    const evClass = p.package["Evidence classification"];
    if (evClass && typeof evClass === "object" && Object.keys(evClass).length) {
      const box = add(card, "div", null, "approval-ev-class");
      add(box, "div", "Evidence Classification", "mini-label");
      const grid = add(box, "div", null, "ev-class-grid");
      Object.entries(evClass).forEach(([bucket, items]) => {
        const grp = add(grid, "div", null, `ev-class-card is-${bucket.toLowerCase()}`);
        add(grp, "span", `${bucket} (${items.length})`, "ev-class-tag");
        items.forEach((line) => add(grp, "div", line, "ev-class-line"));
      });
    }

    // Structured expandable package sections
    Object.entries(p.package).forEach(([k, v], i) => {
      if (k === "Evidence classification" || k === "Human approval status") return;
      const d = add(card, "details", null, "approval-section");
      if (k === "Proposed patch" || k === "Recommended remediation" || k === "Risk assessment" || i === 0) {
        d.open = k === "Proposed patch" || k === "Recommended remediation";
      }
      add(d, "summary", k);
      const body = add(d, "div", null, "approval-section-body");
      renderValue(body, v);
    });

    // Append-only Audit history
    const auditDetails = add(card, "details", null, "approval-section");
    add(auditDetails, "summary", "Audit History (Append-Only Hash Chain)");
    const auditBody = add(auditDetails, "div", "Loading audit ledger...", "approval-section-body");
    api(`/approvals/${p.id}/events`)
      .then((a) => {
        auditBody.textContent = "";
        add(
          auditBody,
          "div",
          a.chain_intact ? "SHA-256 hash chain verified intact." : "WARNING: audit hash chain integrity check FAILED!",
          a.chain_intact ? "approval-chain-ok" : "approval-chain-bad"
        );
        const list = add(auditBody, "div", null, "timeline");
        a.events.forEach((e) => {
          const item = add(list, "div", null, "tl-item");
          add(item, "span", null, "tl-dot");
          const who = e.decision
            ? `${e.decision.reviewer} (${e.decision.authenticated ? "authenticated" : "unauthenticated"})`
            : e.actor || "system";
          const trans = e.previous ? `${e.previous} → ${e.status}` : e.status;
          add(
            item,
            "span",
            `${new Date(e.time * 1000).toLocaleString()} · ${trans} · ${who} · #${(e.hash || "").slice(0, 12)}`
          );
        });
      })
      .catch((err) => {
        auditBody.textContent = "Could not load audit history: " + err.message;
      });

    // Decision Controls
    const controls = add(card, "div", null, "approval-decision-box");
    add(controls, "div", "Record Human Decision", "mini-label");
    if (p.patch_sha256) {
      add(controls, "code", `Patch SHA-256: ${p.patch_sha256}`, "diag-loc");
    }

    const signedUser = window.NEXUS_AUTH && window.NEXUS_AUTH.getUser();
    const formRow = add(controls, "div", null, "approval-inputs");
    const nameInput = add(formRow, "input", null, "auth-input");
    nameInput.placeholder = "Reviewer name";
    if (signedUser) {
      nameInput.value = signedUser.name;
      nameInput.readOnly = true;
    }
    const noteInput = add(formRow, "input", null, "auth-input");
    noteInput.placeholder = "Review comment / rationale";
    const tokenInput = add(formRow, "input", null, "auth-input");
    tokenInput.type = "password";
    tokenInput.placeholder = "Reviewer token (static mode only)";
    if (signedUser) tokenInput.hidden = true;

    const btnRow = add(controls, "div", null, "approval-btn-row");
    const live = ["APPROVED", "READY_FOR_TEST"].includes(p.status);
    const canApprove = !window.NEXUS_AUTH || window.NEXUS_AUTH.canApprove();
    const canChanges = !window.NEXUS_AUTH || window.NEXUS_AUTH.canRequestChanges();

    [
      ["Approve", "approve", canApprove],
      ["Reject", "reject", canApprove],
      ["Request changes", "changes", canChanges],
      ["Revoke approval", "revoke", canApprove],
      ["Ready for test", "ready", canApprove],
      ["Close", "close", canApprove],
    ].forEach(([label, decision, roleAllowed]) => {
      const b = add(btnRow, "button", label, "btn-ghost");
      b.type = "button";
      const stateBlocked =
        ["CLOSED", "INTEGRITY_FAILURE"].includes(p.status) ||
        (decision === "revoke"
          ? !live
          : decision === "ready"
          ? p.status !== "APPROVED"
          : decision === "close"
          ? !(live || ["REJECTED", "REVOKED"].includes(p.status))
          : live || p.status === "REJECTED");
      b.disabled = stateBlocked || !roleAllowed;
      if (!roleAllowed) b.title = "Your role does not permit this action";
      b.addEventListener("click", async () => {
        const reviewerName = nameInput.value.trim();
        if (reviewerName.length < 2) {
          return fail(new Error("Enter your reviewer name (2+ characters)."));
        }
        b.disabled = true;
        try {
          const headers = { "Content-Type": "application/json" };
          if (tokenInput.value) headers["X-Reviewer-Token"] = tokenInput.value;
          const updated = await api("/approvals/" + encodeURIComponent(p.id), {
            method: "POST",
            headers,
            body: JSON.stringify({
              decision,
              reviewer: reviewerName,
              comment: noteInput.value.trim(),
              patch_sha256: p.patch_sha256,
              expected_status: p.status,
            }),
          });
          render(updated);
        } catch (err) {
          fail(err);
          b.disabled = stateBlocked || !roleAllowed;
        }
      });
    });

    const dlBtn = add(btnRow, "button", "Download approval report (.md)", "btn-ghost");
    dlBtn.type = "button";
    dlBtn.addEventListener("click", async () => {
      try {
        const r = await authFetch(`/approvals/${encodeURIComponent(p.id)}/report`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${p.id}-approval.md`;
        a.click();
        URL.revokeObjectURL(url);
      } catch (err) {
        fail(err);
      }
    });
  }

  window.NEXUS_APPROVAL = {
    show: (id) => api("/approvals/" + encodeURIComponent(id)).then(render, fail),
  };

  document.getElementById("demoBtn").addEventListener("click", () => {
    api("/demo", { method: "POST" })
      .then((r) => {
        if (!r.sessions || !r.sessions.length) throw new Error("Demo did not produce an investigation session.");
        return window.NEXUS_REAL.run(r.sessions[0]);
      })
      .catch(fail);
  });

  document.getElementById("histBtn").addEventListener("click", () => {
    api("/approvals")
      .then((list) => {
        card.hidden = false;
        card.textContent = "";
        add(card, "h2", "Investigation & Approval History", "diag-title");
        if (!list.length) {
          add(card, "p", "No investigations recorded yet.", "approval-muted");
          return;
        }
        const wrap = add(card, "div", null, "approval-hist-list");
        list.forEach((x) => {
          const b = add(
            wrap,
            "button",
            `${new Date(x.created * 1000).toLocaleString()} · ${x.status} · ${x.cause}`,
            "holo-list-item approval-hist-item"
          );
          b.type = "button";
          b.addEventListener("click", () => window.NEXUS_APPROVAL.show(x.id));
        });
      })
      .catch(fail);
  });
});
