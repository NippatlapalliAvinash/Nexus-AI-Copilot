/* NEXUS AI — Authentication, Session Persistence & Role-Aware Access Module.
 * Follows the existing dark glassmorphic NEXUS AI design language.
 * Keeps CSRF tokens in memory only; never stores passwords or raw secrets in localStorage.
 */
(function () {
  "use strict";

  const API = window.NEXUS_API;
  let session = {
    authenticated: false,
    user: null,
    csrf: null,
    token: null, // kept in memory only for non-cookie fallback if needed
    mode: "unknown",
    authRequired: false,
    registrationOpen: false,
    bootstrapOpen: false,
    hashAlgo: "scrypt",
    offlineSim: false,
  };
  let statusLoaded = false;

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === "class") node.className = v;
        else if (k === "hidden") node.hidden = Boolean(v);
        else node.setAttribute(k, v);
      });
    }
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  async function apiFetch(urlOrPath, opts) {
    const url = urlOrPath.startsWith("http") ? urlOrPath : API + urlOrPath;
    const options = Object.assign({ credentials: "include" }, opts || {});
    const headers = new Headers(options.headers || {});
    const method = (options.method || "GET").toUpperCase();
    if (session.csrf && method !== "GET" && method !== "HEAD" && !headers.has("X-CSRF-Token")) {
      headers.set("X-CSRF-Token", session.csrf);
    }
    if (session.token && !headers.has("Authorization") && !headers.has("X-Reviewer-Token")) {
      headers.set("Authorization", "Bearer " + session.token);
    }
    options.headers = headers;

    const res = await fetch(url, options);
    if (res.status === 401 && session.authRequired && session.authenticated) {
      session.authenticated = false;
      session.user = null;
      session.csrf = null;
      session.token = null;
      updateHeaderChip();
      openModal("Session expired. Please sign in again.", "login");
    }
    return res;
  }

  async function refreshStatus() {
    try {
      const res = await apiFetch("/auth/me", { method: "GET" });
      if (res.status === 404) {
        session.mode = "outdated";
        session.authRequired = false;
        statusLoaded = false;
        updateHeaderChip();
        return session;
      }
      if (!res.ok) throw new Error("Backend returned HTTP " + res.status);
      const data = await res.json();
      session.authenticated = Boolean(data.authenticated);
      session.user = data.user || null;
      session.csrf = data.csrf || session.csrf;
      session.mode = data.mode || "unconfigured";
      session.authRequired = Boolean(data.auth_required);
      session.registrationOpen = Boolean(data.registration_open);
      session.bootstrapOpen = Boolean(data.bootstrap_open);
      session.hashAlgo = data.hash_algo || "scrypt";
      statusLoaded = true;
    } catch (_err) {
      session.mode = "offline";
      session.authRequired = false;
      statusLoaded = false;
    }
    updateHeaderChip();
    return session;
  }

  function updateHeaderChip() {
    let wrap = $("authHeaderSlot");
    if (!wrap) {
      const actions = document.querySelector(".header-actions");
      if (!actions) return;
      wrap = el("div", { id: "authHeaderSlot", class: "auth-header-slot" });
      actions.prepend(wrap);
    }
    wrap.textContent = "";

    if (session.authenticated && session.user) {
      const badge = el("span", { class: "mono-chip is-teal auth-user-chip" }, `${session.user.name} · ${session.user.role}`);
      wrap.appendChild(badge);
      if (session.user.role === "admin") {
        const adm = el("button", { type: "button", class: "btn-header glass", id: "btnAdminUsers" }, "Accounts");
        adm.addEventListener("click", openAdminModal);
        wrap.appendChild(adm);
      }
      const out = el("button", { type: "button", class: "btn-header glass", id: "btnAuthLogout" }, "Sign out");
      out.addEventListener("click", logout);
      wrap.appendChild(out);
    } else if (session.offlineSim) {
      const chip = el("span", { class: "mono-chip" }, "Offline Sim");
      const btn = el("button", { type: "button", class: "btn-header glass", id: "btnAuthOpen" }, "Sign in");
      btn.addEventListener("click", () => openModal("", "login"));
      wrap.appendChild(chip);
      wrap.appendChild(btn);
    } else if (session.mode === "outdated") {
      const warn = el("span", { class: "mono-chip", title: "The server on " + API + " does not have V3 auth endpoints." }, "Old Backend");
      const btn = el("button", { type: "button", class: "btn-header glass", id: "btnAuthOpen" }, "Backend Info");
      btn.addEventListener("click", () => openModal("Outdated backend detected at " + API + ". Stop the older uvicorn process and launch the upgraded backend in nexus-ai/backend.", "login"));
      wrap.appendChild(warn);
      wrap.appendChild(btn);
    } else {
      const label = session.bootstrapOpen ? "Setup Admin" : "Sign in";
      const btn = el("button", { type: "button", class: "btn-header glass", id: "btnAuthOpen" }, label);
      btn.addEventListener("click", () => openModal("", session.bootstrapOpen ? "bootstrap" : "login"));
      wrap.appendChild(btn);
    }
  }

  function ensureModal() {
    let backdrop = $("authModal");
    if (backdrop) return backdrop;
    backdrop = el("div", { id: "authModal", class: "modal-backdrop auth-modal-backdrop", hidden: true });
    backdrop.innerHTML = `
      <div class="modal-card glass auth-card" role="dialog" aria-modal="true" aria-labelledby="authModalTitle">
        <div class="modal-head">
          <div>
            <span class="diag-kicker" id="authModalKicker">NEXUS AI · Access Control</span>
            <h3 id="authModalTitle">Sign in to NEXUS AI</h3>
          </div>
          <button type="button" class="chat-close" id="authModalClose" aria-label="Close sign in">&times;</button>
        </div>
        <div class="modal-body auth-body">
          <p class="auth-msg" id="authModalMsg" hidden></p>
          <div class="mode-tabs auth-tabs" role="tablist">
            <button type="button" class="mode-tab is-active" data-auth-tab="login">Sign in</button>
            <button type="button" class="mode-tab" data-auth-tab="bootstrap" id="tabBootstrap" hidden>First Admin Setup</button>
            <button type="button" class="mode-tab" data-auth-tab="register" id="tabRegister" hidden>Create Account</button>
          </div>
          <form id="authForm" class="auth-form" autocomplete="off">
            <label class="auth-label">
              <span>Username</span>
              <input type="text" id="authUsername" class="auth-input" minlength="2" maxlength="80" required placeholder="e.g. priya.sre" />
            </label>
            <label class="auth-label">
              <span>Password</span>
              <input type="password" id="authPassword" class="auth-input" minlength="1" maxlength="200" required placeholder="Enter password" />
            </label>
            <p class="auth-hint" id="authHint"></p>
            <button type="submit" class="btn-ghost auth-submit" id="authSubmitBtn">Sign in</button>
          </form>
          <div class="auth-footer-actions">
            <button type="button" class="btn-ghost auth-alt-btn" id="btnOfflineSim" hidden>Continue in Offline Simulation Mode</button>
            <span class="auth-sec-note" id="authSecNote"></span>
          </div>
        </div>
      </div>
    `;
    document.body.appendChild(backdrop);

    let activeTab = "login";

    function setTab(tab) {
      activeTab = tab;
      backdrop.querySelectorAll("[data-auth-tab]").forEach((t) => {
        t.classList.toggle("is-active", t.dataset.authTab === tab);
      });
      const pw = $("authPassword");
      const title = $("authModalTitle");
      const submit = $("authSubmitBtn");
      const hint = $("authHint");
      if (tab === "bootstrap") {
        title.textContent = "Create First Admin Account";
        submit.textContent = "Create Admin & Sign In";
        pw.minLength = 12;
        pw.placeholder = "Minimum 12 characters";
        hint.textContent = "One-time setup: available only while zero accounts exist in the database. No default credentials are created.";
      } else if (tab === "register") {
        title.textContent = "Create Standard User Account";
        submit.textContent = "Create Account";
        pw.minLength = 12;
        pw.placeholder = "Minimum 12 characters";
        hint.textContent = "Self-registered accounts receive the standard 'user' role and cannot approve remediations.";
      } else {
        title.textContent = "Sign in to NEXUS AI";
        submit.textContent = "Sign in";
        pw.minLength = 1;
        pw.placeholder = "Enter password";
        hint.textContent = "Protected by rate-limited authentication (5 failed attempts lock for 15 minutes).";
      }
    }

    backdrop.querySelectorAll("[data-auth-tab]").forEach((t) => {
      t.addEventListener("click", () => setTab(t.dataset.authTab));
    });

    $("authModalClose").addEventListener("click", () => {
      if (session.authRequired && !session.authenticated && !session.offlineSim) return;
      backdrop.hidden = true;
    });

    $("btnOfflineSim").addEventListener("click", () => {
      session.offlineSim = true;
      backdrop.hidden = true;
      updateHeaderChip();
    });

    $("authForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const msg = $("authModalMsg");
      const submit = $("authSubmitBtn");
      const name = $("authUsername").value.trim();
      const password = $("authPassword").value;
      msg.hidden = true;
      msg.classList.remove("is-ok");
      submit.disabled = true;

      try {
        if (activeTab === "bootstrap" || activeTab === "register") {
          const endpoint = activeTab === "bootstrap" ? "/auth/bootstrap" : "/auth/register";
          const res = await apiFetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, password, role: "user" }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || "Account creation failed");
          // Immediately sign in after account creation
        }
        const loginRes = await apiFetch("/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name, password }),
        });
        const loginData = await loginRes.json().catch(() => ({}));
        if (!loginRes.ok) throw new Error(loginData.detail || "Sign-in failed");

        session.authenticated = true;
        session.user = { name: loginData.name, role: loginData.role, expires: loginData.expires };
        session.csrf = loginData.csrf || null;
        session.token = loginData.token || null;
        session.offlineSim = false;
        $("authPassword").value = "";
        await refreshStatus();
        backdrop.hidden = true;
        document.dispatchEvent(new CustomEvent("nexus:auth-changed", { detail: { user: session.user } }));
      } catch (err) {
        msg.textContent = err.message || "Authentication failed";
        msg.hidden = false;
      } finally {
        submit.disabled = false;
      }
    });

    backdrop._setTab = setTab;
    return backdrop;
  }

  function openModal(message, preferredTab) {
    const backdrop = ensureModal();
    $("tabBootstrap").hidden = !session.bootstrapOpen;
    $("tabRegister").hidden = !session.registrationOpen;
    $("authModalClose").hidden = session.authRequired && !session.authenticated && !session.offlineSim;
    $("btnOfflineSim").hidden = session.mode !== "offline" && session.authRequired;
    $("authSecNote").textContent =
      session.mode === "offline"
        ? "Backend API unreachable — Real Data Mode & authentication require the FastAPI server."
        : `Auth mode: ${session.mode} · Hash: ${session.hashAlgo}`;
    const msg = $("authModalMsg");
    if (message) {
      msg.textContent = message;
      msg.classList.remove("is-ok");
      msg.hidden = false;
    } else {
      msg.hidden = true;
    }
    backdrop._setTab(preferredTab || (session.bootstrapOpen ? "bootstrap" : "login"));
    backdrop.hidden = false;
    setTimeout(() => $("authUsername").focus(), 40);
  }

  async function logout() {
    try {
      await apiFetch("/logout", { method: "POST" });
    } catch (_err) {
      // Clear local session regardless of network hiccup
    }
    session.authenticated = false;
    session.user = null;
    session.csrf = null;
    session.token = null;
    updateHeaderChip();
    document.dispatchEvent(new CustomEvent("nexus:auth-changed", { detail: { user: null } }));
    if (session.authRequired) {
      openModal("You have signed out.", "login");
    }
  }

  async function openAdminModal() {
    let modal = $("adminUsersModal");
    if (!modal) {
      modal = el("div", { id: "adminUsersModal", class: "modal-backdrop", hidden: true });
      modal.innerHTML = `
        <div class="modal-card glass" role="dialog" aria-modal="true" aria-labelledby="adminModalTitle">
          <div class="modal-head">
            <div>
              <span class="diag-kicker">Admin · Account Management</span>
              <h3 id="adminModalTitle">Workspace Accounts</h3>
            </div>
            <button type="button" class="chat-close" id="adminModalClose" aria-label="Close">&times;</button>
          </div>
          <div class="modal-body">
            <p class="auth-msg" id="adminMsg" hidden></p>
            <form id="adminCreateForm" class="admin-create-form">
              <input type="text" id="newAcctName" class="auth-input" placeholder="Username" required minlength="2" maxlength="80" />
              <input type="password" id="newAcctPw" class="auth-input" placeholder="Password (12+ chars)" required minlength="12" maxlength="200" />
              <select id="newAcctRole" class="ev-select" aria-label="Role">
                <option value="user">user</option>
                <option value="reviewer">reviewer</option>
                <option value="approver">approver</option>
                <option value="admin">admin</option>
              </select>
              <button type="submit" class="btn-ghost">Add Account</button>
            </form>
            <div class="audit-table-wrap" id="adminUsersWrap"></div>
          </div>
        </div>
      `;
      document.body.appendChild(modal);
      $("adminModalClose").addEventListener("click", () => (modal.hidden = true));
      modal.addEventListener("click", (e) => { if (e.target === modal) modal.hidden = true; });
      $("adminCreateForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const msg = $("adminMsg");
        msg.hidden = true;
        try {
          const res = await apiFetch("/auth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              name: $("newAcctName").value.trim(),
              password: $("newAcctPw").value,
              role: $("newAcctRole").value,
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || "Could not create account");
          $("newAcctName").value = "";
          $("newAcctPw").value = "";
          msg.textContent = `Created account '${data.name}' (${data.role}).`;
          msg.classList.add("is-ok");
          msg.hidden = false;
          await loadUsersTable();
        } catch (err) {
          msg.textContent = err.message;
          msg.classList.remove("is-ok");
          msg.hidden = false;
        }
      });
    }

    async function loadUsersTable() {
      const wrap = $("adminUsersWrap");
      wrap.textContent = "Loading...";
      const res = await apiFetch("/admin/users");
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        wrap.textContent = data.detail || "Unable to load users";
        return;
      }
      const table = el("table", { class: "audit-table" });
      const thead = el("thead");
      const hr = el("tr");
      ["Username", "Role", "Hash", "Status", "Action"].forEach((h) => hr.appendChild(el("th", null, h)));
      thead.appendChild(hr);
      table.appendChild(thead);
      const tbody = el("tbody");
      (data.users || []).forEach((u) => {
        const tr = el("tr");
        tr.appendChild(el("td", null, u.name));
        tr.appendChild(el("td", null, u.role));
        tr.appendChild(el("td", null, u.algo || "scrypt"));
        tr.appendChild(el("td", null, u.disabled ? "Disabled" : "Active"));
        const td = el("td");
        if (session.user && u.name !== session.user.name) {
          const toggle = el("button", { type: "button", class: "btn-ghost" }, u.disabled ? "Enable" : "Disable");
          toggle.addEventListener("click", async () => {
            await apiFetch(`/admin/users/${encodeURIComponent(u.name)}/status`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ disabled: !u.disabled }),
            });
            await loadUsersTable();
          });
          td.appendChild(toggle);
        }
        tr.appendChild(td);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.textContent = "";
      wrap.appendChild(table);
    }

    modal.hidden = false;
    await loadUsersTable();
  }

  window.NEXUS_AUTH = {
    fetch: apiFetch,
    refreshStatus,
    openLogin: (msg, tab) => openModal(msg, tab),
    logout,
    getUser: () => session.user,
    getToken: () => session.token,
    getCsrf: () => session.csrf,
    getMode: () => session.mode,
    isAuthenticated: () => session.authenticated,
    isAuthRequired: () => session.authRequired,
    isLoaded: () => statusLoaded,
    canApprove: () => !session.authRequired || (session.user && (session.user.role === "approver" || session.user.role === "admin")),
    canRequestChanges: () => !session.authRequired || (session.user && ["reviewer", "approver", "admin"].includes(session.user.role)),
  };

  document.addEventListener("DOMContentLoaded", async () => {
    await refreshStatus();
    if (session.authRequired && !session.authenticated) {
      openModal("Sign in required to access NEXUS AI investigations and approval records.", "login");
    }
  });
})();
