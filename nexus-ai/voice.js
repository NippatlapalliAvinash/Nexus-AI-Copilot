/* NEXUS Voice & Copilot Client.
 * Transparently labels live LLM responses vs deterministic local fallback answers.
 */
(function () {
  "use strict";

  const API_PATH = "/assistant";
  const $ = (id) => document.getElementById(id);
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  let rec,
    on = false,
    mode = "off",
    turn = 0,
    pending = null,
    shownSetupNote = false,
    lastSessionId = null;
  const history = [];
  const LABEL = {
    off: "Voice off",
    listening: "Listening",
    thinking: "Thinking...",
    speaking: "Speaking. Tap the orb to interrupt",
  };

  function set(m, note) {
    mode = m;
    const bar = $("voiceBar");
    if (bar) {
      bar.dataset.mode = m;
      bar.hidden = false;
    }
    const st = $("voiceStatus");
    if (st) st.textContent = note || LABEL[m];
    const mic = $("voiceMic");
    if (mic) mic.setAttribute("aria-pressed", String(on));
  }

  function addMsg(who, text, badgeText, badgeKind) {
    const box = $("chatMessages");
    if (!box) return null;
    const d = document.createElement("div");
    d.className = "msg msg-" + who;
    if (badgeText) {
      const b = document.createElement("span");
      b.className = "copilot-source-badge " + (badgeKind || "");
      b.textContent = badgeText;
      d.appendChild(b);
    }
    const body = document.createElement("span");
    body.textContent = text;
    d.appendChild(body);
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
    return d;
  }

  function addTyping() {
    const box = $("chatMessages");
    if (!box) return null;
    const d = document.createElement("div");
    d.className = "msg msg-bot msg-typing";
    d.textContent = "Thinking...";
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
    return d;
  }

  function listen() {
    if (!on || !rec) return;
    try {
      rec.start();
    } catch (_e) {
      /* already running */
    }
  }

  function resume() {
    if (!on) return;
    set("listening");
    listen();
  }

  function speak(text, id) {
    if (id !== turn) return;
    if (!on) return set("off");
    set("speaking");
    if (!$("voiceBarge").checked && rec) rec.abort();
    const parts = text.match(/[^.!?]+[.!?]*/g) || [text];
    const voices = speechSynthesis.getVoices();
    const enVoice =
      voices.find((v) => v.lang.replace("_", "-") === "en-IN") ||
      voices.find((v) => v.lang.toLowerCase().startsWith("en")) ||
      null;
    parts.forEach((p, i) => {
      const u = new SpeechSynthesisUtterance(p);
      u.lang = enVoice ? enVoice.lang : "en-US";
      u.voice = enVoice;
      if (i === parts.length - 1) {
        u.onend = u.onerror = () => {
          if (id === turn) resume();
        };
      }
      speechSynthesis.speak(u);
    });
  }

  function interrupt() {
    turn++;
    if (pending) pending.abort();
    if (window.speechSynthesis) speechSynthesis.cancel();
    resume();
  }

  function command(q) {
    const t = q.toLowerCase();
    const click = (sel, say) => {
      const btn = document.querySelector(sel);
      if (!btn || btn.disabled) return "That action is unavailable in the current mode.";
      btn.click();
      return say;
    };
    const demo = t.match(/\b(?:run|load|simulate)\b.*\b(frontend|backend|database|server|uncertain)\b/);
    if (demo) return click(`.demo-pill[data-demo="${demo[1]}"]`, `Running the ${demo[1]} scenario.`);
    if (/^(please )?(start|stop) live/.test(t)) {
      const running = window.NEXUS_APP.isLive();
      if (running === t.includes("stop")) return click("#btnLiveSim", running ? "Live telemetry stopped." : "Live telemetry started.");
      return running ? "Live telemetry is already running." : "Live telemetry is not running.";
    }
    if (/^(please )?export( the)? report/.test(t)) return click("#btnExportMd", "Exporting the Markdown report.");
    return null;
  }

  async function handle(q) {
    const cleanQ = String(q || "").trim();
    if (!cleanQ) return;
    const id = ++turn;
    addMsg("user", cleanQ);
    set("thinking");
    const done = command(cleanQ);
    if (done) {
      addMsg("bot", done, "Action", "is-action");
      return speak(done, id);
    }

    const typingNode = addTyping();
    pending = new AbortController();
    const timer = setTimeout(() => pending.abort(), 60000);
    let reply = "";
    const authFetch = (path, opts) =>
      window.NEXUS_AUTH ? window.NEXUS_AUTH.fetch(path, opts) : fetch(window.NEXUS_API + path, Object.assign({ credentials: "include" }, opts));

    try {
      const ctxReport = window.NEXUS_APP ? window.NEXUS_APP.context() : null;
      const activeSid = (ctxReport && ctxReport.id) ? String(ctxReport.id) : null;
      // Clear stale conversation history when switching to a different investigation
      if (activeSid && lastSessionId && activeSid !== lastSessionId) {
        history.length = 0;
      }
      if (activeSid) lastSessionId = activeSid;

      const res = await authFetch(API_PATH, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: pending.signal,
        body: JSON.stringify({
          message: cleanQ,
          language: "en",
          session_id: activeSid,
          history: history.slice(-10),
          report: ctxReport,
        }),
      });
      if (res.status === 401) {
        if (typingNode) typingNode.remove();
        addMsg("bot", "Please sign in first so I can access your investigation context.", "Auth required", "is-fallback");
        if (window.NEXUS_AUTH) window.NEXUS_AUTH.openLogin("Sign in to use NEXUS Copilot.");
        set("off");
        return;
      }
      if (res.status === 403) {
        if (typingNode) typingNode.remove();
        addMsg("bot", "You do not have permission to access that investigation.", "Forbidden", "is-fallback");
        set("off");
        return;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();
      if (id !== turn) return;
      if (typingNode) typingNode.remove();
      reply = data.reply || "";
      const isGemini = data.source === "gemini";
      const isLlm = isGemini || data.source === "llm";
      const badge = isGemini ? "AI (Gemini)" : data.source === "llm" ? "AI (LLM)" : "Local fallback";

      // Show a single unobtrusive setup notice in the header subtitle when no API key is set,
      // instead of repeating it inside every conversational message.
      const ctxEl = $("chatContext");
      if (!isLlm && data.provider_status === "missing_key" && !shownSetupNote) {
        shownSetupNote = true;
        if (ctxEl && !ctxEl.textContent.includes("Local mode")) {
          ctxEl.textContent = "Local mode · set GEMINI_API_KEY on backend for live Gemini AI";
        }
      } else if (isGemini && ctxEl && !ctxEl.textContent.includes("Gemini")) {
        ctxEl.textContent = `${activeSid ? activeSid + " · " : ""}Gemini AI · Read-Only`;
      }

      // Only append runtime API error notices (invalid key, rate limit, timeout), never routine missing-key spam.
      const textToShow = (!isLlm && data.notice) ? `${reply}\n(${data.notice})` : reply;
      addMsg("bot", textToShow, badge, isLlm ? "is-llm" : "is-fallback");
      history.push({ role: "user", content: cleanQ }, { role: "assistant", content: reply });
      if (history.length > 20) history.splice(0, history.length - 20);
    } catch (_e) {
      if (id !== turn) return;
      if (typingNode) typingNode.remove();
      reply = window.NEXUS_APP ? window.NEXUS_APP.answer(cleanQ) : "Copilot backend is unreachable right now.";
      addMsg("bot", "Backend unreachable — used a built-in local reply (not an external AI model).", "Offline fallback", "is-fallback");
    } finally {
      clearTimeout(timer);
    }
    speak(reply, id);
  }

  function stop(note) {
    on = false;
    turn++;
    if (pending) pending.abort();
    if (rec) rec.abort();
    if (window.speechSynthesis) speechSynthesis.cancel();
    set("off", note);
  }

  function start() {
    if (!SR || !window.speechSynthesis) {
      return set("off", "Voice needs Chrome or Edge. You can still type.");
    }
    rec = new SR();
    rec.lang = "en-US";
    rec.interimResults = true;
    rec.onresult = (e) => {
      const r = e.results[e.results.length - 1];
      const text = r[0].transcript.trim();
      if (mode === "speaking") {
        if ($("voiceBarge").checked && text.split(/\s+/).length > 1) interrupt();
        return;
      }
      if (mode !== "listening") return;
      $("voiceStatus").textContent = text;
      if (r.isFinal && text) handle(text);
    };
    rec.onerror = (e) => {
      if (["not-allowed", "service-not-allowed", "audio-capture", "network", "language-not-supported"].includes(e.error)) {
        stop("Voice stopped: " + e.error + ". Check microphone and connection.");
      }
    };
    rec.onend = () => {
      if (on && (mode === "listening" || (mode === "speaking" && $("voiceBarge").checked))) {
        setTimeout(listen, 250);
      }
    };
    on = true;
    resume();
  }

  window.NEXUS_VOICE = { ask: handle };
  document.addEventListener("DOMContentLoaded", () => {
    set("off");
    $("voiceMic").addEventListener("click", () => (on ? stop() : start()));
    $("voiceOrb").addEventListener("click", () => (mode === "listening" ? stop() : interrupt()));
    $("chatClose").addEventListener("click", () => stop());
    $("chatFab").addEventListener("click", () => {
      if (on && !$("chatPanel").classList.contains("is-open")) stop();
    });
  });
})();
