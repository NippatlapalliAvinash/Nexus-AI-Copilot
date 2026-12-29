/* Real Data Mode: backend results are rendered by the dashboard's own applyReport.
 * Strictly separates Demo/Simulation Mode from Real Data Mode.
 */
(function () {
  "use strict";

  const API = window.NEXUS_API;
  const $ = (id) => document.getElementById(id);
  const LAYER = { database: "database", server: "server", frontend: "frontend", dependency: "backend", application: "backend" };

  function toReport(id, d, events) {
    const layer = LAYER[d.component] || "backend";
    const unsure = d.status !== "diagnosed";
    const p = d.confidence_parts || {};
    const agents = {};
    (events || []).forEach((e) => {
      if (e.status === "done") {
        agents[e.agent] = { status: "Complete", summary: e.note, durationMs: 0, pairs: [] };
      }
    });
    // Guarantee all 5 agent objects exist so app.js never crashes on partial/static scans
    ["observer", "investigator", "correlation", "diagnostic", "validator"].forEach((k) => {
      if (!agents[k]) {
        agents[k] = { status: "Skipped", summary: "No runtime telemetry step executed.", durationMs: 0, pairs: [] };
      }
    });
    const sigMetric = (d.signal && d.signal.metric) || "metric";
    agents.correlation.pairs = Object.entries(d.correlations || {}).map(([label, r]) => ({
      label: `${sigMetric} / ${label}`,
      r,
    }));

    const rows = Array.isArray(d.rows) ? d.rows : [];
    const onset = d.signal && typeof d.signal.onset === "number" ? d.signal.onset : Infinity;
    const anomalies = rows.map((r, index) => ({ index, ts: r.ts })).filter((x) => x.ts >= onset);

    // Accurate mapping from backend confidence_parts keys (heuristic rule score, NOT calibrated probability)
    const logPts = Math.max(0, Number(p.independent_logs || 0));
    const metricPts = Math.max(0, Number(p.metric_support || 0) + Number(p.multi_metric_signature || 0));
    const tracePts = Math.max(0, Number(p.trace || 0));
    const evidenceCoverage = Math.min(1, logPts / 40);
    const correlationScore = Math.min(1, Object.keys(d.correlations || {}).length ? Math.max(...Object.values(d.correlations).map(Math.abs)) : tracePts / 10);
    const signalStrength = Math.min(1, metricPts / 20);

    return {
      id,
      layer,
      layerLabel: `${String(d.source || "REAL").toUpperCase()} · ${d.service || "service"}`,
      title: d.root_cause || "Undetermined",
      confidence: Number(d.confidence || 0),
      isUncertain: unsure,
      status: `${d.verification || "HYPOTHESIS"} · ${d.causation || "association only"}`,
      severity: d.severity || "none",
      sevClass: unsure ? "uncertain" : d.severity === "critical" ? "critical" : d.severity === "high" ? "high" : "",
      riskLevel: d.verification || d.severity || "HYPOTHESIS",
      sourceName: `REAL DATA MODE: ${d.source || "upload"}`,
      files: d.files && d.files.length ? d.files : [d.source || "input"],
      warnings: d.warnings || [],
      createdAt: new Date().toISOString(),
      integrityHash: d.sha256 || "000000000000",
      writesAttempted: 0,
      causalEdges: [],
      rankedLayers: [{ id: layer, score: Number(d.confidence || 0) / 10 }],
      metrics: rows.map((r) => ({
        label: r.ts ? new Date(r.ts * 1000).toTimeString().slice(0, 8) : "",
        cpu: 0,
        mem: 0,
        dbLatency: 0,
        errorRate: 0,
        poolUtil: 0,
        apiLatency: 0,
        ...r,
      })),
      iso: { anomalies, minDecision: "n/a (Median/MAD)" },
      trace: `${d.service || "service"} → ${d.component || "unknown"}`,
      reason:
        (d.explanation ? `AI explanation (advisory): ${d.explanation} ` : "") +
        `Impact: ${d.impact || "none"}. ` +
        `Limitations/Contradictions: ${(d.contradicting || []).join("; ") || "none found"}. ` +
        `${d.confidence_explanation || "Heuristic rule score (not a calibrated probability)."}`,
      impactSummary: d.impact || "",
      alternatives: d.alternatives || [],
      verification: d.next_steps || [],
      patch: (d.next_steps || []).join(" "),
      evidence: (d.evidence || []).map((e) => ({
        id: e.id || "EV",
        layer: e.kind === "code" ? "backend" : layer,
        level: e.level || "TRACE",
        msg: `[${e.classification || e.role || e.finding_type || e.kind || "EV"}] ${e.text || ""}`,
        source: e.source || e.provenance || "trace",
        service: d.service || "service",
        traceId: e.traceId || "",
        ts: e.ts ? new Date(e.ts * 1000).toISOString() : "",
      })),
      evidenceCoverage,
      correlationScore,
      signalStrength,
      penalties: d.contradicting || [],
      agents,
      timeline: (d.timeline || []).map((text) => ({ stage: "Signal", text })),
    };
  }

  window.NEXUS_REAL = { toReport };

  const authFetch = (path, opts) =>
    window.NEXUS_AUTH ? window.NEXUS_AUTH.fetch(path, opts) : fetch(API + path, Object.assign({ credentials: "include" }, opts));

  document.addEventListener("DOMContentLoaded", () => {
    const holoGrid = $("holoGrid");
    if (!holoGrid) return;

    holoGrid.insertAdjacentHTML(
      "beforebegin",
      '<div class="stats-row glass real-bar">' +
        '<button type="button" class="btn-ghost" id="modeBtn">Mode: Simulation</button>' +
        '<label class="btn-ghost" for="realFile">Send file (.json/.csv/.log/.zip/code)<input type="file" id="realFile" accept=".json,.csv,.log,.txt,.zip,.py,.js,.jsx,.ts,.tsx,.html,.css,.sql,.yaml,.yml,.ini,.cfg,.conf,.toml" hidden></label>' +
        '<span id="realStatus" role="status" aria-live="polite">The dashboard is showing simulated data.</span>' +
        "</div>"
    );

    let es = null;
    const shown = new Set();
    const say = (t, isErr) => {
      const s = $("realStatus");
      if (!s) return;
      s.textContent = t;
      s.classList.toggle("is-error", Boolean(isErr));
    };

    const load = async (sid) => {
      if (shown.has(sid)) return;
      const res = await authFetch(`/sessions/${encodeURIComponent(sid)}`);
      const s = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 401 && window.NEXUS_AUTH) window.NEXUS_AUTH.openLogin("Session expired. Sign in to view this investigation.");
        throw new Error(s.detail || `Failed to load session ${sid} (HTTP ${res.status})`);
      }
      shown.add(sid);
      window.NEXUS_APP.apply(toReport(sid, s.diagnosis, s.events));
      $("scanPct").textContent = "100%";
      $("progressFill").style.width = "100%";
      if (window.NEXUS_APPROVAL) window.NEXUS_APPROVAL.show(sid);
    };

    function enter() {
      if (es) return;
      if (window.NEXUS_APP && window.NEXUS_APP.isLive()) $("btnLiveSim").click();
      $("btnNewScan").click();
      document.querySelectorAll(".demo-pill, .inject-btn, #btnLiveSim, #fileInput").forEach((el) => {
        el.disabled = true;
        el.style.pointerEvents = "none";
      });
      const dz = $("dropzone");
      if (dz) {
        dz.style.opacity = 0.4;
        dz.style.pointerEvents = "none";
      }
      const set = (sel, text) => document.querySelectorAll(sel).forEach((el) => (el.textContent = text));
      document.querySelectorAll(".holo-item-sub").forEach((el) => {
        if (el.textContent.startsWith("Zero writes")) el.textContent = "No target writes · local audit log";
      });
      document.querySelectorAll(".holo-pill-box").forEach((el) => {
        if (el.textContent.trim() === "CALIBRATED") el.textContent = "RULE SCORED";
      });
      set('[data-stage="sklearn"]', "2. Median/MAD");
      document.querySelectorAll(".cap-item").forEach((el, i) => {
        const t = [
          ["Median/MAD + trend test", "Deterministic backend detection"],
          ["ZIP & static code checks", "Syntax checks + pattern heuristics"],
          ["Uncertainty guard", "Withholds weak or conflicting verdicts"],
        ][i];
        if (t) {
          el.querySelector("strong").textContent = t[0];
          el.querySelector("span").textContent = t[1];
        }
      });
      [
        ["statIssues", "Abnormal signals"],
        ["statRisk", "Rule score (max 80)"],
      ].forEach(([id, text]) => {
        const node = $(id);
        if (node && node.nextElementSibling) node.nextElementSibling.textContent = text;
      });

      try {
        es = new EventSource(API + "/stream", { withCredentials: true });
        es.onerror = () => say("Live event stream unreachable (retrying).", true);
        es.onmessage = (m) => {
          try {
            const x = JSON.parse(m.data);
            say(`${x.session} ${x.agent}: ${x.status} ${x.note}`);
            const state = $("agState-" + x.agent);
            if (state) state.textContent = x.status;
            if (x.status === "final") load(x.session).catch((err) => say(err.message, true));
          } catch (_e) {
            // ignore malformed event frames
          }
        };
      } catch (_e) {
        say("Could not open live stream.", true);
      }
      $("modeBtn").textContent = "Mode: Real Data (Reload for Sim)";
      say("Real Data Mode active. Upload a file or wait for telemetry.");
    }

    window.NEXUS_REAL.run = async (sid) => {
      enter();
      await load(sid);
      say("Waiting for human approval. No changes applied.");
    };

    $("modeBtn").addEventListener("click", () => (es ? location.reload() : enter()));

    $("realFile").addEventListener("change", async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      enter();
      $("btnNewScan").click();
      say(`Uploading ${f.name}...`);
      const lower = f.name.toLowerCase();
      const type = lower.endsWith(".zip")
        ? "application/zip"
        : lower.endsWith(".csv")
        ? "text/csv"
        : lower.endsWith(".json")
        ? "application/json"
        : "text/plain";
      const q = new URLSearchParams({
        upload: "true",
        source: "uploaded file",
        filename: f.name,
        service: f.name.replace(/\.[^.]+$/, ""),
      });
      try {
        const res = await authFetch(`/ingest?${q}`, {
          method: "POST",
          headers: { "Content-Type": type, "X-Filename": f.name },
          body: f,
        });
        const r = await res.json().catch(() => ({}));
        if (!res.ok) {
          if (res.status === 401 && window.NEXUS_AUTH) window.NEXUS_AUTH.openLogin("Please sign in to upload files.");
          say(r.detail || `Upload failed (HTTP ${res.status})`, true);
          return;
        }
        if (r.sessions && r.sessions.length) {
          await load(r.sessions[0]);
        }
        const warnNote = r.warnings && r.warnings.length ? ` Warnings: ${r.warnings.join(" | ")}` : "";
        say(
          `Accepted ${r.accepted}, rejected ${r.rejected}. ` +
            `${r.sessions && r.sessions.length ? "Investigation " + r.sessions[0] : "No anomaly detected in uploaded data."}` +
            `${r.files && r.files.length ? " Files: " + r.files.join(", ") : ""}` +
            warnNote,
          false
        );
      } catch (_err) {
        say("Upload failed. Check that the backend server is running on " + API, true);
      } finally {
        e.target.value = "";
      }
    });
  });
})();
