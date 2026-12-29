/**
 * NEXUS AI — Application Controller
 * Connects the real read-only investigation engine, live streaming telemetry simulator,
 * offline high-DPI correlation chart, 3D holographic stage, evidence filters,
 * agent inspector modal, audit ledger, report exporters, and grounded Copilot.
 */
(function () {
  "use strict";

  const E = window.NEXUS_ENGINE;
  const C = window.NEXUS_CHART;
  const H = window.NEXUS_HOLO3D;

  const $ = (id) => document.getElementById(id);

  const PIPELINE_STAGES = [
    { key: "ingest", pct: 15, label: "Ingesting read-only telemetry & artifacts...", agent: null },
    { key: "sklearn", pct: 32, label: "Running IsolationForest (64 trees) scan...", agent: null },
    { key: "observer", pct: 48, label: "Observer Agent evaluating z-score & slope...", agent: "observer" },
    { key: "investigator", pct: 64, label: "Investigator Agent indexing traceable evidence...", agent: "investigator" },
    { key: "correlation", pct: 80, label: "Correlation Agent computing causal attribution...", agent: "correlation" },
    { key: "diagnostic", pct: 92, label: "Diagnostic Agent ranking root cause & alternatives...", agent: "diagnostic" },
    { key: "validator", pct: 100, label: "Evidence Validator calibrating confidence...", agent: "validator" }
  ];

  const BACKEND_SNIPPET = `from fastapi import FastAPI, HTTPException, UploadFile, File
from pydantic import BaseModel
import sqlite3, hashlib, json, time
import numpy as np
from sklearn.ensemble import IsolationForest

READ_ONLY_MODE = True
app = FastAPI(title="NEXUS AI Read-Only RCA", version="2.0.0")

class TelemetryPayload(BaseModel):
    service: str
    layer: str = "backend"
    metrics: list[list[float]]  # [cpu, mem, dbLatency, errorRate, apiLatency, poolUtil]
    logs: list[str]

@app.post("/api/v1/investigate")
def investigate(payload: TelemetryPayload):
    if not READ_ONLY_MODE:
        raise HTTPException(status_code=403, detail="Mutations strictly prohibited")
    X = np.array(payload.metrics, dtype=float)
    clf = IsolationForest(n_estimators=64, contamination=0.16, random_state=42)
    preds = clf.fit_predict(X) if len(X) >= 4 else np.array([1])
    scores = clf.decision_function(X).tolist() if len(X) >= 4 else [0.0]
    anomaly_ratio = float(np.mean(preds == -1))
    uncertain = len(payload.logs) < 2 or len(X) < 4
    conf = round((0.34 if uncertain else min(0.96, 0.72 + anomaly_ratio * 0.25)) * 100, 1)
    digest = hashlib.sha256(json.dumps({
        "service": payload.service, "conf": conf, "ts": time.time()
    }).encode()).hexdigest()

    conn = sqlite3.connect("nexus_audit.db")
    conn.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT, service TEXT, layer TEXT, conf REAL, hash TEXT)")
    conn.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?)", (digest[:10], payload.service, payload.layer, conf, digest))
    conn.commit()
    conn.close()
    return {
        "mode": "READ_ONLY",
        "writes": 0,
        "status": "uncertain_diagnosis" if uncertain else "diagnosed",
        "confidence": conf,
        "anomaly_ratio": round(anomaly_ratio, 3),
        "scores": scores,
        "sha256": digest
    }`;

  const state = {
    activeReport: null,
    pipelineTimer: null,
    liveTimer: null,
    livePoints: [],
    liveLogs: [],
    liveFaultQueue: null,
    chart: null,
    holo: null
  };

  /* ------------------------------------------------------------------
   * Initialization
   * ------------------------------------------------------------------ */
  function init() {
    $("backendCodePreview").textContent = BACKEND_SNIPPET;

    state.chart = new C.NexusChart($("metricsChart"), $("chartTooltip"));
    renderLegendChips();

    state.holo = new H.HoloStageController({
      stage: $("stackStage"),
      frame: $("holoFrame"),
      stack: $("isoStack"),
      fxCanvas: $("fxCanvas"),
      ambientCanvas: $("ambientCanvas")
    });

    renderAuditLedger(E.loadAuditLedger());
    bindEvents();

    // Auto-run an initial crisp demo check on load only when not blocked behind auth login
    setTimeout(() => {
      if (window.NEXUS_AUTH && window.NEXUS_AUTH.isAuthRequired() && !window.NEXUS_AUTH.isAuthenticated()) {
        return;
      }
      if (!state.activeReport && !state.liveTimer) {
        triggerInvestigation(() => E.runScenario("database"), "L3 DB Lock & Pool (Initial Scan)", "database");
      }
    }, 450);
  }

  function renderLegendChips() {
    const box = $("chartLegend");
    box.innerHTML = C.SERIES_DEFS.map(
      (s) => `<button type="button" class="legend-chip" data-series="${s.key}"><span class="legend-dot" style="background:${s.color}"></span>${s.label}</button>`
    ).join("");
    box.querySelectorAll(".legend-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const visible = state.chart.toggleSeries(btn.dataset.series);
        btn.classList.toggle("is-hidden", !visible);
      });
    });
  }

  /* ------------------------------------------------------------------
   * Pipeline Execution + Animation Synced to Real Engine Output
   * ------------------------------------------------------------------ */
  async function triggerInvestigation(runnerFn, displayLabel, scenarioKey) {
    if (state.pipelineTimer) clearInterval(state.pipelineTimer);
    if (displayLabel) $("dzTitle").textContent = "Analyzing: " + displayLabel;

    document.querySelectorAll(".demo-pill").forEach((p) => {
      p.classList.toggle("is-selected", Boolean(scenarioKey && p.dataset.demo === scenarioKey));
    });

    state.holo.setScanning(true);
    $("warningsBanner").hidden = true;
    const nodes = document.querySelectorAll(".fetch-node");
    nodes.forEach((n) => n.classList.remove("is-active", "is-done"));
    $("agentsStatusChip").textContent = "PIPELINE RUNNING";

    // Run real engine calculation immediately while animating stage handoffs
    let report = null;
    let engineErr = null;
    const calcPromise = runnerFn()
      .then((r) => { report = r; })
      .catch((err) => { engineErr = err; });

    let idx = 0;
    const stepFn = async () => {
      const st = PIPELINE_STAGES[idx];
      $("scanStep").textContent = st.label;
      $("scanPct").textContent = st.pct + "%";
      $("progressFill").style.width = st.pct + "%";
      nodes.forEach((n, i) => {
        n.classList.toggle("is-active", i === idx);
        if (i < idx) n.classList.add("is-done");
      });

      if (st.agent) {
        setAgentCard(st.agent, "Running", "Analyzing...", "--", "is-running");
      }

      idx += 1;
      if (idx >= PIPELINE_STAGES.length) {
        clearInterval(state.pipelineTimer);
        state.pipelineTimer = null;
        await calcPromise;
        nodes.forEach((n) => {
          n.classList.remove("is-active");
          n.classList.add("is-done");
        });
        if (engineErr) {
          $("scanStep").textContent = "Error: " + engineErr.message;
          state.holo.setScanning(false);
          addBotMsg("<strong>Parse Error:</strong> " + E.escapeHtml(engineErr.message));
          return;
        }
        if (report) {
          applyReport(report);
        }
      }
    };

    stepFn();
    state.pipelineTimer = setInterval(stepFn, 240);
  }

  function setAgentCard(agentKey, statusText, note, durationMs, cls) {
    const card = document.querySelector(`[data-agent-card="${agentKey}"]`);
    if (card) {
      card.classList.remove("is-running", "is-done", "is-warn");
      if (cls) card.classList.add(cls);
    }
    const st = $("agState-" + agentKey);
    const nt = $("agNote-" + agentKey);
    const tm = $("agTime-" + agentKey);
    if (st) st.textContent = statusText;
    if (nt && note) nt.textContent = note;
    if (tm && durationMs !== undefined) tm.textContent = typeof durationMs === "number" ? durationMs + "ms" : durationMs;
  }

  /* ------------------------------------------------------------------
   * Apply Real Report to Entire Dashboard
   * ------------------------------------------------------------------ */
  function applyReport(r, opts) {
    const options = opts || {};
    state.activeReport = r;

    $("integrityChip").textContent = "SHA-256: " + r.integrityHash.slice(0, 12);
    $("writesCounter").textContent = r.writesAttempted + " WRITES";
    $("dzTitle").textContent = r.sourceName;
    $("dzSub").textContent = r.files.length + " artifact(s) inspected · " + r.metrics.length + " metric points · " + r.evidence.length + " evidence record(s)";

    // Warnings (if parser synthesized metrics, etc.)
    if (r.warnings && r.warnings.length) {
      $("warningsBanner").hidden = false;
      $("warningsBanner").textContent = "Note: " + r.warnings.join(" ");
    } else {
      $("warningsBanner").hidden = true;
    }

    // 3D Stage Fault Ejection + Layer Bars
    state.holo.applyFault(r.layer, {
      uncertain: r.isUncertain,
      causalEdges: r.causalEdges
    });

    E.LAYER_ORDER.forEach((lid) => {
      const badge = document.querySelector(`[data-status="${lid}"]`);
      if (badge) {
        badge.textContent = lid === r.layer ? (r.isUncertain ? "Uncertain" : "Anomaly") : "Nominal";
      }
      const bars = document.querySelectorAll(`[data-bars="${lid}"] span`);
      const scoreObj = r.rankedLayers.find((x) => x.id === lid);
      const ratio = Math.min(1, ((scoreObj && scoreObj.score) || 0) / Math.max(1, (r.rankedLayers[0] && r.rankedLayers[0].score) || 1));
      bars.forEach((sp, i) => {
        const h = Math.round(22 + ratio * 64 + Math.sin(i * 1.4 + ratio * 3) * 14);
        sp.style.height = Math.max(18, Math.min(98, h)) + "%";
      });
    });

    // Attribution bars
    const maxScore = Math.max(1, (r.rankedLayers[0] && r.rankedLayers[0].score) || 1);
    r.rankedLayers.forEach((row) => {
      const el = document.querySelector(`[data-attr="${row.id}"]`);
      if (!el) return;
      el.querySelector(".attr-fill").style.width = Math.round((row.score / maxScore) * 100) + "%";
      el.querySelector(".attr-val").textContent = row.score.toFixed(1);
    });

    $("holoCallout").textContent = `${r.layerLabel}: ${r.title} (${r.confidence}% conf.)`;
    $("scanStep").textContent = r.isUncertain
      ? `Complete — Uncertainty guard engaged (${r.confidence}% confidence)`
      : `Complete — Root cause isolated in ${r.layerLabel} (${r.confidence}% confidence)`;

    // KPI Row
    $("statIssues").textContent = String(r.iso.anomalies.length);
    $("statIssues").className = "stat-num " + (r.iso.anomalies.length ? "is-alert" : "is-teal");
    $("statRisk").textContent = r.confidence + "%";
    $("statRisk").className = "stat-num " + (r.isUncertain ? "is-amber" : r.confidence >= 75 ? "is-teal" : "is-amber");
    $("statEvidence").textContent = String(r.evidence.length);
    $("statRunId").textContent = r.id;

    // Primary Fault Card
    const fc = $("faultCard");
    fc.classList.remove("is-alert", "is-uncertain");
    fc.classList.add(r.isUncertain ? "is-uncertain" : "is-alert");
    $("faultKicker").textContent = `${r.layerLabel} · ${r.status}`;
    $("faultSeverity").textContent = r.severity;
    $("faultSeverity").className = "sev-badge " + r.sevClass;
    $("faultTitle").textContent = r.title;
    $("faultLocation").textContent = r.trace;
    $("faultReason").textContent = r.reason;

    if (r.alternatives && r.alternatives.length) {
      $("altBlock").hidden = false;
      $("altList").innerHTML = r.alternatives.map((a) => `<li>${E.escapeHtml(a)}</li>`).join("");
    }
    $("btnVerifySteps").hidden = !r.verification || !r.verification.length;

    // Confidence Calibration Ring & Breakdown
    const rc = $("riskCard");
    rc.classList.remove("is-alert", "is-uncertain");
    rc.classList.add(r.isUncertain ? "is-uncertain" : "is-alert");
    $("riskLevel").textContent = r.riskLevel;
    $("riskLevel").className = "sev-badge " + r.sevClass;
    $("riskSummary").textContent = r.isUncertain ? "Uncertain diagnosis — high confidence withheld" : "Evidence-calibrated root cause";
    $("riskScore").textContent = r.confidence + "%";

    const circum = 2 * Math.PI * 50;
    const fg = $("confRingFg");
    fg.style.strokeDashoffset = (circum * (1 - r.confidence / 100)).toFixed(2);
    fg.style.stroke = r.isUncertain ? "#f59e0b" : r.confidence >= 75 ? "#34d399" : "#9ff0ec";

    $("barCoverage").style.width = Math.round(r.evidenceCoverage * 100) + "%";
    $("valCoverage").textContent = Math.round(r.evidenceCoverage * 100) + "%";
    $("barCorrelation").style.width = Math.round(r.correlationScore * 100) + "%";
    $("valCorrelation").textContent = Math.round(r.correlationScore * 100) + "%";
    $("barSignal").style.width = Math.round(r.signalStrength * 100) + "%";
    $("valSignal").textContent = Math.round(r.signalStrength * 100) + "%";
    $("riskBlast").textContent = String(r.iso.minDecision);
    $("riskImpact").textContent = String(r.writesAttempted);

    if (r.penalties && r.penalties.length) {
      $("penaltyRow").hidden = false;
      $("penaltyRow").innerHTML = r.penalties.map((p) => `<span class="penalty-chip">⚠ ${E.escapeHtml(p)}</span>`).join("");
    } else {
      $("penaltyRow").hidden = true;
    }

    // 5 Agent Cards
    ["observer", "investigator", "correlation", "diagnostic", "validator"].forEach((k) => {
      const a = r.agents[k];
      const warn = a.status === "Uncertain" || a.status === "Tentative" || a.status === "Low Alignment";
      setAgentCard(k, a.status, a.summary, a.durationMs, warn ? "is-warn" : "is-done");
    });
    $("agentsStatusChip").textContent = r.isUncertain ? "5 / 5 COMPLETE · UNCERTAIN" : "5 / 5 AGENTS RUN · NOT VERIFIED";

    // Chart + Pearson correlation pills (never display fake r=0 for uncalculable pairs)
    state.chart.setData(r.metrics, r.iso.anomalies);
    $("corrPairs").innerHTML = (r.agents.correlation.pairs || [])
      .slice(0, 6)
      .map((p) => {
        if (p.r === null || p.r === undefined || Number.isNaN(p.r)) {
          return `<span class="corr-pill">${E.escapeHtml(p.label)}: ${E.escapeHtml(p.reason || "Insufficient data")}</span>`;
        }
        const nTag = p.n ? ` (n=${p.n})` : "";
        return `<span class="corr-pill ${Math.abs(p.r) >= 0.7 ? "is-strong" : ""}">${E.escapeHtml(p.label)}: r=${p.r}${nTag}</span>`;
      })
      .join("");

    // Evidence + Timeline
    renderEvidence();
    $("timelineList").innerHTML = r.timeline
      .map((t) => `<div class="tl-item"><span class="tl-dot"></span><span><span class="tl-stage">${E.escapeHtml(t.stage)}</span>${E.escapeHtml(t.text)}</span></div>`)
      .join("");

    // Audit Ledger
    renderAuditLedger(r.auditLedger || E.loadAuditLedger());

    // Copilot context
    $("chatContext").textContent = `${r.id} · ${r.layerLabel} · ${r.confidence}% · Read-Only`;
    if (!options.silentChat) {
      addBotMsg(`<strong>[${r.id}] ${E.escapeHtml(r.layerLabel)}:</strong> ${E.escapeHtml(r.title)} (${r.confidence}% calibrated confidence${r.isUncertain ? " — <em>uncertainty guard active</em>" : ""}).`);
    }
  }

  function renderEvidence() {
    const r = state.activeReport;
    const list = $("evidenceList");
    if (!r || !r.evidence.length) {
      list.innerHTML = '<div class="evidence-item empty">No evidence records ingested yet.</div>';
      $("evidenceCount").textContent = "0 Records";
      return;
    }
    const q = ($("evSearch").value || "").trim().toLowerCase();
    const layerFilter = $("evLayerFilter").value;
    const levelFilter = $("evLevelFilter").value;

    const filtered = r.evidence.filter((e) => {
      if (layerFilter !== "all" && e.layer !== layerFilter) return false;
      if (levelFilter === "ERROR" && e.level !== "ERROR" && e.level !== "FATAL") return false;
      if (levelFilter !== "all" && levelFilter !== "ERROR" && e.level !== levelFilter) return false;
      if (q) {
        const hay = `${e.id} ${e.msg} ${e.source} ${e.traceId || ""} ${e.service || ""} ${e.layer}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("evidenceCount").textContent = filtered.length === r.evidence.length
      ? `${r.evidence.length} Records`
      : `${filtered.length} / ${r.evidence.length}`;

    if (!filtered.length) {
      list.innerHTML = '<div class="evidence-item empty">No evidence matches current filter.</div>';
      return;
    }

    list.innerHTML = filtered
      .slice(0, 80)
      .map(
        (e) => `<div class="evidence-item lvl-${E.escapeHtml(e.level)}">
          <div class="ev-meta">
            <span class="ev-id">${E.escapeHtml(e.id)}</span>
            <span class="ev-lvl ${E.escapeHtml(e.level)}">${E.escapeHtml(e.level)}</span>
            <span class="ev-layer">${E.escapeHtml(e.layer)}</span>
            <span class="ev-ts">${E.escapeHtml(e.ts)}</span>
            <span class="ev-src">${E.escapeHtml(e.source || "")}</span>
          </div>
          <div class="ev-msg">${E.escapeHtml(e.msg)}</div>
        </div>`
      )
      .join("");
  }

  function renderAuditLedger(entries) {
    const body = $("auditBody");
    if (!entries || !entries.length) {
      body.innerHTML = '<tr><td colspan="8" class="audit-empty">No audited runs yet.</td></tr>';
      return;
    }
    body.innerHTML = entries
      .slice(0, 12)
      .map(
        (row) => `<tr>
          <td>${E.escapeHtml(row.id)}</td>
          <td>${E.escapeHtml(new Date(row.ts).toLocaleTimeString())}</td>
          <td class="src-cell" title="${E.escapeHtml(row.sourceName)}">${E.escapeHtml(row.sourceName)}</td>
          <td>${E.escapeHtml(row.layer.toUpperCase())}</td>
          <td>${E.escapeHtml(row.status)}</td>
          <td>${row.confidence}%</td>
          <td>${row.anomalies}</td>
          <td>${E.escapeHtml(row.hash)}…</td>
        </tr>`
      )
      .join("");
  }

  /* ------------------------------------------------------------------
   * Real-Time Streaming Telemetry Simulator + Fault Injection
   * ------------------------------------------------------------------ */
  function startLiveTelemetry() {
    if (state.liveTimer) {
      stopLiveTelemetry();
      return;
    }
    $("btnLiveSim").classList.add("is-live");
    $("btnLiveSim").innerHTML = '<span class="btn-dot"></span>Stop Live Telemetry';
    $("simModeTag").textContent = "LIVE";
    $("simModeTag").classList.add("is-on");

    // Seed baseline rolling window
    const now = Date.now();
    state.livePoints = [];
    for (let i = 0; i < 12; i++) {
      const d = new Date(now - (11 - i) * 2000);
      state.livePoints.push({
        index: i,
        ts: d.toISOString(),
        label: d.toTimeString().slice(0, 8),
        cpu: +(30 + Math.random() * 6).toFixed(1),
        mem: +(48 + Math.random() * 4).toFixed(1),
        domHeapMb: +(98 + Math.random() * 6).toFixed(1),
        dbLatency: +(18 + Math.random() * 7).toFixed(1),
        apiLatency: +(105 + Math.random() * 22).toFixed(1),
        errorRate: +(0.2 + Math.random() * 0.35).toFixed(2),
        poolUtil: +(24 + Math.random() * 6).toFixed(1),
        eventLoopLag: +(11 + Math.random() * 6).toFixed(1),
        hydrationErrors: 0
      });
    }
    state.liveLogs = [
      {
        ts: new Date().toISOString().split("T")[1].slice(0, 12),
        level: "INFO",
        layer: "backend",
        service: "live-stream",
        traceId: "tr-live-0",
        source: "telemetry_agent.py:12",
        msg: "[STREAM] Read-only live telemetry collector active — baseline nominal."
      }
    ];

    const tick = async () => {
      const d = new Date();
      const fault = state.liveFaultQueue;
      const pt = {
        index: state.livePoints.length,
        ts: d.toISOString(),
        label: d.toTimeString().slice(0, 8),
        cpu: +(31 + Math.random() * 6).toFixed(1),
        mem: +(49 + Math.random() * 4).toFixed(1),
        domHeapMb: +(99 + Math.random() * 6).toFixed(1),
        dbLatency: +(19 + Math.random() * 7).toFixed(1),
        apiLatency: +(108 + Math.random() * 24).toFixed(1),
        errorRate: +(0.25 + Math.random() * 0.35).toFixed(2),
        poolUtil: +(25 + Math.random() * 6).toFixed(1),
        eventLoopLag: +(12 + Math.random() * 6).toFixed(1),
        hydrationErrors: 0
      };

      if (fault) {
        fault.ticks -= 1;
        if (fault.type === "frontend") {
          pt.mem = +(74 + (4 - fault.ticks) * 6).toFixed(1);
          pt.domHeapMb = +(215 + (4 - fault.ticks) * 28).toFixed(1);
          pt.hydrationErrors = 3;
          state.liveLogs.push({ ts: d.toISOString().split("T")[1].slice(0, 12), level: "ERROR", layer: "frontend", service: "rum-beacon", traceId: "tr-inj-fe", source: "MetricsView.tsx:142", msg: `[RUM] Live spike: detached DOM listeners retained (+${pt.domHeapMb}MB heap, hydration error)` });
        } else if (fault.type === "backend") {
          pt.cpu = +(76 + Math.random() * 10).toFixed(1);
          pt.apiLatency = +(1180 + Math.random() * 340).toFixed(1);
          pt.errorRate = +(13.5 + Math.random() * 5).toFixed(2);
          state.liveLogs.push({ ts: d.toISOString().split("T")[1].slice(0, 12), level: "ERROR", layer: "backend", service: "auth-gateway", traceId: "tr-inj-be", source: "token_service.py:118", msg: `[FASTAPI] Live spike: 500 on /auth/refresh (duplicate refresh nonce storm, 5xx=${pt.errorRate}%)` });
        } else if (fault.type === "database") {
          pt.dbLatency = +(1450 + Math.random() * 500).toFixed(1);
          pt.poolUtil = +(93 + Math.random() * 6).toFixed(1);
          pt.apiLatency = +(2100 + Math.random() * 400).toFixed(1);
          pt.errorRate = +(11.2 + Math.random() * 3).toFixed(2);
          state.liveLogs.push({ ts: d.toISOString().split("T")[1].slice(0, 12), level: "ERROR", layer: "database", service: "pgbouncer-pool", traceId: "tr-inj-db", source: "connection_pool.py:41", msg: `[POOL] Live spike: seq_scan + pool exhausted (${pt.poolUtil}% util, ${pt.dbLatency}ms DB latency)` });
        } else if (fault.type === "server") {
          pt.cpu = +(92 + Math.random() * 6).toFixed(1);
          pt.mem = +(95 + Math.random() * 4).toFixed(1);
          pt.eventLoopLag = +(3400 + Math.random() * 900).toFixed(1);
          pt.errorRate = +(21 + Math.random() * 6).toFixed(2);
          state.liveLogs.push({ ts: d.toISOString().split("T")[1].slice(0, 12), level: "FATAL", layer: "server", service: "kernel-oom", traceId: "tr-inj-sv", source: "memory_monitor.py:19", msg: `[KERNEL] Live spike: cgroup RAM ${pt.mem}% — event loop lag ${pt.eventLoopLag}ms (OOM risk)` });
        }
        if (fault.ticks <= 0) state.liveFaultQueue = null;
      }

      state.livePoints.push(pt);
      if (state.livePoints.length > 18) state.livePoints.shift();
      if (state.liveLogs.length > 35) state.liveLogs.shift();

      const report = await E.analyzeInput({
        sourceName: "Live Telemetry Stream",
        metrics: state.livePoints.slice(),
        logs: state.liveLogs.slice(),
        files: []
      });
      applyReport(report, { silentChat: true });
    };

    tick();
    state.liveTimer = setInterval(tick, 2400);
  }

  function stopLiveTelemetry() {
    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
    state.liveFaultQueue = null;
    $("btnLiveSim").classList.remove("is-live");
    $("btnLiveSim").innerHTML = '<span class="btn-dot"></span>Start Live Telemetry';
    $("simModeTag").textContent = "OFF";
    $("simModeTag").classList.remove("is-on");
  }

  /* ------------------------------------------------------------------
   * Agent Output Inspector Modal
   * ------------------------------------------------------------------ */
  function openAgentModal(agentKey) {
    const r = state.activeReport;
    if (!r || !r.agents[agentKey]) return;
    const a = r.agents[agentKey];
    $("modalKicker").textContent = `${r.id} · ${a.status} · ${a.durationMs}ms`;
    $("modalTitle").textContent = a.name;
    const payload = Object.assign({}, a);
    if (payload.evidence && payload.evidence.length > 8) {
      payload.evidence = payload.evidence.slice(0, 8).concat([{ note: `... +${payload.evidence.length - 8} more records` }]);
    }
    $("modalBody").innerHTML = `<p>${E.escapeHtml(a.summary)}</p><pre>${E.escapeHtml(JSON.stringify(payload, null, 2))}</pre>`;
    $("agentModal").hidden = false;
  }

  function closeModal() {
    $("agentModal").hidden = true;
  }

  /* ------------------------------------------------------------------
   * Grounded Read-Only Copilot
   * ------------------------------------------------------------------ */
  function addBotMsg(html) {
    const box = $("chatMessages");
    const d = document.createElement("div");
    d.className = "msg msg-bot";
    d.innerHTML = html;
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
  }

  function answerQuery(q) {
    const clean = (q || "").trim();
    const lq = clean.toLowerCase();
    if (/^(hi+|hello+|hey+|good\s+(morning|afternoon|evening)|namaste)[\s!.?]*$/.test(lq)) {
      addBotMsg("Hello! How can I help you today?");
      return;
    }
    if (/^(how are you|what's up)[\s!.?]*$/.test(lq)) {
      addBotMsg("I'm ready to help! What would you like to work on?");
      return;
    }
    if (/^(thanks?|thank you|ty|thx)[\s!.?]*$/.test(lq)) {
      addBotMsg("You're welcome!");
      return;
    }
    if (/what can you do|^help[\s!.?]*$/.test(lq)) {
      addBotMsg("I can investigate application issues, analyze logs and source files, explain evidence, and help identify possible root causes.");
      return;
    }
    const r = state.activeReport;
    if (!r) {
      addBotMsg("Run a scenario, upload a file, or start Live Telemetry first so I can ground answers in real evidence.");
      return;
    }
    if (lq.includes("evidence") || lq.includes("log") || lq.includes("trace")) {
      const top = r.evidence.slice(0, 6);
      addBotMsg(
        `<strong>Traceable Evidence (${r.evidence.length} total):</strong><br>` +
          top.map((e) => `<code>${E.escapeHtml(e.id)}</code> [${E.escapeHtml(e.level)}] <code>${E.escapeHtml(e.source || "")}</code> — ${E.escapeHtml(e.msg)}`).join("<br>")
      );
    } else if (lq.includes("patch") || lq.includes("fix") || lq.includes("remediat")) {
      addBotMsg(`<strong>Recommended Patch (Read-Only / Manual Review):</strong><pre>${E.escapeHtml(r.patch)}</pre>`);
    } else if (lq.includes("alt")) {
      addBotMsg(`<strong>Alternative Explanations Considered:</strong><br>` + r.alternatives.map((a) => "• " + E.escapeHtml(a)).join("<br>"));
    } else if (lq.includes("verif")) {
      addBotMsg(`<strong>Verification Steps:</strong><br>` + r.verification.map((v, i) => `${i + 1}. ${E.escapeHtml(v)}`).join("<br>"));
    } else {
      addBotMsg(
        `<strong>${E.escapeHtml(r.layerLabel)}:</strong> ${E.escapeHtml(r.title)}<br>` +
          `Calibrated confidence: <strong>${r.confidence}%</strong> (Coverage ${Math.round(r.evidenceCoverage * 100)}%, Correlation ${Math.round(r.correlationScore * 100)}%, Signal ${Math.round(r.signalStrength * 100)}%).<br>` +
          `IsolationForest flagged <strong>${r.iso.anomalies.length}/${r.metrics.length}</strong> point(s) (min decision <code>${r.iso.minDecision}</code>).` +
          (r.penalties.length ? `<br><em>Penalties:</em> ${E.escapeHtml(r.penalties.join("; "))}` : "")
      );
    }
  }

  /* ------------------------------------------------------------------
   * File Upload Handler
   * ------------------------------------------------------------------ */
  async function handleFile(file) {
    if (!file) return;
    stopLiveTelemetry();
    triggerInvestigation(async () => {
      const parsed = await E.ingestUploadedFile(file);
      return E.analyzeInput(parsed);
    }, file.name, null);
  }

  function downloadFile(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  }

  function resetAll() {
    stopLiveTelemetry();
    if (state.pipelineTimer) clearInterval(state.pipelineTimer);
    state.activeReport = null;
    state.holo.clearFault();

    document.querySelectorAll(".demo-pill").forEach((p) => p.classList.remove("is-selected"));
    document.querySelectorAll(".fetch-node").forEach((n) => n.classList.remove("is-active", "is-done"));
    E.LAYER_ORDER.forEach((lid) => {
      const badge = document.querySelector(`[data-status="${lid}"]`);
      if (badge) badge.textContent = "Nominal";
      const el = document.querySelector(`[data-attr="${lid}"]`);
      if (el) {
        el.querySelector(".attr-fill").style.width = "0%";
        el.querySelector(".attr-val").textContent = "0.0";
      }
    });

    $("progressFill").style.width = "0%";
    $("scanPct").textContent = "0%";
    $("scanStep").textContent = "Standby — select a scenario, upload a file, or start Live Telemetry";
    $("dzTitle").textContent = "Drop real telemetry (.json/.csv/.log), source code, or .zip bundle";
    $("dzSub").textContent = "Parsed strictly in memory · IsolationForest + static code scan + 5-agent RCA · Sample files in /samples/";
    $("holoCallout").textContent = "Select a scenario, drop real telemetry/code, or start live streaming to isolate the root layer.";
    $("warningsBanner").hidden = true;
    $("statIssues").textContent = "0";
    $("statRisk").textContent = "--";
    $("statEvidence").textContent = "0";
    $("statRunId").textContent = "STANDBY";
    $("integrityChip").textContent = "SHA-256: STANDBY";

    $("faultCard").classList.remove("is-alert", "is-uncertain");
    $("riskCard").classList.remove("is-alert", "is-uncertain");
    $("faultKicker").textContent = "Root Cause Diagnosis";
    $("faultSeverity").textContent = "Standby";
    $("faultSeverity").className = "sev-badge";
    $("faultTitle").textContent = "Awaiting telemetry, file upload, or live stream";
    $("faultLocation").textContent = "Dependency trace: --";
    $("faultReason").textContent = "Run any incident scenario, upload real files, or start Live Telemetry to trigger all five coordinated AI agents.";
    $("altBlock").hidden = true;
    $("btnVerifySteps").hidden = true;
    $("penaltyRow").hidden = true;
    $("riskLevel").textContent = "Nominal";
    $("riskLevel").className = "sev-badge";
    $("riskSummary").textContent = "No active incident";
    $("riskScore").textContent = "--";
    $("confRingFg").style.strokeDashoffset = (2 * Math.PI * 50).toFixed(2);
    $("barCoverage").style.width = "0%"; $("valCoverage").textContent = "--";
    $("barCorrelation").style.width = "0%"; $("valCorrelation").textContent = "--";
    $("barSignal").style.width = "0%"; $("valSignal").textContent = "--";
    $("riskBlast").textContent = "--";

    ["observer", "investigator", "correlation", "diagnostic", "validator"].forEach((k) => setAgentCard(k, "Idle", "Standing by for input.", "--", ""));
    $("agentsStatusChip").textContent = "5 / 5 IDLE";
    state.chart.setData([], []);
    $("corrPairs").innerHTML = "";
    renderEvidence();
    $("timelineList").innerHTML = "";
  }

  /* ------------------------------------------------------------------
   * Event Bindings
   * ------------------------------------------------------------------ */
  function bindEvents() {
    // Scenarios
    document.querySelectorAll(".demo-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        stopLiveTelemetry();
        const k = pill.dataset.demo;
        triggerInvestigation(() => E.runScenario(k), pill.querySelector(".holo-item-name").textContent, k);
      });
    });

    // Clickable 3D layers
    document.querySelectorAll(".layer").forEach((layerEl) => {
      layerEl.addEventListener("click", () => {
        if (state.holo.wasDragged()) return;
        stopLiveTelemetry();
        const k = layerEl.dataset.layer;
        triggerInvestigation(() => E.runScenario(k), E.LAYER_META[k].label, k);
      });
    });

    // Live Fault Injection
    document.querySelectorAll(".inject-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!state.liveTimer) startLiveTelemetry();
        state.liveFaultQueue = { type: btn.dataset.inject, ticks: 4 };
      });
    });

    // 3D Stage Controls
    $("explodeRange").addEventListener("input", (e) => state.holo.setExplode(e.target.value));
    $("btnAutoSpin").addEventListener("click", function () {
      const on = state.holo.toggleAutoSpin();
      this.classList.toggle("is-active", on);
    });
    $("btnZoomIn").addEventListener("click", () => state.holo.setZoom(state.holo.targetZoom + 0.12));
    $("btnZoomOut").addEventListener("click", () => state.holo.setZoom(state.holo.targetZoom - 0.12));
    $("btnResetCam").addEventListener("click", () => {
      state.holo.resetCamera();
      $("explodeRange").value = state.holo.targetExplode.toFixed(2);
    });

    // File Upload + Drag & Drop
    $("fileInput").addEventListener("change", function () {
      if (this.files && this.files[0]) handleFile(this.files[0]);
      this.value = "";
    });
    const dz = $("dropzone");
    ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("is-dragover"); }));
    ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("is-dragover"); }));
    dz.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) handleFile(f);
    });

    // Live Telemetry Toggle & Reset
    $("btnLiveSim").addEventListener("click", startLiveTelemetry);
    $("btnNewScan").addEventListener("click", resetAll);

    // Mobile nav toggle
    const navToggle = $("mobileNavToggle");
    const primaryNav = $("primaryNav");
    if (navToggle && primaryNav) {
      navToggle.addEventListener("click", () => {
        const open = primaryNav.classList.toggle("is-mobile-open");
        navToggle.setAttribute("aria-expanded", String(open));
      });
      primaryNav.querySelectorAll("a, button").forEach((el) => {
        el.addEventListener("click", () => {
          primaryNav.classList.remove("is-mobile-open");
          navToggle.setAttribute("aria-expanded", "false");
        });
      });
    }

    // Exports
    const needReport = () => {
      $("scanStep").textContent = "Run an investigation or upload a file before exporting a report.";
      return false;
    };
    $("btnExportMd").addEventListener("click", () => {
      if (!state.activeReport) return needReport();
      downloadFile(`nexus-${state.activeReport.id}.md`, E.buildMarkdownReport(state.activeReport), "text/markdown");
    });
    $("btnExportJson").addEventListener("click", () => {
      if (!state.activeReport) return needReport();
      downloadFile(`nexus-${state.activeReport.id}.json`, JSON.stringify(state.activeReport, null, 2), "application/json");
    });
    $("btnExportHtml").addEventListener("click", () => {
      if (!state.activeReport) return needReport();
      downloadFile(`nexus-${state.activeReport.id}.html`, E.buildHtmlReport(state.activeReport), "text/html");
    });
    $("btnDownloadPy").addEventListener("click", () => downloadFile("main.py", BACKEND_SNIPPET, "text/x-python"));

    // Backend Drawer Toggle
    const toggleBackend = (open) => {
      const drawer = $("backendDrawer");
      const next = typeof open === "boolean" ? open : !drawer.classList.contains("is-open");
      drawer.classList.toggle("is-open", next);
      $("tabBackend").classList.toggle("is-active", next);
      $("tabIncident").classList.toggle("is-active", !next);
      if (next) drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
    };
    $("btnToggleBackend").addEventListener("click", () => toggleBackend());
    $("tabBackend").addEventListener("click", () => toggleBackend(true));
    $("tabIncident").addEventListener("click", () => toggleBackend(false));

    // Evidence Filters
    ["evSearch", "evLayerFilter", "evLevelFilter"].forEach((id) => {
      $(id).addEventListener("input", renderEvidence);
      $(id).addEventListener("change", renderEvidence);
    });

    // Audit Ledger (require explicit confirmation before erasing records)
    $("btnClearAudit").addEventListener("click", () => {
      if (!window.confirm("Clear all local browser audit ledger entries? Server-side SQLite audit records are preserved.")) {
        return;
      }
      E.clearAuditLedger();
      renderAuditLedger([]);
    });

    // Agent Inspector Modal
    document.querySelectorAll("[data-agent-card]").forEach((card) => {
      card.addEventListener("click", () => openAgentModal(card.dataset.agentCard));
    });
    $("modalClose").addEventListener("click", closeModal);
    $("agentModal").addEventListener("click", (e) => {
      if (e.target.id === "agentModal") closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeModal();
    });

    // Copilot
    const panel = $("chatPanel");
    $("chatFab").addEventListener("click", () => panel.classList.toggle("is-open"));
    $("chatClose").addEventListener("click", () => panel.classList.remove("is-open"));
    $("btnAskFix").addEventListener("click", () => { panel.classList.add("is-open"); answerQuery("patch"); });
    $("btnVerifySteps").addEventListener("click", () => { panel.classList.add("is-open"); answerQuery("verify"); });
    document.querySelectorAll(".chip, .quick-prompt").forEach((el) => {
      el.addEventListener("click", () => {
        panel.classList.add("is-open");
        answerQuery(el.dataset.prompt || "");
      });
    });
    $("chatForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const input = $("chatInput");
      const val = input.value.trim();
      if (!val) return;
      input.value = "";
      if (window.NEXUS_VOICE && typeof window.NEXUS_VOICE.ask === "function") {
        window.NEXUS_VOICE.ask(val);
      } else {
        answerQuery(val);
      }
    });
  }

  // Read-only hooks for voice.js
  window.NEXUS_APP = {
    apply: (r) => applyReport(r),
    isLive: () => Boolean(state.liveTimer),
    context: () => {
      const r = state.activeReport;
      if (!r) return null;
      const { id, layerLabel, title, confidence, isUncertain, alternatives, verification, penalties, patch } = r;
      return { id, layerLabel, title, confidence, isUncertain, alternatives, verification, penalties, patch, evidence: r.evidence.slice(0, 12) };
    },
    answer: (q) => {
      answerQuery(q);
      const msg = $("chatMessages").lastElementChild.cloneNode(true);
      msg.querySelectorAll("pre").forEach((p) => p.replaceWith(" The patch is on screen."));
      msg.querySelectorAll("br").forEach((b) => b.replaceWith(". "));
      return msg.textContent;
    }
  };

  document.addEventListener("DOMContentLoaded", init);
})();
