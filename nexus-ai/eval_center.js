/* NEXUS AI V3 — AI Performance Evaluation Center (Multi-Level Diagnostic Datasets)
 * Seamlessly matches the existing dark glassmorphic NEXUS AI UI without redesigning it.
 * - Extracts all 5 difficulty levels & 15 independent test cases (blind from hidden answer key).
 * - Executes single cases or cancellable full-batch runs via /api/v1/eval/*.
 * - Loads ACTUAL numeric telemetry, real Pearson correlations (never fake r=0),
 *   all 5 agent outputs, verified Gemini diagnosis, and Copilot context into the dashboard.
 */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const authFetch = (path, opts) =>
    window.NEXUS_AUTH
      ? window.NEXUS_AUTH.fetch(path, opts)
      : fetch(window.NEXUS_API + path, Object.assign({ credentials: "include" }, opts));

  let activeDatasetId = null;
  let activeDetail = null;
  let activeJobId = null;
  let pollTimer = null;
  let selectedLevel = "all";

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function api(path, opts) {
    const res = await authFetch(path, opts);
    const ct = res.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await res.json().catch(() => ({})) : await res.text().catch(() => "");
    if (!res.ok) {
      if (res.status === 401 && window.NEXUS_AUTH) {
        window.NEXUS_AUTH.openLogin("Please sign in to use the Evaluation Center.");
      }
      throw new Error((data && data.detail) || `HTTP ${res.status}`);
    }
    return data;
  }

  function mapSeriesToChartRows(telemetry) {
    const seriesMap = (telemetry && telemetry.series) || {};
    const names = Object.keys(seriesMap);
    if (!names.length) return [];
    const maxLen = Math.max(...names.map((n) => (seriesMap[n].values || []).length));
    const pickKey = (patterns, fallbackIdx) => {
      for (const pat of patterns) {
        const hit = names.find((n) => n.toLowerCase().includes(pat));
        if (hit) return hit;
      }
      return names[fallbackIdx] || null;
    };
    const cpuKey = pickKey(["cpu_percent", "cpu"], 0);
    const memKey = pickKey(["memory_percent", "mem", "disk_used", "queue_depth"], 1);
    const dbKey = pickKey(["db_acquire_wait", "db_query", "db_lock_wait", "db_read", "api_latency", "latency_p95", "api_p95", "rtt"], 2);
    const errKey = pickKey(["error_rate", "5xx", "timeout_rate", "retry_rate", "failed_uploads"], 3);
    const poolKey = pickKey(["pool_active", "cache_hit", "consumer_rate", "privileged_actions"], 4);

    const scaleTo100 = (key, raw) => {
      if (!key) return 0;
      const maxV = Math.max(...(seriesMap[key].values || [1]).map(Math.abs), 1);
      if (key.toLowerCase().includes("percent") || key.toLowerCase().includes("pct")) return Math.min(100, Math.max(0, raw));
      return Math.min(100, Math.max(0, (raw / maxV) * 100));
    };

    const rows = [];
    for (let i = 0; i < maxLen; i++) {
      const refSeries = seriesMap[cpuKey || names[0]];
      const label = (refSeries && refSeries.times && refSeries.times[i]) || `t${i + 1}`;
      rows.push({
        index: i,
        label,
        cpu: cpuKey ? +(seriesMap[cpuKey].values[i] ?? 0).toFixed(2) : 0,
        mem: memKey ? +scaleTo100(memKey, seriesMap[memKey].values[i] ?? 0).toFixed(2) : 0,
        dbLatency: dbKey ? +(Math.min(2000, seriesMap[dbKey].values[i] ?? 0)).toFixed(2) : 0,
        errorRate: errKey ? +(Math.min(33, seriesMap[errKey].values[i] ?? 0)).toFixed(2) : 0,
        poolUtil: poolKey ? +scaleTo100(poolKey, seriesMap[poolKey].values[i] ?? 0).toFixed(2) : 0,
      });
    }
    return rows;
  }

  function applyRunToDashboard(run) {
    if (!window.NEXUS_APP || typeof window.NEXUS_APP.apply !== "function") return;
    const diag = run.diagnosis || {};
    const agentsIn = run.agents || {};
    const obs = agentsIn.observer || {};
    const inv = agentsIn.investigator || {};
    const corr = agentsIn.correlation || {};
    const ver = agentsIn.validator || {};

    const rows = mapSeriesToChartRows(run.telemetry);
    const onsetIndices = Array.from(new Set((obs.anomalies || []).map((a) => a.onset_index).filter((x) => typeof x === "number")));
    const isoAnoms = onsetIndices.map((idx) => ({ index: idx }));
    if (rows.length && !isoAnoms.length && (obs.anomalies || []).length) {
      isoAnoms.push({ index: Math.max(0, rows.length - 1) });
    }

    const corrPairs = (corr.pairs || []).map((p) => ({ label: p.pair, r: p.r, n: p.n }));
    (corr.not_calculable || []).forEach((nc) => corrPairs.push({ label: nc.pair, r: null, reason: nc.reason }));

    const evList = (inv.evidence || []).map((e) => ({
      id: e.id,
      layer: e.layer || run.layer || "backend",
      level: e.level || "INFO",
      msg: e.msg || "",
      source: e.source || "",
      service: run.system || "",
      traceId: "",
      ts: e.ts || run.time_window || "",
    }));

    const score = Number(diag.confidence_score || 0);
    const evCov = evList.length ? Math.min(1, ((ver.verified_claims || []).length) / Math.max(1, Math.min(4, evList.length))) : 0;
    const corrScore = (corr.pairs || []).length ? Math.max(...corr.pairs.map((p) => Math.abs(p.r || 0))) : 0;
    const sigScore = (obs.anomalies || []).length ? Math.max(...obs.anomalies.map((a) => a.score || 0)) : 0;

    const layersRanked = ["frontend", "backend", "database", "server"].map((lid) => ({
      id: lid,
      score: +(
        (obs.anomalies || []).filter((a) => a.layer === lid).reduce((s, a) => s + (a.score || 0.5) * 4, 0) +
        (lid === run.layer ? 2.5 : 0)
      ).toFixed(1),
    })).sort((a, b) => b.score - a.score);

    const report = {
      id: run.run_id,
      layer: run.layer || "backend",
      layerLabel: `${run.case_id} · ${run.system} · L${run.level}`,
      title: diag.primary_root_cause || run.title,
      confidence: score,
      isUncertain: Boolean(diag.is_uncertain),
      status: `${ver.verification_status || "complete"} · ${run.diagnostic_source === "gemini" ? "Gemini AI" : "Local fallback"}`,
      severity: (obs.anomalies || []).some((a) => a.score >= 0.8) ? "critical" : (obs.anomalies || []).length ? "high" : "low",
      sevClass: diag.is_uncertain ? "uncertain" : (obs.anomalies || []).some((a) => a.score >= 0.8) ? "critical" : "high",
      riskLevel: String(diag.confidence_level || "medium").toUpperCase(),
      sourceName: `UPLOADED DATASET: ${run.case_id} (${run.system})`,
      files: [`${run.dataset_id}/${run.case_id}`],
      warnings: run.diagnostic_source === "fallback" ? ["Gemini unavailable — deterministic local fallback diagnosis shown."] : [],
      createdAt: new Date().toISOString(),
      integrityHash: run.sha256 || "000000000000",
      writesAttempted: 0,
      causalEdges: [],
      rankedLayers: layersRanked,
      metrics: rows,
      iso: {
        anomalies: isoAnoms,
        minDecision: (run.isolation_forest && run.isolation_forest.engine) || "statistical",
      },
      trace: `${run.case_id} (${run.system}) → ${run.layer} · ${run.time_window}`,
      reason:
        `${diag.confidence_reason || ""} ` +
        ((diag.contributing_factors || []).length ? `Contributing factors: ${diag.contributing_factors.join("; ")}. ` : "") +
        ((ver.unsupported_claims || []).length ? `Verifier notes: ${ver.unsupported_claims.join("; ")}.` : ""),
      impactSummary: (obs.anomalies || []).map((a) => `${a.metric}: ${a.reason}`).join(" | "),
      alternatives: diag.alternative_hypotheses || [],
      verification: []
        .concat(diag.recommended_investigation || [])
        .concat(diag.recommended_remediation || [])
        .concat(diag.verification_steps || []),
      patch: (diag.recommended_remediation || []).join(" "),
      evidence: evList,
      evidenceCoverage: evCov,
      correlationScore: corrScore,
      signalStrength: sigScore,
      penalties: []
        .concat(ver.contradictory_evidence || [])
        .concat(ver.unsupported_claims || [])
        .concat(diag.missing_information || []),
      agents: {
        observer: { name: "Observer Agent", status: obs.status || "Complete", summary: obs.summary || "", durationMs: obs.durationMs || 0, anomalies: obs.anomalies || [], isolation_forest: obs.isolation_forest },
        investigator: { name: "Investigator Agent", status: inv.status || "Complete", summary: inv.summary || "", durationMs: inv.durationMs || 0, evidence: (inv.evidence || []).slice(0, 12), missing_evidence: inv.missing_evidence || [] },
        correlation: { name: "Correlation Agent", status: corr.status || "Complete", summary: corr.summary || "", durationMs: corr.durationMs || 0, pairs: corrPairs, onset_order: corr.onset_order || [] },
        diagnostic: { name: "Diagnostic Agent", status: (agentsIn.diagnostic && agentsIn.diagnostic.status) || "Complete", summary: (agentsIn.diagnostic && agentsIn.diagnostic.summary) || "", durationMs: (agentsIn.diagnostic && agentsIn.diagnostic.durationMs) || 0, source: run.diagnostic_source, diagnosis: diag },
        validator: { name: "Verification Agent", status: ver.status || "Verified", summary: ver.summary || "", durationMs: ver.durationMs || 0, verified_claims: ver.verified_claims || [], hallucinated_ids: ver.hallucinated_ids || [], contradictions: ver.contradictory_evidence || [] },
      },
      timeline: (inv.timeline || []).map((t) => ({ stage: t.ts || t.id, text: `${t.id}: ${t.text}` })),
    };

    window.NEXUS_APP.apply(report);
    const pct = $("scanPct");
    const fill = $("progressFill");
    if (pct) pct.textContent = "100%";
    if (fill) fill.style.width = "100%";
  }

  function buildSection() {
    const anchor = $("auditSection");
    if (!anchor || $("evalCenterSection")) return null;
    const sec = document.createElement("section");
    sec.className = "panel-box glass eval-center-panel";
    sec.id = "evalCenterSection";
    sec.innerHTML = `
      <div class="panel-title-row">
        <div>
          <span class="panel-title">AI Performance Evaluation Center (Blind Multi-Level Benchmark)</span>
          <p class="panel-sub">Extracts all levels &amp; test cases independently. Expected diagnoses are strictly isolated from Gemini &amp; all 5 agents until post-hoc 100-point scoring.</p>
        </div>
        <div class="eval-actions-row">
          <button type="button" class="btn-ghost" id="btnEvalLoadBundled">Load 15-Case Demo Dataset</button>
          <label class="btn-ghost" for="evalJsonUpload">Upload Dataset JSON<input type="file" id="evalJsonUpload" accept=".json" hidden></label>
        </div>
      </div>
      <div id="evalStatusBar" class="eval-status-bar">No evaluation dataset loaded yet. Load the bundled 5-level demo or upload a multi-level JSON file.</div>
      <div id="evalSummaryStrip" class="eval-summary-strip" hidden></div>
      <div id="evalToolbar" class="eval-toolbar" hidden>
        <select id="evalLevelFilter" class="ev-select" aria-label="Filter by difficulty level">
          <option value="all">All Levels</option>
        </select>
        <button type="button" class="btn-ghost" id="btnEvalRunAll">Run All Cases (Blind)</button>
        <button type="button" class="btn-ghost" id="btnEvalCancel" hidden>Cancel Batch</button>
        <button type="button" class="btn-ghost" id="btnEvalRetryFailed" hidden>Retry Unrun / Fallback</button>
        <button type="button" class="btn-ghost" id="btnEvalExportMd">Export .md</button>
        <button type="button" class="btn-ghost" id="btnEvalExportJson">Export .json</button>
      </div>
      <div id="evalProgressWrap" class="progress-track" hidden><div id="evalProgressFill" class="progress-fill"></div></div>
      <div id="evalTableWrap" class="audit-table-wrap" hidden></div>
      <div id="evalDetailBox" class="eval-detail-box" hidden></div>
    `;
    anchor.parentNode.insertBefore(sec, anchor);
    return sec;
  }

  function say(text, isErr) {
    const bar = $("evalStatusBar");
    if (!bar) return;
    bar.textContent = text;
    bar.classList.toggle("is-error", Boolean(isErr));
  }

  function renderDataset() {
    if (!activeDetail) return;
    const lvText = (activeDetail.level_summary || []).map((l) => `L${l.level}: ${l.case_count}`).join(" · ");
    say(`Dataset: ${activeDetail.dataset_name} · Levels detected: ${activeDetail.level_count} (${lvText}) · Total test cases: ${activeDetail.case_count}`);

    const lvSel = $("evalLevelFilter");
    const prevVal = lvSel.value || "all";
    lvSel.textContent = "";
    lvSel.appendChild(el("option", null, "All Levels")).value = "all";
    (activeDetail.level_summary || []).forEach((lv) => {
      const o = el("option", null, `Level ${lv.level}: ${lv.name} (${lv.case_count})`);
      o.value = String(lv.level);
      lvSel.appendChild(o);
    });
    lvSel.value = Array.from(lvSel.options).some((o) => o.value === prevVal) ? prevVal : "all";
    selectedLevel = lvSel.value;

    $("evalToolbar").hidden = false;
    $("evalTableWrap").hidden = false;
    renderTable();
    refreshAggregateSummary();
  }

  function renderTable() {
    const wrap = $("evalTableWrap");
    if (!activeDetail) return;
    const cases = (activeDetail.cases || []).filter((c) => selectedLevel === "all" || String(c.level) === selectedLevel);
    const table = el("table", "audit-table eval-table");
    const thead = el("thead");
    const hr = el("tr");
    ["Case", "Level", "System / Title", "Telemetry", "Source", "Score", "Action"].forEach((h) => hr.appendChild(el("th", null, h)));
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = el("tbody");
    cases.forEach((c) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, c.case_id));
      tr.appendChild(el("td", null, `L${c.level}`));
      const titleTd = el("td", "src-cell", `${c.system} — ${c.title}`);
      titleTd.title = `${c.system} — ${c.title}`;
      tr.appendChild(titleTd);
      tr.appendChild(el("td", null, `${c.numeric_series_count}m / ${c.total_numeric_points}pt / ${c.log_count}log`));
      const run = c.latest_run;
      tr.appendChild(el("td", null, run ? (run.diagnostic_source === "gemini" ? "Gemini" : "Fallback") : "—"));
      const scoreTd = el("td");
      if (run && run.score !== null && run.score !== undefined) {
        const cls = run.score >= 75 ? "sev-badge" : run.score >= 60 ? "sev-badge high" : "sev-badge critical";
        scoreTd.appendChild(el("span", cls, `${run.score}/100`));
      } else {
        scoreTd.textContent = "Not run";
      }
      tr.appendChild(scoreTd);

      const actTd = el("td", "eval-cell-actions");
      const runBtn = el("button", "btn-ghost eval-mini-btn", run ? "Re-run" : "Run");
      runBtn.type = "button";
      runBtn.addEventListener("click", () => runSingleCase(c.case_id, runBtn));
      actTd.appendChild(runBtn);
      if (run) {
        const viewBtn = el("button", "btn-ghost eval-mini-btn", "Inspect");
        viewBtn.type = "button";
        viewBtn.addEventListener("click", () => inspectRun(run.run_id));
        actTd.appendChild(viewBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.textContent = "";
    wrap.appendChild(table);

    const needsRetry = (activeDetail.cases || []).some((c) => !c.latest_run || c.latest_run.diagnostic_source !== "gemini");
    $("btnEvalRetryFailed").hidden = !needsRetry;
  }

  async function refreshAggregateSummary() {
    if (!activeDatasetId) return;
    try {
      const res = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}/results`);
      const strip = $("evalSummaryStrip");
      strip.hidden = false;
      strip.textContent = "";
      const cards = [
        ["Evaluated", `${res.evaluated_cases} / ${res.total_cases}`],
        ["Overall Avg", res.overall_avg_score !== null ? `${res.overall_avg_score} / 100` : "--"],
        ["Outcomes", `✓${res.outcomes.correct} ?${res.outcomes.uncertain} ✗${res.outcomes.incorrect}`],
        ["AI / Fallback", `${res.gemini_cases} Gemini / ${res.fallback_cases} Local`],
      ];
      (res.level_scores || []).forEach((lv) => {
        cards.push([`L${lv.level} Avg`, lv.avg_score !== null ? `${lv.avg_score}` : "--"]);
      });
      cards.forEach(([k, v]) => {
        const box = el("div", "eval-kpi");
        box.appendChild(el("div", "eval-kpi-val", v));
        box.appendChild(el("div", "eval-kpi-lbl", k));
        strip.appendChild(box);
      });
    } catch (_e) {
      /* ignore if no runs yet */
    }
  }

  async function runSingleCase(caseId, btn) {
    if (!activeDatasetId) return;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Running...";
    }
    say(`Executing independent blind 5-agent investigation for ${caseId}...`);
    try {
      const run = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}/cases/${encodeURIComponent(caseId)}/run`, { method: "POST" });
      applyRunToDashboard(run);
      renderRunDetail(run);
      activeDetail = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}`);
      renderTable();
      await refreshAggregateSummary();
      say(`Completed ${caseId} (${run.run_id}): Score ${run.evaluation.total_score}/100 (${run.evaluation.rating}) · Source: ${run.diagnostic_source}.`);
    } catch (err) {
      say(`Failed to run ${caseId}: ${err.message}`, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function inspectRun(runId) {
    try {
      const run = await api(`/eval/runs/${encodeURIComponent(runId)}`);
      applyRunToDashboard(run);
      renderRunDetail(run);
      say(`Loaded ${run.case_id} (${run.run_id}) into main dashboard & Copilot context.`);
      const diagEl = $("diagnostics");
      if (diagEl) diagEl.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      say(`Could not load run ${runId}: ${err.message}`, true);
    }
  }

  function renderRunDetail(run) {
    const box = $("evalDetailBox");
    box.hidden = false;
    box.textContent = "";
    const ev = run.evaluation || {};
    const diag = run.diagnosis || {};
    box.appendChild(el("div", "mini-label", `Post-Hoc Evaluation · ${run.case_id} (${run.run_id}) · Score ${ev.total_score}/100 (${ev.rating}) · Source: ${run.diagnostic_source}`));
    box.appendChild(el("p", "approval-text", `Primary Diagnosis: ${diag.primary_root_cause || "—"}`));
    box.appendChild(el("p", "approval-muted", `Expected (hidden during diagnosis): ${ev.expected_root_cause || "—"}`));

    const bd = ev.breakdown || {};
    const grid = el("div", "ev-class-grid");
    Object.entries(bd).forEach(([k, v]) => {
      const c = el("div", "ev-class-card is-supporting");
      c.appendChild(el("span", "ev-class-tag", `${k.replace(/_/g, " ").toUpperCase()}: ${v.score}/${v.max}`));
      grid.appendChild(c);
    });
    box.appendChild(grid);

    if ((ev.missed_checks || []).length) {
      box.appendChild(el("p", "approval-muted", `Missed evaluator checks: ${ev.missed_checks.join(" | ")}`));
    }
    if ((ev.hallucinated_ids || []).length) {
      box.appendChild(el("p", "approval-chain-bad", `Removed unsupported/hallucinated IDs: ${ev.hallucinated_ids.join(", ")}`));
    }
  }

  async function startBatch(caseIds) {
    if (!activeDatasetId) return;
    $("btnEvalRunAll").disabled = true;
    $("btnEvalCancel").hidden = false;
    $("evalProgressWrap").hidden = false;
    $("evalProgressFill").style.width = "4%";
    try {
      const job = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}/run-batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ case_ids: caseIds || null }),
      });
      activeJobId = job.job_id;
      say(`Batch started (${job.job_id}): ${job.total} independent test cases...`);
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = setInterval(async () => {
        try {
          const j = await api(`/eval/jobs/${encodeURIComponent(activeJobId)}`);
          const pct = Math.round(((j.completed + j.failed) / Math.max(1, j.total)) * 100);
          $("evalProgressFill").style.width = pct + "%";
          say(`Batch ${j.status}: ${j.completed}/${j.total} completed, ${j.failed} failed${j.current_case ? ` (running ${j.current_case})` : ""}...`);
          if (j.status !== "running") {
            clearInterval(pollTimer);
            pollTimer = null;
            $("btnEvalRunAll").disabled = false;
            $("btnEvalCancel").hidden = true;
            activeDetail = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}`);
            renderTable();
            await refreshAggregateSummary();
          }
        } catch (err) {
          clearInterval(pollTimer);
          pollTimer = null;
          $("btnEvalRunAll").disabled = false;
          $("btnEvalCancel").hidden = true;
          say(`Batch poll error: ${err.message}`, true);
        }
      }, 1200);
    } catch (err) {
      $("btnEvalRunAll").disabled = false;
      $("btnEvalCancel").hidden = true;
      say(`Could not start batch: ${err.message}`, true);
    }
  }

  async function downloadReport(fmt) {
    if (!activeDatasetId) return;
    try {
      const res = await authFetch(`/eval/datasets/${encodeURIComponent(activeDatasetId)}/report?format=${fmt}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${activeDatasetId}-evaluation.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      say(`Export failed: ${err.message}`, true);
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    if (!buildSection()) return;

    $("btnEvalLoadBundled").addEventListener("click", async () => {
      say("Loading bundled 5-level diagnostic evaluation dataset...");
      try {
        const res = await api("/eval/datasets/load-bundled", { method: "POST" });
        activeDatasetId = res.dataset_id;
        activeDetail = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}`);
        renderDataset();
      } catch (err) {
        say(`Load failed: ${err.message}`, true);
      }
    });

    $("evalJsonUpload").addEventListener("change", async (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      say(`Parsing and validating ${f.name}...`);
      try {
        const res = await api("/eval/datasets/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: f,
        });
        activeDatasetId = res.dataset_id;
        activeDetail = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}`);
        renderDataset();
      } catch (err) {
        say(`Dataset rejected: ${err.message}`, true);
      } finally {
        e.target.value = "";
      }
    });

    $("evalLevelFilter").addEventListener("change", (e) => {
      selectedLevel = e.target.value;
      renderTable();
    });
    $("btnEvalRunAll").addEventListener("click", () => startBatch(null));
    $("btnEvalRetryFailed").addEventListener("click", () => {
      if (!activeDetail) return;
      const ids = (activeDetail.cases || []).filter((c) => !c.latest_run || c.latest_run.diagnostic_source !== "gemini").map((c) => c.case_id);
      if (ids.length) startBatch(ids);
    });
    $("btnEvalCancel").addEventListener("click", async () => {
      if (!activeJobId) return;
      try {
        await api(`/eval/jobs/${encodeURIComponent(activeJobId)}/cancel`, { method: "POST" });
        say("Cancellation requested — finishing active case safely...");
      } catch (_e) {
        /* ignore */
      }
    });
    $("btnEvalExportMd").addEventListener("click", () => downloadReport("md"));
    $("btnEvalExportJson").addEventListener("click", () => downloadReport("json"));

    // Auto-detect if a dataset is already stored in SQLite
    try {
      const list = await api("/eval/datasets");
      if (list.datasets && list.datasets.length) {
        activeDatasetId = list.datasets[0].dataset_id;
        activeDetail = await api(`/eval/datasets/${encodeURIComponent(activeDatasetId)}`);
        renderDataset();
      }
    } catch (_e) {
      /* backend may require sign-in or be offline */
    }
  });
})();
