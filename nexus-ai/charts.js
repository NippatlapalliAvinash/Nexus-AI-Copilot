/**
 * NEXUS AI — High-DPI Offline Telemetry Correlation Chart
 * Renders multi-series metrics with glowing curves, IsolationForest anomaly bands,
 * spike markers, series toggling, and smooth hover crosshair tooltips.
 */
(function (global) {
  "use strict";

  const SERIES_DEFS = [
    { key: "cpu", label: "CPU %", color: "#9ff0ec", scale: 1, unit: "%" },
    { key: "mem", label: "Mem %", color: "#8b72ff", scale: 1, unit: "%" },
    { key: "dbLatency", label: "DB (×20ms)", color: "#f59e0b", scale: 1 / 20, unit: "ms", rawUnit: true },
    { key: "errorRate", label: "5xx % (×3)", color: "#ff4d6d", scale: 3, unit: "%", rawUnit: true },
    { key: "poolUtil", label: "Pool %", color: "#34d399", scale: 1, unit: "%" }
  ];

  class NexusChart {
    constructor(canvas, tooltipEl) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.tooltip = tooltipEl || null;
      this.points = [];
      this.anomalies = [];
      this.hidden = new Set();
      this.hoverIdx = -1;
      this.animProgress = 1;
      this._raf = null;
      this._pad = { top: 20, right: 16, bottom: 28, left: 38 };

      this._onMove = this._handleMove.bind(this);
      this._onLeave = this._handleLeave.bind(this);
      this._onResize = this.render.bind(this);

      canvas.addEventListener("pointermove", this._onMove);
      canvas.addEventListener("pointerleave", this._onLeave);
      window.addEventListener("resize", this._onResize);
      this.render();
    }

    setData(points, isoAnomalies) {
      this.points = Array.isArray(points) ? points : [];
      this.anomalies = Array.isArray(isoAnomalies) ? isoAnomalies.map((a) => a.index) : [];
      // Render immediately at full crisp curves if reduced-motion, else smooth quick reveal
      const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduceMotion) {
        this.animProgress = 1;
        this.render();
        return;
      }
      this.animProgress = 0.08;
      this.render();
      this._animate();
      if (this._snapTimer) clearTimeout(this._snapTimer);
      this._snapTimer = setTimeout(() => {
        if (this.animProgress < 1) {
          this.animProgress = 1;
          this.render();
        }
      }, 420);
    }

    toggleSeries(key) {
      if (this.hidden.has(key)) this.hidden.delete(key);
      else this.hidden.add(key);
      this.render();
      return !this.hidden.has(key);
    }

    _animate() {
      if (this._raf) cancelAnimationFrame(this._raf);
      const start = performance.now();
      const dur = 360;
      const tick = (now) => {
        const t = Math.min(1, Math.max(0.08, (now - start) / dur));
        this.animProgress = 1 - Math.pow(1 - t, 3);
        this.render();
        if (t < 1) this._raf = requestAnimationFrame(tick);
        else this._raf = null;
      };
      this._raf = requestAnimationFrame(tick);
    }

    _sizeCanvas() {
      const rect = this.canvas.parentElement.getBoundingClientRect();
      const w = Math.max(260, Math.floor(rect.width));
      const h = Math.max(180, Math.floor(rect.height));
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      if (this.canvas.width !== w * dpr || this.canvas.height !== h * dpr) {
        this.canvas.width = w * dpr;
        this.canvas.height = h * dpr;
        this.canvas.style.width = w + "px";
        this.canvas.style.height = h + "px";
      }
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return { w, h };
    }

    _handleMove(e) {
      if (!this.points.length) return;
      const rect = this.canvas.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const innerW = rect.width - this._pad.left - this._pad.right;
      const rel = Math.max(0, Math.min(1, (x - this._pad.left) / Math.max(1, innerW)));
      const idx = Math.round(rel * (this.points.length - 1));
      if (idx !== this.hoverIdx) {
        this.hoverIdx = idx;
        this.render();
      }
      this._updateTooltip(e.clientX - rect.left, e.clientY - rect.top, rect.width);
    }

    _handleLeave() {
      this.hoverIdx = -1;
      if (this.tooltip) this.tooltip.style.opacity = "0";
      this.render();
    }

    _updateTooltip(mx, my, totalW) {
      if (!this.tooltip || this.hoverIdx < 0 || !this.points[this.hoverIdx]) return;
      const p = this.points[this.hoverIdx];
      const isAnom = this.anomalies.includes(this.hoverIdx);
      const rows = SERIES_DEFS.filter((s) => !this.hidden.has(s.key))
        .map((s) => {
          const val = Number(p[s.key] || 0);
          return `<div class="tt-row"><span class="tt-dot" style="background:${s.color}"></span><span>${s.label.split(" ")[0]}</span><strong>${val.toFixed(1)}${s.unit}</strong></div>`;
        })
        .join("");
      const safeLabel = String(p.label == null ? "" : p.label).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
      this.tooltip.innerHTML = `<div class="tt-head">${safeLabel}${isAnom ? ' <span class="tt-anom">ANOMALY</span>' : ""}</div>${rows}`;
      const leftPos = mx + 170 > totalW ? mx - 164 : mx + 14;
      this.tooltip.style.left = Math.max(8, leftPos) + "px";
      this.tooltip.style.top = Math.max(8, Math.min(90, my - 10)) + "px";
      this.tooltip.style.opacity = "1";
    }

    render() {
      const ctx = this.ctx;
      const { w, h } = this._sizeCanvas();
      ctx.clearRect(0, 0, w, h);

      const { top, right, bottom, left } = this._pad;
      const innerW = w - left - right;
      const innerH = h - top - bottom;

      // Grid lines
      ctx.strokeStyle = "rgba(255,255,255,0.06)";
      ctx.lineWidth = 1;
      ctx.font = "10px 'JetBrains Mono', monospace";
      ctx.fillStyle = "rgba(185,184,187,0.65)";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";

      const maxY = 100;
      for (let step = 0; step <= 4; step++) {
        const val = step * 25;
        const y = top + innerH - (step / 4) * innerH;
        ctx.beginPath();
        ctx.moveTo(left, y);
        ctx.lineTo(w - right, y);
        ctx.stroke();
        ctx.fillText(String(val), left - 8, y);
      }

      if (!this.points.length) {
        ctx.textAlign = "center";
        ctx.fillStyle = "rgba(159,240,236,0.5)";
        ctx.font = "12px 'Inter', sans-serif";
        ctx.fillText("Run an investigation or start Live Telemetry to stream metrics", left + innerW / 2, top + innerH / 2);
        return;
      }

      const n = this.points.length;
      const xAt = (i) => left + (n === 1 ? innerW / 2 : (i / (n - 1)) * innerW);
      const yAt = (v) => top + innerH - (Math.max(0, Math.min(maxY, v)) / maxY) * innerH;

      // IsolationForest anomaly bands
      if (this.anomalies.length) {
        const bandW = Math.max(10, innerW / Math.max(1, n));
        this.anomalies.forEach((idx) => {
          if (idx < 0 || idx >= n) return;
          const x = xAt(idx);
          const grad = ctx.createLinearGradient(0, top, 0, top + innerH);
          grad.addColorStop(0, "rgba(255,77,109,0.22)");
          grad.addColorStop(1, "rgba(255,77,109,0.02)");
          ctx.fillStyle = grad;
          ctx.fillRect(x - bandW / 2, top, bandW, innerH);
        });
      }

      // Clip for entrance animation (always show full curves when idle or >= 0.99)
      ctx.save();
      if (this.animProgress < 0.99) {
        ctx.beginPath();
        ctx.rect(left - 2, 0, (innerW + 4) * this.animProgress, h);
        ctx.clip();
      }

      SERIES_DEFS.forEach((s) => {
        if (this.hidden.has(s.key)) return;
        const pts = this.points.map((p, i) => ({
          x: xAt(i),
          y: yAt(Number(p[s.key] || 0) * s.scale)
        }));

        // Subtle area fill
        ctx.beginPath();
        ctx.moveTo(pts[0].x, top + innerH);
        for (let i = 0; i < pts.length; i++) {
          if (i === 0) ctx.lineTo(pts[i].x, pts[i].y);
          else {
            const cx = (pts[i - 1].x + pts[i].x) / 2;
            ctx.bezierCurveTo(cx, pts[i - 1].y, cx, pts[i].y, pts[i].x, pts[i].y);
          }
        }
        ctx.lineTo(pts[pts.length - 1].x, top + innerH);
        ctx.closePath();
        ctx.fillStyle = hexToRgba(s.color, 0.08);
        ctx.fill();

        // Glowing stroke
        ctx.beginPath();
        for (let i = 0; i < pts.length; i++) {
          if (i === 0) ctx.moveTo(pts[i].x, pts[i].y);
          else {
            const cx = (pts[i - 1].x + pts[i].x) / 2;
            ctx.bezierCurveTo(cx, pts[i - 1].y, cx, pts[i].y, pts[i].x, pts[i].y);
          }
        }
        ctx.strokeStyle = s.color;
        ctx.lineWidth = 2;
        ctx.shadowColor = s.color;
        ctx.shadowBlur = 6;
        ctx.stroke();
        ctx.shadowBlur = 0;

        // Anomaly dots
        this.anomalies.forEach((idx) => {
          if (idx < 0 || idx >= pts.length) return;
          ctx.beginPath();
          ctx.arc(pts[idx].x, pts[idx].y, 3.2, 0, Math.PI * 2);
          ctx.fillStyle = "#ff4d6d";
          ctx.fill();
          ctx.strokeStyle = s.color;
          ctx.lineWidth = 1.2;
          ctx.stroke();
        });
      });

      ctx.restore();

      // X-axis time labels
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.fillStyle = "rgba(185,184,187,0.65)";
      const labelStep = Math.max(1, Math.ceil(n / 6));
      for (let i = 0; i < n; i += labelStep) {
        ctx.fillText(this.points[i].label || ("t" + i), xAt(i), top + innerH + 8);
      }

      // Hover crosshair
      if (this.hoverIdx >= 0 && this.hoverIdx < n) {
        const hx = xAt(this.hoverIdx);
        ctx.strokeStyle = "rgba(159,240,236,0.45)";
        ctx.setLineDash([4, 4]);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(hx, top);
        ctx.lineTo(hx, top + innerH);
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }

    destroy() {
      this.canvas.removeEventListener("pointermove", this._onMove);
      this.canvas.removeEventListener("pointerleave", this._onLeave);
      window.removeEventListener("resize", this._onResize);
      if (this._raf) cancelAnimationFrame(this._raf);
    }
  }

  function hexToRgba(hex, alpha) {
    const clean = hex.replace("#", "");
    const r = parseInt(clean.slice(0, 2), 16);
    const g = parseInt(clean.slice(2, 4), 16);
    const b = parseInt(clean.slice(4, 6), 16);
    return `rgba(${r},${g},${b},${alpha})`;
  }

  global.NEXUS_CHART = { NexusChart, SERIES_DEFS };
})(window);
