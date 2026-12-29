/**
 * NEXUS AI — Interactive 3D Holographic Four-Layer Stage Controller
 * Handles drag-to-orbit, zoom, exploded Z-depth slider, fault layer ejection,
 * ambient holographic particle field, and animated cross-layer causal beams.
 */
(function (global) {
  "use strict";

  const BASE_Z = {
    frontend: 120,
    backend: 40,
    database: -40,
    server: -120
  };

  class HoloStageController {
    constructor(opts) {
      this.stage = opts.stage;
      this.frame = opts.frame || opts.stage.closest(".holo-frame");
      this.stack = opts.stack;
      this.fxCanvas = opts.fxCanvas;
      this.ambientCanvas = opts.ambientCanvas;
      this.layers = Array.from(this.stack.querySelectorAll(".layer"));

      this.rotX = 56;
      this.rotZ = -38;
      this.targetRotX = 56;
      this.targetRotZ = -38;
      this.zoom = 0.94;
      this.targetZoom = 0.94;
      this.explodeFactor = 1.05;
      this.targetExplode = 1.05;
      this.autoSpin = false;
      this.scanning = false;
      this.faultLayer = null;
      this.faultUncertain = false;
      this.causalEdges = [];

      this._dragging = false;
      this._moved = false;
      this._lastX = 0;
      this._lastY = 0;
      this._t = 0;
      this._particles = [];
      this._pulses = [];
      this._raf = null;

      this._initParticles();
      this._bindEvents();
      this._startLoop();
    }

    _initParticles() {
      this._particles = [];
      for (let i = 0; i < 48; i++) {
        this._particles.push({
          x: Math.random(),
          y: Math.random(),
          r: 0.7 + Math.random() * 1.6,
          vx: (Math.random() - 0.5) * 0.00018,
          vy: -0.0001 - Math.random() * 0.00025,
          a: 0.16 + Math.random() * 0.42,
          c: Math.random() < 0.6 ? "#9ff0ec" : "#8b72ff"
        });
      }
    }

    _bindEvents() {
      this.stage.addEventListener("pointerdown", (e) => {
        if (e.target.closest("button")) return;
        this._dragging = true;
        this._moved = false;
        this._lastX = e.clientX;
        this._lastY = e.clientY;
        this.stage.classList.add("is-dragging");
      });

      window.addEventListener("pointermove", (e) => {
        if (!this._dragging) return;
        const dx = e.clientX - this._lastX;
        const dy = e.clientY - this._lastY;
        if (Math.abs(dx) + Math.abs(dy) > 3) this._moved = true;
        this._lastX = e.clientX;
        this._lastY = e.clientY;
        this.targetRotZ = Math.max(-135, Math.min(45, this.targetRotZ + dx * 0.35));
        this.targetRotX = Math.max(22, Math.min(76, this.targetRotX - dy * 0.3));
      });

      window.addEventListener("pointerup", () => {
        this._dragging = false;
        this.stage.classList.remove("is-dragging");
      });

      this.stage.addEventListener("wheel", (e) => {
        if (!e.ctrlKey && !e.shiftKey) return;
        e.preventDefault();
        const delta = e.deltaY > 0 ? -0.06 : 0.06;
        this.targetZoom = Math.max(0.68, Math.min(1.28, this.targetZoom + delta));
      }, { passive: false });
    }

    wasDragged() {
      return this._moved;
    }

    setExplode(factor) {
      this.targetExplode = Math.max(0.35, Math.min(1.85, Number(factor) || 1));
    }

    setZoom(z) {
      this.targetZoom = Math.max(0.68, Math.min(1.28, Number(z) || 1));
    }

    toggleAutoSpin() {
      this.autoSpin = !this.autoSpin;
      return this.autoSpin;
    }

    resetCamera() {
      this.targetRotX = 56;
      this.targetRotZ = -38;
      this.targetZoom = 0.94;
      this.targetExplode = this.faultLayer ? 1.24 : 1.05;
    }

    setScanning(active) {
      this.scanning = Boolean(active);
      this.stage.classList.toggle("is-scanning", this.scanning);
      if (this.frame) this.frame.classList.toggle("is-scanning", this.scanning);
      if (this.scanning) {
        this.stage.classList.add("is-expanded");
        this.stage.classList.remove("has-fault");
        this.targetExplode = 1.38;
      }
    }

    applyFault(layerId, opts) {
      const options = opts || {};
      this.faultLayer = layerId || null;
      this.faultUncertain = Boolean(options.uncertain);
      this.causalEdges = Array.isArray(options.causalEdges) ? options.causalEdges : [];
      this.stage.classList.remove("is-scanning", "is-expanded");
      if (this.frame) this.frame.classList.remove("is-scanning");
      this.stage.classList.toggle("has-fault", Boolean(this.faultLayer));
      this.stage.classList.toggle("is-uncertain", Boolean(this.faultLayer && this.faultUncertain));
      this.targetExplode = this.faultLayer ? 1.24 : 1.05;

      // Subtle camera reframe toward ejected layer
      if (this.faultLayer) {
        this.targetRotX = 55;
        this.targetRotZ = -32;
        this.targetZoom = 0.92;
        this._pulses = [];
        for (let i = 0; i < Math.max(1, this.causalEdges.length); i++) {
          this._pulses.push({ edgeIdx: i % Math.max(1, this.causalEdges.length), p: Math.random(), speed: 0.45 + Math.random() * 0.25 });
        }
      } else {
        this._pulses = [];
      }

      this.layers.forEach((el) => {
        const hit = el.dataset.layer === this.faultLayer;
        el.classList.toggle("is-fault", hit);
        el.classList.toggle("is-uncertain-fault", hit && this.faultUncertain);
      });
    }

    clearFault() {
      this.applyFault(null, {});
      this.stage.classList.remove("is-scanning", "is-expanded", "has-fault", "is-uncertain");
      this.targetExplode = 1.0;
      this.resetCamera();
    }

    _updateTransforms(dt) {
      if (this.autoSpin && !this._dragging) {
        this.targetRotZ = -40 + Math.sin(this._t * 0.45) * 26;
        this.targetRotX = 54 + Math.cos(this._t * 0.35) * 5;
      }

      const ease = Math.min(1, dt * 7);
      this.rotX += (this.targetRotX - this.rotX) * ease;
      this.rotZ += (this.targetRotZ - this.rotZ) * ease;
      this.zoom += (this.targetZoom - this.zoom) * ease;
      this.explodeFactor += (this.targetExplode - this.explodeFactor) * ease;

      const bob = this.scanning || this.faultLayer ? 0 : Math.sin(this._t * 1.15) * 6;
      this.stack.style.transform =
        `translate3d(0, ${bob.toFixed(1)}px, 0) scale(${this.zoom.toFixed(3)}) rotateX(${this.rotX.toFixed(2)}deg) rotateZ(${this.rotZ.toFixed(2)}deg)`;

      this.layers.forEach((el, idx) => {
        const id = el.dataset.layer;
        const base = BASE_Z[id] !== undefined ? BASE_Z[id] : 0;
        const z = base * this.explodeFactor;
        const isFault = this.faultLayer && id === this.faultLayer;
        const scanWave = this.scanning ? Math.sin(this._t * 5 - idx * 0.9) * 8 : 0;

        if (isFault) {
          el.style.transform =
            `translateX(132px) translateY(${(-10 + idx * 4).toFixed(1)}px) translateZ(${(z + 24).toFixed(1)}px) rotateX(-6deg) rotateY(3deg)`;
        } else {
          el.style.transform = `translateX(-28px) translateZ(${(z + scanWave).toFixed(1)}px)`;
        }
      });
    }

    _drawAmbient() {
      const c = this.ambientCanvas;
      if (!c) return;
      const rect = c.parentElement.getBoundingClientRect();
      const w = Math.max(200, Math.floor(rect.width));
      const h = Math.max(200, Math.floor(rect.height));
      if (c.width !== w || c.height !== h) {
        c.width = w;
        c.height = h;
      }
      const ctx = c.getContext("2d");
      ctx.clearRect(0, 0, w, h);

      for (let i = 0; i < this._particles.length; i++) {
        const p = this._particles[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.y < -0.02) { p.y = 1.02; p.x = Math.random(); }
        if (p.x < -0.02) p.x = 1.02;
        if (p.x > 1.02) p.x = -0.02;
        ctx.beginPath();
        ctx.arc(p.x * w, p.y * h, p.r, 0, Math.PI * 2);
        ctx.fillStyle = p.c;
        ctx.globalAlpha = p.a * (0.65 + 0.35 * Math.sin(this._t * 2 + i));
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }

    _drawCausalFx(dt) {
      const c = this.fxCanvas;
      if (!c) return;
      const sRect = this.stage.getBoundingClientRect();
      const w = Math.max(200, Math.floor(sRect.width));
      const h = Math.max(200, Math.floor(sRect.height));
      if (c.width !== w || c.height !== h) {
        c.width = w;
        c.height = h;
      }
      const ctx = c.getContext("2d");
      ctx.clearRect(0, 0, w, h);

      if (!this.causalEdges.length && !this.scanning) return;

      const centers = {};
      this.layers.forEach((el) => {
        const r = el.getBoundingClientRect();
        centers[el.dataset.layer] = {
          x: r.left - sRect.left + r.width * 0.42,
          y: r.top - sRect.top + r.height * 0.46
        };
      });

      // Scanning vertical connector energy
      if (this.scanning) {
        const order = ["frontend", "backend", "database", "server"];
        ctx.strokeStyle = "rgba(159,240,236,0.38)";
        ctx.lineWidth = 1.6;
        ctx.setLineDash([5, 6]);
        ctx.beginPath();
        order.forEach((id, i) => {
          const p = centers[id];
          if (!p) return;
          if (i === 0) ctx.moveTo(p.x, p.y);
          else ctx.lineTo(p.x, p.y);
        });
        ctx.stroke();
        ctx.setLineDash([]);
        return;
      }

      // Causal propagation arcs + moving glowing pulses
      this.causalEdges.forEach((edge) => {
        const a = centers[edge.from];
        const b = centers[edge.to];
        if (!a || !b) return;
        const color = this.faultUncertain ? "#f59e0b" : "#ff4d6d";
        const mx = (a.x + b.x) / 2 - 42;
        const my = (a.y + b.y) / 2;

        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.quadraticCurveTo(mx, my, b.x, b.y);
        ctx.strokeStyle = color;
        ctx.globalAlpha = 0.55;
        ctx.lineWidth = 2.2;
        ctx.shadowColor = color;
        ctx.shadowBlur = 10;
        ctx.stroke();
        ctx.shadowBlur = 0;
        ctx.globalAlpha = 1;
      });

      this._pulses.forEach((pl) => {
        const edge = this.causalEdges[pl.edgeIdx];
        if (!edge) return;
        const a = centers[edge.from];
        const b = centers[edge.to];
        if (!a || !b) return;
        pl.p = (pl.p + dt * pl.speed) % 1;
        const t = pl.p;
        const mx = (a.x + b.x) / 2 - 42;
        const my = (a.y + b.y) / 2;
        const x = (1 - t) * (1 - t) * a.x + 2 * (1 - t) * t * mx + t * t * b.x;
        const y = (1 - t) * (1 - t) * a.y + 2 * (1 - t) * t * my + t * t * b.y;

        ctx.beginPath();
        ctx.arc(x, y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = "#ffffff";
        ctx.shadowColor = this.faultUncertain ? "#f59e0b" : "#ff4d6d";
        ctx.shadowBlur = 14;
        ctx.fill();
        ctx.shadowBlur = 0;
      });
    }

    _startLoop() {
      let last = performance.now();
      const reduceMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
      const tick = (now) => {
        if (document.hidden) {
          last = now;
          this._raf = requestAnimationFrame(tick);
          return;
        }
        const dt = Math.min(0.05, (now - last) / 1000);
        last = now;
        if (!reduceMotion) this._t += dt;
        this._updateTransforms(dt);
        if (!reduceMotion) {
          this._drawAmbient();
          this._drawCausalFx(dt);
        }
        this._raf = requestAnimationFrame(tick);
      };
      this._raf = requestAnimationFrame(tick);
    }
  }

  global.NEXUS_HOLO3D = { HoloStageController };
})(window);
