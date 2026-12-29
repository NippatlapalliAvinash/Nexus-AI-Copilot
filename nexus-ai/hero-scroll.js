/* Optimized Cinematic 3D Scroll Hero Controller
 * - Preserves the exact 40-frame hero-frames experience without duplicating assets.
 * - Progressive priority loader: poster frame first, then keyframes, then nearest-to-scroll.
 * - Caches layout metrics to eliminate scroll-time layout thrashing.
 * - Respects prefers-reduced-motion and falls back gracefully if frames fail to load.
 */
(function () {
  "use strict";

  const FRAME_COUNT = 40;
  const FRAME_DIR = "hero-frames";
  const MAX_CONCURRENT = 4;

  const heroIntro = document.getElementById("heroScrollIntro");
  const canvas = document.getElementById("heroSequenceCanvas");
  const fallbackImg = document.getElementById("heroSequenceFallback");
  const stepsTrack = document.getElementById("heroStepsTrack");
  const stepCounter = document.getElementById("heroStepCounter");
  const stepProgress = document.getElementById("heroStepProgress");
  const stepCards = stepsTrack ? Array.from(stepsTrack.querySelectorAll(".side-step-card")) : [];

  if (!heroIntro || !canvas) return;

  const reducedMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const ctx = canvas.getContext ? canvas.getContext("2d", { alpha: false }) : null;
  if (!ctx) {
    canvas.hidden = true;
    if (fallbackImg) fallbackImg.hidden = false;
  }

  const frames = new Array(FRAME_COUNT).fill(null); // { img, ready, failed, loading }
  let activeLoads = 0;
  let drawnFrame = -1;
  let targetFrame = 0;
  let lastProgress = -1;
  let lastActiveStep = -1;
  let rafId = null;

  // Cached layout geometry to avoid forced reflow on every scroll tick
  let vw = window.innerWidth;
  let vh = window.innerHeight;
  let heroTop = 0;
  let scrollable = 1;
  let maxStepsOffset = 0;

  function frameSrc(index) {
    return `${FRAME_DIR}/ezgif-frame-${String(index + 1).padStart(3, "0")}.jpg`;
  }

  function measureLayout() {
    vw = window.innerWidth;
    vh = window.innerHeight;
    heroTop = heroIntro.offsetTop;
    scrollable = Math.max(1, heroIntro.offsetHeight - vh);
    const viewport = stepsTrack ? stepsTrack.parentElement : null;
    maxStepsOffset = stepsTrack && viewport ? Math.max(0, stepsTrack.scrollHeight - viewport.clientHeight) : 0;
  }

  function resizeCanvas() {
    measureLayout();
    if (!ctx) return;
    // Cap DPR at 1.5 for smoother 1280x720 video-frame blits on high-DPI displays
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const nextW = Math.floor(vw * dpr);
    const nextH = Math.floor(vh * dpr);
    if (canvas.width !== nextW || canvas.height !== nextH) {
      canvas.width = nextW;
      canvas.height = nextH;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (drawnFrame >= 0) drawFrame(drawnFrame, true);
  }

  function findNearestLoaded(index) {
    const exact = frames[index];
    if (exact && exact.ready) return index;
    for (let dist = 1; dist < FRAME_COUNT; dist++) {
      const left = index - dist;
      const right = index + dist;
      if (left >= 0 && frames[left] && frames[left].ready) return left;
      if (right < FRAME_COUNT && frames[right] && frames[right].ready) return right;
    }
    return -1;
  }

  function drawFrame(index, force) {
    if (!ctx) return;
    const drawIdx = findNearestLoaded(index);
    if (drawIdx < 0) return;
    if (!force && drawIdx === drawnFrame) return;

    const entry = frames[drawIdx];
    const img = entry.img;
    if (!img || img.naturalWidth === 0) return;

    drawnFrame = drawIdx;
    const scale = Math.min(vw / img.naturalWidth, vh / img.naturalHeight);
    const drawW = img.naturalWidth * scale;
    const drawH = img.naturalHeight * scale;
    const offsetX = (vw - drawW) * 0.5;
    const offsetY = (vh - drawH) * 0.5;

    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, vw, vh);
    ctx.drawImage(img, offsetX, offsetY, drawW, drawH);
  }

  function loadFrame(index) {
    if (index < 0 || index >= FRAME_COUNT || frames[index]) return;
    const img = new Image();
    img.decoding = "async";
    const entry = { img, ready: false, failed: false, loading: true };
    frames[index] = entry;
    activeLoads++;

    const done = () => {
      entry.loading = false;
      activeLoads = Math.max(0, activeLoads - 1);
      schedulePreload();
    };

    img.onload = () => {
      const markReady = () => {
        entry.ready = true;
        if (canvas && fallbackImg) {
          canvas.hidden = false;
          fallbackImg.hidden = true;
        }
        if (index === targetFrame || drawnFrame === -1) {
          drawFrame(targetFrame, true);
        } else if (Math.abs(index - targetFrame) < Math.abs(drawnFrame - targetFrame)) {
          drawFrame(targetFrame, true);
        }
        done();
      };
      if (typeof img.decode === "function") {
        img.decode().then(markReady, markReady);
      } else {
        markReady();
      }
    };

    img.onerror = () => {
      entry.failed = true;
      if (index === 0 && drawnFrame === -1 && fallbackImg) {
        canvas.hidden = true;
        fallbackImg.hidden = false;
      }
      done();
    };

    img.src = frameSrc(index);
  }

  // Priority queue: frame 0 -> nearby to current target -> keyframes (step 4) -> rest
  function pickNextFrame() {
    if (!frames[0]) return 0;
    if (reducedMotion) return -1;
    // Immediate neighbors around current scroll position
    for (let d = 0; d <= 3; d++) {
      if (targetFrame + d < FRAME_COUNT && !frames[targetFrame + d]) return targetFrame + d;
      if (targetFrame - d >= 0 && !frames[targetFrame - d]) return targetFrame - d;
    }
    // Coarse keyframes so fast jumps show crisp visuals quickly
    for (let k = 0; k < FRAME_COUNT; k += 4) {
      if (!frames[k]) return k;
    }
    if (!frames[FRAME_COUNT - 1]) return FRAME_COUNT - 1;
    // Fill remaining frames nearest-first
    for (let d = 1; d < FRAME_COUNT; d++) {
      if (targetFrame + d < FRAME_COUNT && !frames[targetFrame + d]) return targetFrame + d;
      if (targetFrame - d >= 0 && !frames[targetFrame - d]) return targetFrame - d;
    }
    return -1;
  }

  function schedulePreload() {
    if (!ctx) return;
    while (activeLoads < MAX_CONCURRENT) {
      const next = pickNextFrame();
      if (next < 0) break;
      loadFrame(next);
    }
  }

  function computeScrollProgress() {
    const y = window.scrollY || window.pageYOffset || 0;
    return Math.min(1, Math.max(0, (y - heroTop) / scrollable));
  }

  function updateSideSteps(progress) {
    if (!stepsTrack || stepCards.length === 0) return;
    const total = stepCards.length;
    const activeIndex = Math.min(total - 1, Math.floor(progress * total));
    if (activeIndex !== lastActiveStep) {
      lastActiveStep = activeIndex;
      stepCards.forEach((card, idx) => card.classList.toggle("is-active", idx === activeIndex));
      if (stepCounter) {
        stepCounter.textContent = `${String(activeIndex + 1).padStart(2, "0")} / ${String(total).padStart(2, "0")}`;
      }
    }
    if (stepProgress) {
      stepProgress.style.transform = `scaleX(${progress.toFixed(4)})`;
    }
    if (maxStepsOffset > 0) {
      stepsTrack.style.transform = `translate3d(0, ${-Math.round(progress * maxStepsOffset)}px, 0)`;
    }
  }

  function syncToScroll(force) {
    const progress = computeScrollProgress();
    const nextFrame = reducedMotion ? 0 : Math.round(progress * (FRAME_COUNT - 1));
    if (!force && nextFrame === targetFrame && Math.abs(progress - lastProgress) < 0.002) {
      return;
    }
    targetFrame = nextFrame;
    lastProgress = progress;
    if (!rafId) {
      rafId = requestAnimationFrame(() => {
        rafId = null;
        drawFrame(targetFrame, false);
        updateSideSteps(lastProgress);
        schedulePreload();
      });
    }
  }

  stepCards.forEach((card, idx) => {
    card.addEventListener("click", () => {
      const targetProgress = stepCards.length > 1 ? idx / (stepCards.length - 1) : 0;
      const top = heroTop + Math.round(targetProgress * scrollable);
      window.scrollTo({ top, behavior: reducedMotion ? "auto" : "smooth" });
    });
  });

  if (typeof ResizeObserver === "function") {
    new ResizeObserver(() => resizeCanvas()).observe(heroIntro);
  }
  window.addEventListener("resize", () => {
    resizeCanvas();
    updateSideSteps(computeScrollProgress());
  }, { passive: true });
  window.addEventListener("scroll", () => syncToScroll(false), { passive: true });

  resizeCanvas();
  // Ensure progress bar uses GPU scaleX from left origin
  if (stepProgress) {
    stepProgress.style.width = "100%";
    stepProgress.style.transformOrigin = "left center";
    stepProgress.style.transform = "scaleX(0)";
  }
  schedulePreload();
  syncToScroll(true);
})();
