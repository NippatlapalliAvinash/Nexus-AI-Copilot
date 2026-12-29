# Upgrade Report — NEXUS AI V3 Hardening

## Completed & Verified
- **Full independent backup** created and SHA-256 verified before any edit (`NEXUS_AI_BACKUP_BEFORE_UPGRADE`, 80/80 files).
- **Database reliability (`backend/database.py`):** WAL mode, `busy_timeout=10000`, `foreign_keys=ON`, `closing()`/`session()` context managers, non-destructive migration preserving legacy `users` (expanding role CHECK constraint to `admin`, `approver`, `reviewer`, `user`), `packages`, `events`, and `audit_runs`, plus persisted `investigations` and `login_attempts`.
- **Scanner & investigation engine (`backend/investigate.py`):**
  - Monotonic ramp detection (Spearman rank correlation) alongside Median/MAD step spikes.
  - Principled cascade disambiguation (ERROR/FATAL direct failure vs WARN-level precursor tie, keeping precursor in alternatives & limitations) and metric-only multi-signal `HYPOTHESIS` support (never `SUPPORTED` without logs).
  - Hardened ZIP inspection (zip-bomb compression ratio, symlink rejection, encrypted member skip, duplicate skip, configurable env limits).
  - Standalone code uploads, Python AST syntax error & bare-except checks, JSON syntax validation, expanded config/credential/exec pattern checks, differentiating `SYNTAX_ERROR` vs `STATIC_HEURISTIC`.
- **Human approval workflow (`backend/remediation.py`, `approval.js`):**
  - Full state machine (`WAITING`, `CHANGES REQUESTED`, `APPROVED`, `READY_FOR_TEST`, `REJECTED`, `REVOKED`, `CLOSED`, `APPROVAL EXPIRED`, `APPROVAL INVALIDATED`, `INTEGRITY_FAILURE`).
  - Optimistic concurrency control (`expected_status` returns `409` on stale concurrent decisions).
  - Structured UI rendering (no `[object Object]`), distinct evidence classification cards (`DIRECT`, `SUPPORTING`, `INDIRECT`, `CONTEXTUAL`, `CONTRADICTORY`, `SYNTHETIC`), hash-chain audit viewer, authenticated Markdown report download.
- **Authentication & RBAC (`backend/auth.py`, `auth.js`, `remediation.py`):**
  - Roles: `admin`, `approver`, `reviewer`, `user`.
  - Argon2id (when `argon2-cffi` installed) with scrypt fallback (`N=16384, r=8, p=1`), persistent SQLite brute-force lockout (5 attempts / 15 min), HttpOnly SameSite=Lax session cookies, CSRF header validation, one-time first-admin bootstrap, restricted registration, admin account management modal.
  - Owner-scoped investigations/approvals/audit/SSE streams.
- **NEXUS Copilot (`backend/copilot_kb.py`, `backend/main.py`, `voice.js`):**
  - Curated 8-card troubleshooting knowledge base with token-overlap retrieval.
  - Natural conversational system prompt, secret redaction prior to external LLM calls, honest `AI (LLM)` vs `Local fallback` source badges.
- **Frontend fixes & mobile responsiveness (`realmode.js`, `app.js`, `styles.css`, `index.html`):**
  - Fixed `realmode.js` crashes (`agents.correlation` guard) and `confidence_parts` `NaN%` bug.
  - Added collapsible mobile nav drawer and responsive breakpoints down to `360px`, preserving existing dark glassmorphic visual identity.
- **Landing page animation (`hero-scroll.js`):**
  - Progressive priority loader (poster frame -> nearby -> keyframes -> rest, concurrency cap 4), `img.decode()`, cached layout geometry (no scroll reflow thrash), nearest-loaded-frame fallback, `prefers-reduced-motion` support.

## Benchmarks (Summary)
See `benchmarks/RESULTS.md` for full tables.
- Original 6 scenarios: **3/0/2/1 → 5/0/0/1** (TP=5, FP=0, FN=0, TN=1).
- Expanded 12-case synthetic stress & false-positive suite: **TP=7, FP=0, FN=0, TN=5** (0 false positives, 0 inconclusive).

## Remaining Limitations / External Dependencies
- `ANTHROPIC_API_KEY` is not set in this environment; live LLM responses are implemented and wired but unverified against Anthropic's live API (deterministic fallback is verified).
- `argon2-cffi`, `scikit-learn`, `numpy`, `pytest`, and `httpx` are not installed in this offline Python environment; `scrypt`, deterministic Median/MAD + Spearman, `tests/core_checks.py`, and `tests/integration_verify.py` are installed/verified.
- Headless browser visual rendering screenshots could not be executed in this sandbox; CSS/JS/HTML syntax and live HTTP APIs were verified directly.
