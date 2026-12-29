# V3 Notes (Hardened Release)

## Key Changes from Partial V3
- **Database:** `backend/database.py` now enables WAL mode, `busy_timeout`, foreign keys, safe non-destructive migrations, and persists investigations & login lockouts.
- **Auth:** Expanded from reviewer-only tokens to full `admin` / `approver` / `reviewer` / `user` accounts with HttpOnly cookies, CSRF tokens, persistent lockout, one-time first-admin bootstrap, and owner-scoped private endpoints.
- **Scanner:** Added monotonic ramp detection, ERROR-vs-WARN cascade disambiguation, metric-only multi-signal `HYPOTHESIS` support, zip-bomb/symlink/encrypted/duplicate guards, and confirmed `SYNTAX_ERROR` checks (Python AST / JSON).
- **Approval Gate:** Added `expected_status` optimistic concurrency guard (`409` on race), structured evidence classification cards, and authenticated report downloads.
- **Copilot:** Added `backend/copilot_kb.py` retrieval KB, secret redaction, conversational system prompt, and transparent `AI (LLM)` vs `Local fallback` badges.
- **Frontend:** Fixed `realmode.js` `confidence_parts` (`NaN%`) and missing-agent bugs; added `auth.js` overlay matching existing theme; added responsive mobile nav & breakpoints; optimized `hero-scroll.js` progressive loading.

## Verified Commands in This Environment
- `python tests/core_checks.py` — PASSED
- `python tests/integration_verify.py` — PASSED (live `uvicorn` HTTP, auth, RBAC, CSRF, lockout, concurrency race, migration, scanner, Copilot fallback)
- `python benchmarks/run.py` — PASSED (original 6: 5/0/0/1; expanded 12: 7/0/0/5)
- `node --check *.js` — PASSED (all 10 JS files)
- `python -m py_compile ...` — PASSED (all backend, test, and benchmark files)

## Notes
- `pytest` + `httpx` (`tests/test_app.py`), `argon2-cffi`, `scikit-learn`/`numpy`, and `ANTHROPIC_API_KEY` are optional / external dependencies not installed in this environment.
- Legacy unauthenticated approval records in older databases are intentionally surfaced as `INTEGRITY_FAILURE` and never silently deleted.
