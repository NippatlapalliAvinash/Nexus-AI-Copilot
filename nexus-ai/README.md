# NEXUS AI (V3 Hardened)

Read-only incident investigation, static code inspection, RAG-grounded Copilot assistant, and human-gated remediation planning platform.

> **Safety Boundary:** NEXUS AI is strictly read-only. It never executes uploaded code, never automatically applies patches, and never deploys changes to target systems. "Approve" only records an authenticated, hash-chained review decision in SQLite.

## Quick Start (Python 3.11+, Chrome/Edge)

```bash
# Terminal 1 — Backend API
cd backend
pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Frontend static server (project root)
python -m http.server 5500
```

Open `http://localhost:5500`.

### First-Time Authentication Setup

1. Create the initial `admin` account via either:
   - The UI **First Admin Setup** tab (`POST /api/v1/auth/bootstrap`, open only when zero accounts exist), OR
   - CLI: `python backend/auth.py admin1 admin`
2. Once any account exists, all protected API endpoints (`/api/v1/approvals*`, `/api/v1/sessions/*`, `/api/v1/stream`, `/api/v1/ingest`, `/api/v1/audit`, `/api/v1/assistant`) require sign-in.
3. Optional local demo mode (when zero accounts exist and `NEXUS_ENV!=production`): set `NEXUS_DEMO_MODE=1` for unauthenticated demo approvals.

## Architecture

```mermaid
flowchart LR
  U[Browser UI: Hero + 3D Stage + Dashboard + Auth] --> API[FastAPI on 127.0.0.1]
  API --> AUTH[Auth & RBAC: Argon2id/scrypt + Cookies/CSRF]
  API --> ING[Safe In-Memory Ingest & ZIP Guard]
  ING --> O[Observer: Median/MAD + Trend]
  O --> I[Investigator: Logs, Traces, AST/Static Code]
  I --> C[Correlation: Pearson n>=10]
  C --> D[Diagnostic: Rule Scoring + Disambiguation]
  D --> V[Validator: Heuristic Score + Uncertainty Guard]
  V --> P[Fixed Remediation Playbook + Narrow Diff Proposals]
  P --> G{{Human Approval Gate}}
  G --> DB[(SQLite WAL: Hash-Chained Audit Ledger)]
  KB[(Curated Troubleshooting KB)] --> COP[NEXUS Copilot]
  API --> COP
  COP -. optional w/ redaction .-> LLM[(External LLM API)]
```

### AI-Powered vs Deterministic Functionality

| Component | Engine | Honest Scope |
|---|---|---|
| Observer / Investigator / Correlation / Diagnostic / Validator | Deterministic Python rules | Uncalibrated heuristic rule score (capped at 80), never a probability |
| Remediation, risk, impact, validation, rollback | Fixed playbook (`remediation.py`) | No LLM; planning text only |
| Patch proposals (`patches.py`) | AST (`pool_leak`, `verify=False`) + narrow regex (`innerHTML`) | Unified diff text only; never applied or executed |
| NEXUS Copilot (`copilot_kb.py`) | Curated KB retrieval + optional external LLM | Clearly badged `AI (LLM)` vs `Local fallback` |
| Simulation Mode (`engine.js`) | Browser-only JS engine (64-tree IsolationForest) | Strictly separated from Real Data Mode |

## User Roles & Permissions

| Role | View Own | View All | Upload / Run | Request Changes | Approve / Reject / Revoke / Close | Manage Users |
|---|---|---|---|---|---|---|
| `user` | Yes | No | Yes | No | No | No |
| `reviewer` | Yes | Yes | Yes | Yes | No | No |
| `approver` | Yes | Yes | Yes | Yes | Yes | No |
| `admin` | Yes | Yes | Yes | Yes | Yes | Yes |

## Project Structure

```
nexus-ai/
├── index.html, styles.css         # Preserved dark glassmorphic UI + responsive breakpoints
├── hero-scroll.js                 # Optimized progressive 40-frame scroll intro
├── hero-frames/                   # 40 JPEG hero frames (1280x720)
├── holo3d.js, charts.js, app.js   # 3D layer stage, high-DPI charts, dashboard controller
├── engine.js                      # Browser-only Simulation Mode engine
├── config.js, auth.js             # Backend URL & authentication/RBAC overlay
├── realmode.js, approval.js       # Real Data Mode adapter & Human Approval Center
├── voice.js                       # Copilot chat + Web Speech API voice interface
├── backend/
│   ├── main.py                    # FastAPI app, middleware, health, audit, assistant
│   ├── database.py                # SQLite WAL, non-destructive schema migrations
│   ├── auth.py                    # Argon2id (optional) / scrypt hashing, sessions, lockout
│   ├── investigate.py             # Safe ingestion, static scanner, 5-agent pipeline
│   ├── remediation.py             # Approval state machine, RBAC/CSRF, hash-chained audit
│   ├── patches.py                 # Narrow rule-based diff proposals (text only)
│   ├── copilot_kb.py              # Curated KB retrieval, redaction, honest fallback
│   ├── demo.py                    # Synthetic webhook sender
│   └── requirements.txt           # Core dependencies
├── samples/                       # Bundled sample JSON/CSV/LOG files
├── benchmarks/                    # Original 6 + expanded 12-case suite + RESULTS.md
└── tests/
    ├── core_checks.py             # Core logic, auth, state machine & tamper checks
    ├── integration_verify.py      # Live uvicorn real-HTTP end-to-end tests
    └── test_app.py                # Pytest test suite (requires pytest + httpx)
```

## Verification & Testing

```bash
# Syntax checks
python -m py_compile backend/*.py tests/*.py benchmarks/*.py
node --check app.js approval.js auth.js charts.js config.js engine.js hero-scroll.js holo3d.js realmode.js voice.js

# Core & live HTTP integration tests (no extra test packages required)
python tests/core_checks.py
python tests/integration_verify.py

# Optional pytest suite (if pytest & httpx are installed)
pip install -r tests/requirements.txt
python -m pytest tests/test_app.py

# Benchmarks
python benchmarks/run.py
```

## Environment Variables

See `.env.example`. Key variables:
- `NEXUS_ENV` (`development` | `production`)
- `NEXUS_DB` (SQLite path; defaults to `backend/nexus_audit.db`)
- `NEXUS_DEMO_MODE` (`1` enables unauthenticated demo approvals outside production when no accounts exist)
- `NEXUS_SESSION_TTL` (seconds; default `3600`)
- `NEXUS_APPROVAL_TTL` (seconds; default `86400`)
- `NEXUS_ALLOW_REGISTRATION` (`1` allows non-admin self-registration strictly as `user` role)
- `NEXUS_MAX_UPLOAD_BYTES`, `NEXUS_MAX_ZIP_FILES`, `NEXUS_MAX_ZIP_EXPANDED_BYTES`, `NEXUS_MAX_ZIP_MEMBER_BYTES`, `NEXUS_MAX_ZIP_RATIO`
- `ANTHROPIC_API_KEY`, `NEXUS_LLM_MODEL` (optional; Copilot works transparently in deterministic local fallback mode without it)
- `PROMETHEUS_URL`, `PROMETHEUS_QUERIES` (optional live polling)

## Security & Limitations

- Password hashing uses **Argon2id** when `argon2-cffi` is installed and falls back cleanly to stdlib **scrypt** (`N=16384, r=8, p=1`).
- Static code analysis combines Python AST / JSON syntax validation with regex heuristics — it is **not** full taint analysis or a replacement for dedicated SAST scanners.
- Hash-chained SQLite events detect tampering/modification of historical entries, not full database deletion/rewrite without external anchoring.
- Secret redaction is pattern-based (best-effort) and cannot guarantee catching every custom credential format.
- Benchmarks are small author-written scenarios, not an independent scientific evaluation.
- Reports are exported as Markdown/JSON/HTML (not PDF).
