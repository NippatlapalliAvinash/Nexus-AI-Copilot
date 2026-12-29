# Real Data Mode

Simulation Mode generates data in the browser (`engine.js`). Real Data Mode analyses telemetry, logs, code, and archives sent to the FastAPI backend (`backend/investigate.py`).

## Supported Inputs & Limits

| Input | How | Configurable Limit |
|---|---|---|
| Telemetry / Logs | `.json`, `.csv`, `.log`, `.txt` | `NEXUS_MAX_UPLOAD_BYTES` (default 2 MB) |
| Source Code | `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.html`, `.css`, `.sql`, `.yaml`, `.yml`, `.json`, `.ini`, `.cfg`, `.conf`, `.toml`, `.env` | Inspected in memory only; never executed |
| ZIP Bundles | `.zip` | `NEXUS_MAX_ZIP_FILES` (500), `NEXUS_MAX_ZIP_EXPANDED_BYTES` (20 MB), `NEXUS_MAX_ZIP_MEMBER_BYTES` (1 MB), `NEXUS_MAX_ZIP_RATIO` (100:1) |
| Webhook | `POST /api/v1/ingest?source=name&upload=true&filename=name` | Same limits; detects format from content-type, filename, and ZIP magic bytes |
| OpenTelemetry | `POST /api/v1/otlp/v1/{metrics,logs,traces}` | OTLP/HTTP **JSON only**, uncompressed |
| Prometheus | `PROMETHEUS_URL` + `PROMETHEUS_QUERIES` | Polled every 30 s; no auth header support |

### ZIP Safety Guards
- Read entirely in memory (never extracted to disk).
- Rejects path traversal (`..`, absolute paths, drive colons, NUL bytes).
- Rejects symbolic links and extreme compression ratios (zip bombs).
- Skips encrypted members, duplicate member names, oversized members, and unsupported types with visible warnings.

### Detection Methods
- **Step spikes:** Median/MAD test requiring 10+ samples and 3+ elevated points in the tail.
- **Monotonic ramps (gradual leaks):** Spearman rank correlation (`>= 0.90`) with `>= 40%` growth.
- **Error logs:** 2+ `ERROR`/`FATAL` entries.
- **Static code inspection:** Differentiates confirmed `SYNTAX_ERROR` (Python AST / JSON parser) from `STATIC_HEURISTIC` pattern hints.

## API Endpoints

- `GET /health`
- `GET /api/v1/auth-mode`, `GET /api/v1/auth/me`
- `POST /api/v1/auth/bootstrap`, `POST /api/v1/auth/register`, `POST /api/v1/login`, `POST /api/v1/logout`
- `GET /api/v1/admin/users`, `POST /api/v1/admin/users/{name}/status`, `POST /api/v1/admin/users/{name}/role`
- `POST /api/v1/ingest`, `POST /api/v1/otlp/v1/{signal}`, `POST /api/v1/demo`, `POST /api/v1/investigate`
- `GET /api/v1/sessions/{id}`, `GET /api/v1/stream` (SSE with credentials), `GET /api/v1/audit`
- `GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`, `POST /api/v1/approvals/{id}`, `GET /api/v1/approvals/{id}/events`, `GET /api/v1/approvals/{id}/report`
- `POST /api/v1/assistant` (returns `source: "llm" | "fallback"`, `kb_used`, optional `notice`)

## Read-Only Boundary
NEXUS writes only to its own SQLite database (`audit_runs`, `investigations`, `packages`, `events`, `users`, `sessions`, `login_attempts`). It contains zero code paths to modify, execute, or deploy to target systems.
