"""NEXUS AI — Read-Only FastAPI Investigation & Human Approval Backend.

Run locally:
  cd backend && python -m uvicorn main:app --port 8000
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from typing import Any, Dict, List

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

import auth
import copilot_kb
import database
import gemini_client
import remediation

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest

    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

READ_ONLY_MODE = True

app = FastAPI(
    title="NEXUS AI — Read-Only Root Cause Intelligence",
    version="3.0.0",
    description=(
        "Strict read-only incident investigation API with Median/MAD + trend detection, "
        "optional scikit-learn IsolationForest, static source inspection, RAG-grounded Copilot, "
        "authentication/RBAC, and hash-chained human approval ledger."
    ),
)

allowed_origins = [
    o.strip()
    for o in os.environ.get("NEXUS_CORS_ORIGINS", "").split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?" if not allowed_origins else None,
    allow_origins=allowed_origins if allowed_origins else [],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Reviewer-Token", "X-CSRF-Token", "X-Filename"],
)


def init_audit_db() -> None:
    with closing(database.connect()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_runs (
                run_id TEXT PRIMARY KEY,
                created_at REAL NOT NULL,
                service TEXT NOT NULL,
                layer TEXT NOT NULL,
                status TEXT NOT NULL,
                confidence REAL NOT NULL,
                anomaly_ratio REAL NOT NULL,
                sha256 TEXT NOT NULL,
                owner TEXT
            )
            """
        )


init_audit_db()


@app.exception_handler(sqlite3.Error)
async def sqlite_exception_handler(_req: Request, _exc: sqlite3.Error):
    return JSONResponse(status_code=503, content={"detail": "Database temporarily unavailable. Please retry."})


@app.exception_handler(Exception)
async def generic_exception_handler(_req: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    # Never expose internal stack traces, secrets, or paths to clients.
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


class TelemetryPayload(BaseModel):
    service: str = Field(..., min_length=1, max_length=120)
    layer: str = Field(default="backend", max_length=60)
    metrics: List[List[float]] = Field(
        default_factory=list,
        description="[cpu, mem, dbLatency, errorRate, apiLatency, poolUtil]",
    )
    logs: List[str] = Field(default_factory=list)


@app.get("/health")
def health() -> Dict[str, Any]:
    db_ok = True
    try:
        with closing(database.connect()) as conn:
            conn.execute("SELECT 1").fetchone()
    except sqlite3.Error:
        db_ok = False
    gemini_ready = gemini_client.is_configured()
    anthropic_ready = bool(os.environ.get("ANTHROPIC_API_KEY"))
    return {
        "status": "healthy" if db_ok else "degraded",
        "mode": "READ_ONLY" if READ_ONLY_MODE else "UNKNOWN",
        "version": "3.0.0",
        "database_ok": db_ok,
        "sklearn_available": HAS_SKLEARN,
        "gemini_configured": gemini_ready,
        "gemini_sdk_available": gemini_client.HAS_GENAI_SDK,
        "llm_configured": gemini_ready or anthropic_ready,
        "llm_provider": "gemini" if gemini_ready else ("anthropic" if anthropic_ready else "none"),
        "auth_required": auth.has_users() or os.environ.get("NEXUS_ENV") == "production",
        "hash_algo": auth.hash_algo_name(),
        "writes_to_target": 0,
    }


@app.post("/api/v1/investigate")
def investigate(
    payload: TelemetryPayload,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if not READ_ONLY_MODE:
        raise HTTPException(status_code=403, detail="Mutations strictly prohibited in NEXUS.")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    scores: List[float] = []
    anomaly_ratio = 0.0

    if HAS_SKLEARN and len(payload.metrics) >= 4:
        X = np.array(payload.metrics, dtype=float)
        clf = IsolationForest(n_estimators=64, contamination=0.16, random_state=42)
        preds = clf.fit_predict(X)
        scores = [round(float(s), 4) for s in clf.decision_function(X)]
        anomaly_ratio = round(float(np.mean(preds == -1)), 3)
    elif payload.metrics:
        scores = [0.0 for _ in payload.metrics]

    uncertain = len(payload.logs) < 2 or len(payload.metrics) < 4
    confidence = round((0.34 if uncertain else min(0.80, 0.55 + anomaly_ratio * 0.25)) * 100, 1)
    status = "uncertain_diagnosis" if uncertain else "diagnosed"

    digest = hashlib.sha256(
        json.dumps(
            {
                "service": payload.service,
                "layer": payload.layer,
                "status": status,
                "confidence": confidence,
                "ts": time.time(),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    run_id = "NEX-" + digest[:6].upper()
    owner = caller["name"] if caller else None

    with closing(database.connect()) as conn, conn:
        conn.execute(
            "INSERT INTO audit_runs (run_id, created_at, service, layer, status, confidence, anomaly_ratio, sha256, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, time.time(), payload.service, payload.layer, status, confidence, anomaly_ratio, digest, owner),
        )

    return {
        "run_id": run_id,
        "mode": "READ_ONLY",
        "writes": 0,
        "status": status,
        "confidence": confidence,
        "anomaly_ratio": anomaly_ratio,
        "scores": scores,
        "sha256": digest,
        "engine": "sklearn-IsolationForest" if HAS_SKLEARN else "fallback-no-sklearn",
    }


@app.get("/api/v1/audit")
def list_audit_runs(
    req: Request,
    limit: int = 20,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    cap = max(1, min(limit, 100))
    with closing(database.connect()) as conn:
        conn.row_factory = sqlite3.Row
        if caller and not auth.can_view_all(caller["role"]):
            rows = conn.execute(
                "SELECT * FROM audit_runs WHERE owner = ? ORDER BY created_at DESC LIMIT ?",
                (caller["name"], cap),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT ?",
                (cap,),
            ).fetchall()
    return {"mode": "READ_ONLY", "runs": [dict(r) for r in rows]}


class AssistantRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    language: str = Field(default="en", max_length=10)
    session_id: str | None = Field(default=None, max_length=80)
    history: List[Dict[str, str]] = Field(default_factory=list, max_length=12)
    report: Dict[str, Any] | None = None
    available_investigations: List[Dict[str, Any]] = Field(default_factory=list, max_length=20)
    allow_external_llm: bool = Field(default=True)


def _load_authorized_investigation(
    sid: str | None,
    caller: Dict[str, Any] | None,
    client_report: Dict[str, Any] | None,
) -> tuple[Dict[str, Any] | None, str]:
    """Fetch authoritative investigation + approval status from SQLite, enforcing ownership."""
    if not sid:
        return client_report, ""
    if not sid.startswith("NEX-"):
        return client_report, ""
    with closing(database.connect()) as conn:
        row = conn.execute(
            "SELECT id, owner, status, diagnosis_json, ai_summary_json FROM investigations WHERE id = ?",
            (sid,),
        ).fetchone()
    if not row:
        # Client may be viewing a browser-only Simulation Mode report with no backend DB record
        return client_report, ""
    owner = row[1]
    if caller is not None and not auth.can_view_all(caller["role"]) and owner != caller["name"]:
        raise HTTPException(status_code=403, detail="Not authorized to access this investigation")

    approval_status = ""
    remediation_plan: Any = None
    try:
        pkg = remediation.load(sid)
        approval_status = str(pkg.get("status") or "")
        remediation_plan = (pkg.get("package") or {}).get("Recommended remediation")
    except HTTPException:
        pass

    diag = json.loads(row[3]) if row[3] else {}
    merged: Dict[str, Any] = {
        "id": row[0],
        "service": diag.get("service"),
        "layerLabel": f"{str(diag.get('source', '')).upper()} · {diag.get('service', '')}".strip(" ·"),
        "status": diag.get("status"),
        "severity": diag.get("severity"),
        "title": diag.get("root_cause"),
        "confidence": diag.get("confidence"),
        "isUncertain": diag.get("status") != "diagnosed",
        "impactSummary": diag.get("impact"),
        "alternatives": diag.get("alternatives") or [],
        "verification": diag.get("next_steps") or [],
        "penalties": diag.get("contradicting") or [],
        "evidence": (diag.get("evidence") or [])[:15],
        "remediation_proposal": remediation_plan,
        "approval_status": approval_status or "none",
    }
    return merged, approval_status


def _prepare_assistant_context(req_body: AssistantRequest, req: Request, origin: str | None, authorization: str | None, x_reviewer_token: str | None):
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    clean_msg = req_body.message.strip()
    if not clean_msg:
        raise HTTPException(status_code=422, detail="Message cannot be empty.")

    effective_report, approval_status = _load_authorized_investigation(req_body.session_id, caller, req_body.report)
    if effective_report is None and caller is not None and not req_body.available_investigations:
        with closing(database.connect()) as conn:
            if auth.can_view_all(caller["role"]):
                rows = conn.execute("SELECT id, service, status FROM investigations ORDER BY created_at DESC LIMIT 5").fetchall()
            else:
                rows = conn.execute("SELECT id, service, status FROM investigations WHERE owner = ? ORDER BY created_at DESC LIMIT 5", (caller["name"],)).fetchall()
        available = [{"id": r[0], "cause": r[1], "status": r[2]} for r in rows]
    else:
        available = req_body.available_investigations

    clean_history = [
        {"role": m["role"], "content": copilot_kb.redact_secrets(str(m.get("content", "")))[:1500]}
        for m in req_body.history[-10:]
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and str(m.get("content", "")).strip()
    ]
    intent = copilot_kb.classify_intent(clean_msg, history=clean_history, report=effective_report)
    kb_cards = (
        []
        if intent in ("greeting", "general_conversation", "capability")
        else copilot_kb.retrieve_kb(clean_msg, effective_report, limit=3)
    )
    return {
        "caller": caller,
        "clean_msg": clean_msg,
        "effective_report": effective_report,
        "approval_status": approval_status,
        "available": available,
        "clean_history": clean_history,
        "intent": intent,
        "kb_cards": kb_cards,
        "kb_ids": [c["id"] for c in kb_cards],
    }


@app.post("/api/v1/assistant")
def assistant(
    req_body: AssistantRequest,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    import urllib.error

    ctx = _prepare_assistant_context(req_body, req, origin, authorization, x_reviewer_token)
    clean_msg = ctx["clean_msg"]
    effective_report = ctx["effective_report"]
    clean_history = ctx["clean_history"]
    intent = ctx["intent"]
    kb_cards = ctx["kb_cards"]
    kb_ids = ctx["kb_ids"]

    gemini_ready = gemini_client.is_configured()
    anthropic_ready = bool(os.environ.get("ANTHROPIC_API_KEY"))
    has_any_key = gemini_ready or anthropic_ready
    provider_status = "missing_key" if not has_any_key else "disabled"
    llm_notice: str | None = None

    # English-only Copilot policy: politely guide non-English script messages without wasting an API call
    if copilot_kb.is_non_english_script(clean_msg):
        return {
            "reply": "I can only chat in English right now. Could you please send your message in English?",
            "source": "fallback",
            "provider": "local",
            "intent": "general_conversation",
            "session_id": req_body.session_id,
            "provider_available": has_any_key,
            "provider_status": "english_only",
            "notice": None,
            "kb_used": [],
        }

    if req_body.allow_external_llm and gemini_ready:
        system = copilot_kb.build_system_prompt(effective_report, kb_cards, "en", intent=intent)
        safe_message = copilot_kb.redact_secrets(clean_msg)
        if intent in ("greeting", "general_conversation"):
            token_budget = 220
        elif copilot_kb.wants_more_detail(clean_msg):
            token_budget = 900
        else:
            token_budget = 450
        try:
            reply = gemini_client.generate_reply(system, clean_history, safe_message, max_output_tokens=token_budget)
            return {
                "reply": reply,
                "source": "gemini",
                "provider": "gemini",
                "model": gemini_client.model_name(),
                "intent": intent,
                "session_id": req_body.session_id,
                "provider_available": True,
                "provider_status": "llm_ok",
                "notice": None,
                "kb_used": kb_ids,
            }
        except gemini_client.GeminiError as exc:
            provider_status = exc.status
            llm_notice = exc.safe_message
    elif req_body.allow_external_llm and anthropic_ready:
        system = copilot_kb.build_system_prompt(effective_report, kb_cards, req_body.language, intent=intent)
        safe_message = copilot_kb.redact_secrets(clean_msg)
        try:
            reply = llm(system, clean_history + [{"role": "user", "content": safe_message}])
            if reply:
                return {
                    "reply": reply,
                    "source": "llm",
                    "provider": "anthropic",
                    "intent": intent,
                    "session_id": req_body.session_id,
                    "provider_available": True,
                    "provider_status": "llm_ok",
                    "notice": None,
                    "kb_used": kb_ids,
                }
            provider_status = "error"
            llm_notice = "External AI returned an empty response; showing a local fallback reply."
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                provider_status = "invalid_key"
                llm_notice = "ANTHROPIC_API_KEY was rejected by the provider; check your key and restart the backend."
            elif exc.code == 429:
                provider_status = "rate_limited"
                llm_notice = "External AI rate limit reached; showing a local fallback reply."
            else:
                provider_status = "error"
                llm_notice = f"External AI request failed (HTTP {exc.code}); showing a local fallback reply."
        except (TimeoutError, OSError) as exc:
            if "timed out" in str(exc).lower() or isinstance(exc, TimeoutError):
                provider_status = "timeout"
                llm_notice = "External AI request timed out; showing a local fallback reply."
            else:
                provider_status = "error"
                llm_notice = "External AI provider is unreachable; showing a local fallback reply."
        except Exception:
            provider_status = "error"
            llm_notice = "External AI request failed; showing a local fallback reply."

    fallback = copilot_kb.local_fallback_reply(
        clean_msg,
        effective_report,
        kb_cards=kb_cards,
        history=clean_history,
        intent=intent,
        available_investigations=ctx["available"],
    )
    return {
        "reply": fallback,
        "source": "fallback",
        "provider": "local",
        "intent": intent,
        "session_id": req_body.session_id,
        "provider_available": has_any_key,
        "provider_status": provider_status,
        "notice": llm_notice,
        "kb_used": kb_ids,
    }


@app.post("/api/v1/assistant/stream")
def assistant_stream(
    req_body: AssistantRequest,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    from fastapi.responses import StreamingResponse

    ctx = _prepare_assistant_context(req_body, req, origin, authorization, x_reviewer_token)
    intent = ctx["intent"]
    kb_ids = ctx["kb_ids"]

    def event_gen():
        if copilot_kb.is_non_english_script(ctx["clean_msg"]):
            msg = "I can only chat in English right now. Could you please send your message in English?"
            yield f"data: {json.dumps({'type': 'chunk', 'text': msg, 'source': 'fallback', 'intent': 'general_conversation'})}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'source': 'fallback', 'intent': 'general_conversation', 'kb_used': []})}\n\n"
            return
        if req_body.allow_external_llm and gemini_client.is_configured():
            system = copilot_kb.build_system_prompt(ctx["effective_report"], ctx["kb_cards"], "en", intent=intent)
            safe_message = copilot_kb.redact_secrets(ctx["clean_msg"])
            token_budget = 220 if intent in ("greeting", "general_conversation") else (900 if copilot_kb.wants_more_detail(ctx["clean_msg"]) else 450)
            try:
                for chunk in gemini_client.stream_reply(system, ctx["clean_history"], safe_message, max_output_tokens=token_budget):
                    yield f"data: {json.dumps({'type': 'chunk', 'text': chunk, 'source': 'gemini', 'intent': intent})}\n\n"
                yield f"data: {json.dumps({'type': 'done', 'source': 'gemini', 'intent': intent, 'kb_used': kb_ids})}\n\n"
                return
            except gemini_client.GeminiError as exc:
                yield f"data: {json.dumps({'type': 'notice', 'status': exc.status, 'notice': exc.safe_message})}\n\n"
        fallback = copilot_kb.local_fallback_reply(
            ctx["clean_msg"],
            ctx["effective_report"],
            kb_cards=ctx["kb_cards"],
            history=ctx["clean_history"],
            intent=intent,
            available_investigations=ctx["available"],
        )
        yield f"data: {json.dumps({'type': 'chunk', 'text': fallback, 'source': 'fallback', 'intent': intent})}\n\n"
        yield f"data: {json.dumps({'type': 'done', 'source': 'fallback', 'intent': intent, 'kb_used': kb_ids})}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/v1/investigations/{sid}/summary")
def get_investigation_summary(
    sid: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    with closing(database.connect()) as conn:
        row = conn.execute(
            "SELECT id, owner, diagnosis_json, ai_summary_json FROM investigations WHERE id = ?",
            (sid,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Investigation not found")
    if caller is not None and not auth.can_view_all(caller["role"]) and row[1] != caller["name"]:
        raise HTTPException(status_code=403, detail="Not authorized to access this investigation summary")
    if row[3]:
        return {"id": sid, "summary": json.loads(row[3])}
    diag = json.loads(row[2]) if row[2] else {}
    local = copilot_kb.build_local_summary({**diag, "id": sid})
    return {"id": sid, "summary": local}


@app.post("/api/v1/investigations/{sid}/summary")
def regenerate_investigation_summary(
    sid: str,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import _build_and_save_summary, require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    with closing(database.connect()) as conn:
        row = conn.execute(
            "SELECT id, owner, diagnosis_json FROM investigations WHERE id = ?",
            (sid,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Investigation not found")
    if caller is not None and not auth.can_view_all(caller["role"]) and row[1] != caller["name"]:
        raise HTTPException(status_code=403, detail="Not authorized to access this investigation summary")
    diag = json.loads(row[2]) if row[2] else {}
    summary = _build_and_save_summary(sid, diag)
    return {"id": sid, "summary": summary}


from investigate import llm, router as investigation_router  # noqa: E402

app.include_router(investigation_router)
from remediation import router as approval_router  # noqa: E402

app.include_router(approval_router)

# =====================================================================
# Multi-Level Diagnostic Dataset & 100-Point Evaluation Center API
# =====================================================================
import dataset_engine  # noqa: E402
from fastapi.responses import PlainTextResponse  # noqa: E402


class BatchRunRequest(BaseModel):
    case_ids: List[str] | None = None


@app.post("/api/v1/eval/datasets/load-bundled")
def eval_load_bundled(
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    try:
        return dataset_engine.load_bundled_dataset(owner=caller["name"] if caller else None)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/api/v1/eval/datasets/upload")
async def eval_upload_dataset(
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    raw = b""
    async for chunk in req.stream():
        raw += chunk
        if len(raw) > 5_000_000:
            raise HTTPException(status_code=413, detail="Dataset JSON exceeds 5 MB limit.")
    if not raw:
        raise HTTPException(status_code=422, detail="Uploaded dataset file is empty.")
    try:
        parsed = json.loads(raw.decode("utf-8-sig"))
        return dataset_engine.ingest_dataset(parsed, owner=caller["name"] if caller else None)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="Invalid JSON dataset file.")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/api/v1/eval/datasets")
def eval_list_datasets(
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    view_all = caller is None or auth.can_view_all(caller["role"])
    return {"datasets": dataset_engine.list_datasets(owner=caller["name"] if caller else None, view_all=view_all)}


@app.get("/api/v1/eval/datasets/{dataset_id}")
def eval_get_dataset(
    dataset_id: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    require_user_if_configured(req, authorization, x_reviewer_token)
    detail = dataset_engine.get_dataset_detail(dataset_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Dataset not found")
    return detail


@app.post("/api/v1/eval/datasets/{dataset_id}/cases/{case_id}/run")
def eval_run_case(
    dataset_id: str,
    case_id: str,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    try:
        return dataset_engine.run_case(dataset_id, case_id, owner=caller["name"] if caller else None)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/v1/eval/datasets/{dataset_id}/run-batch")
def eval_run_batch(
    dataset_id: str,
    body: BatchRunRequest,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    try:
        return dataset_engine.start_batch(dataset_id, owner=caller["name"] if caller else None, case_ids=body.case_ids)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/v1/eval/jobs/{job_id}")
def eval_get_job(
    job_id: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    require_user_if_configured(req, authorization, x_reviewer_token)
    job = dataset_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job


@app.post("/api/v1/eval/jobs/{job_id}/cancel")
def eval_cancel_job(
    job_id: str,
    req: Request,
    origin: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(status_code=403, detail="Origin not allowed")
    from investigate import require_user_if_configured

    require_user_if_configured(req, authorization, x_reviewer_token)
    job = dataset_engine.cancel_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job


@app.get("/api/v1/eval/datasets/{dataset_id}/results")
def eval_get_results(
    dataset_id: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    require_user_if_configured(req, authorization, x_reviewer_token)
    res = dataset_engine.get_dataset_results(dataset_id)
    if not res:
        raise HTTPException(status_code=404, detail="Dataset not found")
    return res


@app.get("/api/v1/eval/datasets/{dataset_id}/report")
def eval_download_report(
    dataset_id: str,
    req: Request,
    format: str = "md",
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    from investigate import require_user_if_configured

    require_user_if_configured(req, authorization, x_reviewer_token)
    res = dataset_engine.get_dataset_results(dataset_id)
    if not res:
        raise HTTPException(status_code=404, detail="Dataset not found")
    if format == "json":
        return JSONResponse(content=res, headers={"Content-Disposition": f"attachment; filename={dataset_id}-evaluation.json"})
    md = dataset_engine.build_markdown_eval_report(res)
    return PlainTextResponse(md, headers={"Content-Disposition": f"attachment; filename={dataset_id}-evaluation.md"})


@app.get("/api/v1/eval/runs/{run_id}")
def eval_get_run(
    run_id: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
) -> Dict[str, Any]:
    from investigate import require_user_if_configured

    caller = require_user_if_configured(req, authorization, x_reviewer_token)
    res = dataset_engine.get_run_detail(run_id)
    if not res:
        raise HTTPException(status_code=404, detail="Evaluation run not found")
    if caller is not None and not auth.can_view_all(caller["role"]) and res.get("owner") != caller["name"]:
        raise HTTPException(status_code=403, detail="Not authorized to access this run")
    return res


trusted = [h.strip() for h in os.environ.get("NEXUS_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",") if h.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=trusted)
