"""Level 2 Human Approval Gate & Remediation Planning (plus Auth/Session endpoints).

Safety boundary: planning only. Nothing in this module executes, applies, or deploys
any change to an investigated system. Every decision is an append-only, hash-chained
SQLite audit record.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

import auth
import database

router = APIRouter(prefix="/api/v1")
GATE = (
    "Investigation and remediation planning completed. No changes have been applied. "
    "Human approval is required before any external action."
)
WAITING = "WAITING FOR HUMAN APPROVAL"

# cause -> (fix, suggestion, alternative, risk, severity, likelihood, mitigation, component impact, metric to verify, rollback)
BOOK = {
    "Slow or lock-blocked queries": (
        "Optimise the slow query",
        "Run EXPLAIN on a non-production copy. If it confirms a full scan, consider: CREATE INDEX CONCURRENTLY ON <table> (<filter_columns>);  (PostgreSQL syntax)",
        "Rewrite or paginate the query, or cache results (risk: stale data)",
        "Index build adds I/O load and slows writes",
        "High",
        "Medium",
        "Build off-peak and test write latency first",
        "Database reads and writes, and services that query the table",
        "dbLatency",
        "Drop the new index and restore the previous query version",
    ),
    "Database connection pool exhaustion": (
        "Release leaked connections",
        "Ensure every acquisition is closed on all paths (context manager or finally). Review pool size only after that.",
        "Raise pool size (risk: overloads the database)",
        "A larger or changed pool can exceed database connection limits",
        "High",
        "Medium",
        "Check the database connection limit and load test",
        "Services sharing the pool; restarts may briefly interrupt requests",
        "poolUtil",
        "Redeploy the previous code and pool settings",
    ),
    "Frontend memory leak": (
        "Clean up listeners and timers",
        "Return a cleanup function from effects that add listeners, timers or subscriptions.",
        "Cap or virtualise retained data",
        "Cleanup can remove a subscription still needed",
        "Medium",
        "Medium",
        "Test mount and unmount cycles",
        "Affected browser views; no server downtime expected",
        "domHeapMb",
        "Restore the previous frontend build",
    ),
    "Server out-of-memory pressure": (
        "Bound memory use",
        "Stream large payloads in chunks and cap request size.",
        "Raise the memory limit (risk: only delays failure)",
        "Streaming changes can truncate or reorder data",
        "High",
        "Medium",
        "Compare checksums of processed files in staging",
        "Upload handling and pod capacity; rolling deploy assumed",
        "mem",
        "Redeploy the previous image and limits",
    ),
    "Slow external dependency": (
        "Bound calls to the dependency",
        "Set timeouts, limit retries with backoff and consider a circuit breaker.",
        "Serve cached or partial results (risk: stale data)",
        "Short timeouts can fail requests that would have succeeded",
        "High",
        "Medium",
        "Tune from measured latency in staging",
        "Callers of the dependency",
        "apiLatency",
        "Restore previous timeout and retry settings",
    ),
    "Traffic surge": (
        "Limit or scale for load",
        "Add rate limiting or capacity after confirming the traffic source.",
        "Queue non-urgent work",
        "Legitimate users may be throttled",
        "Medium",
        "Medium",
        "Start with monitoring-only limits",
        "All callers of the service",
        "request_rate",
        "Restore previous limits and replica count",
    ),
}

LOCK = threading.Lock()
LIVE = ("APPROVED", "READY_FOR_TEST")
OPEN = (
    WAITING,
    "CHANGES REQUESTED",
    "REVOKED",
    "APPROVAL EXPIRED",
    "APPROVAL INVALIDATED: patch changed",
    "APPROVAL INVALIDATED: plan changed",
)
# action -> (states it is allowed from, resulting state)
MOVES = {
    "approve": (OPEN, "APPROVED"),
    "reject": (OPEN, "REJECTED"),
    "changes": (OPEN, "CHANGES REQUESTED"),
    "revoke": (LIVE, "REVOKED"),
    "ready": (("APPROVED",), "READY_FOR_TEST"),
    "close": (LIVE + ("REJECTED", "REVOKED"), "CLOSED"),
}


def ref(e: dict[str, Any]) -> str:
    when = time.strftime(" at %Y-%m-%d %H:%M:%S UTC", time.gmtime(e["ts"])) if e.get("ts") else ""
    where = e.get("origin") or e.get("source") or "trace data"
    cls = e.get("classification") or e.get("role") or ""
    tag = f"[{e.get('kind', 'ev')}{'/' + cls if cls else ''}]"
    return f"{e['id']} {tag} {where}{when}: {e['text']}"


def patch_hash(patch: Any) -> str:
    return hashlib.sha256(json.dumps(patch, sort_keys=True).encode("utf-8")).hexdigest()


def plan_hash(package: dict[str, Any]) -> str:
    return patch_hash({k: v for k, v in package.items() if k != "Human approval status"})


def build(sid: str, d: dict[str, Any], trace: list[str], patch: dict[str, str] | None = None, owner: str | None = None) -> dict[str, Any]:
    cause = d["root_cause"] if d["status"] == "diagnosed" else None
    incident = {
        "Service": d["service"],
        "Component": d["component"],
        "Severity": d["severity"],
        "Data source": d["source"],
    }
    base: dict[str, Any] = {
        "Incident summary": incident,
        "Detected anomaly": d["impact"],
        "Root cause diagnosis": f"{d['root_cause']} ({d['causation']}, hypothesis until tested)",
        "Supporting evidence": [ref(e) for e in d["evidence"]] or ["None"],
        "Confidence score": f"{d['confidence']}% from fixed rules: {d['confidence_parts']}",
    }
    if cause not in BOOK:
        plan: dict[str, Any] = {
            "Recommended remediation": "No fix recommended: evidence is insufficient. Collect logs and traces, then re-run.",
            "Alternative solutions": d["alternatives"],
            "Risk assessment": "Changing the system now risks treating the wrong cause.",
            "Impact analysis": "No change proposed.",
            "Validation strategy": ["Capture baseline metrics", "Collect missing evidence"],
            "Rollback plan": "Not applicable: nothing is to be changed.",
        }
    else:
        fix, how, alt, risk, sev, like, mit, impact, metric, back = BOOK[cause]
        sig = d["signal"]
        plan = {
            "Recommended remediation": {
                "Action": fix,
                "Suggestion (not applied)": how,
                "Why": f"Matches the diagnosis: {cause}",
            },
            "Alternative solutions": [alt] + [f"Other hypothesis: {a}" for a in d["alternatives"][:2]],
            "Risk assessment": {
                "Overall": f"{sev} (highest listed risk, rated by a fixed playbook, not measured)",
                "Risk": risk,
                "Severity": sev,
                "Likelihood": like,
                "Mitigation": mit,
                "Also check": "Security: review the diff. Data integrity: compare results. Compatibility: confirm database and runtime versions.",
            },
            "Impact analysis": {
                "Estimated, not measured": impact,
                "Users": "Slow or failed requests may continue until fixed",
                "Downtime": "Unknown until tested in staging",
            },
            "Validation strategy": [
                f"Record baseline {metric}, error rate and latency",
                "Apply only in a test environment, by a human",
                "Verify results are unchanged and tests pass",
                f"Success: {metric} returns near its baseline ({sig['baseline']:g} for {sig['metric']}) with no new errors",
                "Failure: errors rise, results differ or no improvement",
                "Monitor for 24 hours after release",
            ],
            "Rollback plan": [
                "Trigger: any failure condition above",
                "Prerequisite: record current version and configuration; take a verified backup",
                back,
                f"Verify {metric} and error rate match the recorded baseline",
            ],
        }
    plan["Hypothesis comparison"] = [f"{h['cause']}: score {h['score']} ({h['why']})" for h in d.get("hypotheses", [])]
    basis = [e["id"] for e in d["supporting"]]
    code = [f"{e['id']} {e['source']}" for e in d["evidence"] if e.get("kind") == "code"]
    plan["Basis for this plan"] = {
        "Diagnosis": d["root_cause"],
        "Supporting evidence IDs": ", ".join(basis) or "none",
        "Metrics": d["impact"],
        "Code to review (static match, not proof)": ", ".join(code) or "none",
    }
    grouped_ev: dict[str, list[str]] = {
        "DIRECT": [],
        "SUPPORTING": [],
        "INDIRECT": [],
        "CONTEXTUAL": [],
        "CONTRADICTORY": [],
        "SYNTHETIC": [],
    }
    for e in d.get("evidence", []):
        bucket = e.get("classification") or e.get("role") or "CONTEXTUAL"
        grouped_ev.setdefault(bucket, []).append(f"{e['id']}: {e['text'][:180]}")

    base["How this was produced"] = trace + ["Remediation, risk, impact, validation, rollback: fixed playbook (no LLM)"]
    body = {**base, **plan}
    return {
        "patch_sha256": patch_hash(patch) if patch else None,
        "id": sid,
        "owner": owner,
        "created": time.time(),
        "status": WAITING,
        "notice": GATE,
        "decisions": [],
        "package": {
            **body,
            "Proposed patch": patch or "Not generated: no supported rule matched the source and evidence with enough certainty.",
            "Prerequisites": ["Named reviewer", "Staging environment", "Verified backup"],
            "Outstanding uncertainties": d["contradicting"] + ["Cause not confirmed by a controlled test"],
            "Evidence classification": {k: v for k, v in grouped_ev.items() if v},
            "Diagnosis verification": {
                "State": f"{d['verification']} (never VERIFIED: nothing was reproduced)",
                "Provenance": d["provenance"],
                "Evidence coverage": d["evidence_coverage"],
                "Correlations": d["correlation_detail"] or "none",
                "Confidence": d.get("confidence_explanation") or "rule score, not a calibrated probability",
                "Sandbox execution": "unavailable",
            },
        },
    }


def db():
    c = database.connect()
    c.execute("CREATE TABLE IF NOT EXISTS packages (id TEXT PRIMARY KEY, body TEXT, owner TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, sid TEXT, body TEXT, prev TEXT, hash TEXT)")
    for op in ("UPDATE", "DELETE"):
        c.execute(f"CREATE TRIGGER IF NOT EXISTS no_{op} BEFORE {op} ON events BEGIN SELECT RAISE(ABORT, 'append-only'); END")
    return c


def digest(prev: str, sid: str, body: str) -> str:
    return hashlib.sha256(json.dumps([prev, sid, body]).encode("utf-8")).hexdigest()


def chain_intact(c: sqlite3.Connection) -> bool:
    prev = ""
    for sid, body, p, h in c.execute("SELECT sid, body, prev, hash FROM events ORDER BY seq"):
        if p != prev or h != digest(p, sid, body):
            return False
        prev = h
    return True


def save(p: dict[str, Any]) -> None:
    with closing(db()) as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            old = c.execute("SELECT body FROM packages WHERE id = ?", (p["id"],)).fetchone()
            c.execute(
                "INSERT OR REPLACE INTO packages (id, body, owner) VALUES (?,?,?)",
                (p["id"], json.dumps(p), p.get("owner")),
            )
            last = c.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last[0] if last else ""
            latest_dec = (p["decisions"] or [None])[-1]
            body = json.dumps(
                {
                    "time": time.time(),
                    "status": p["status"],
                    "decision": latest_dec,
                    "type": latest_dec.get("decision", "update") if latest_dec else "package_created",
                    "session": p["id"],
                    "actor": latest_dec.get("reviewer") if latest_dec else (p.get("owner") or "system"),
                    "previous": json.loads(old[0]).get("status") if old else None,
                    "package_sha256": plan_hash(p["package"]),
                }
            )
            c.execute(
                "INSERT INTO events (sid, body, prev, hash) VALUES (?,?,?,?)",
                (p["id"], body, prev, digest(prev, p["id"], body)),
            )
            c.commit()
        except Exception:
            c.rollback()
            raise


def load(sid: str | None = None):
    with closing(db()) as c:
        rows = c.execute(
            "SELECT id, body, owner FROM packages WHERE ? IS NULL OR id = ? ORDER BY rowid DESC LIMIT 100",
            (sid, sid),
        ).fetchall()
    if sid and not rows:
        raise HTTPException(404, "No approval package")
    out = []
    for i, b, owner in rows:
        data = {"id": i, "owner": owner, "created": 0, "status": "UNKNOWN", "decisions": [], "package": {}, **json.loads(b)}
        if data["owner"] is None and owner is not None:
            data["owner"] = owner
        out.append(data)
    for p in out:
        if p["status"] in LIVE:
            ok = next((x for x in reversed(p["decisions"]) if x.get("decision") == "approve"), None)
            if not ok or (production() and ok.get("mode") != "account"):
                p["status"] = "INTEGRITY_FAILURE"
            elif p.get("patch_sha256") and p["patch_sha256"] != patch_hash(p["package"].get("Proposed patch")):
                p["status"] = "APPROVAL INVALIDATED: patch changed"
            elif ok.get("package_sha256", plan_hash(p["package"])) != plan_hash(p["package"]):
                p["status"] = "APPROVAL INVALIDATED: plan changed"
            elif time.time() - ok["time"] > float(os.environ.get("NEXUS_APPROVAL_TTL", 86400)):
                p["status"] = "APPROVAL EXPIRED"
        p["package"]["Human approval status"] = p["status"]
    return out[0] if sid else out


def production() -> bool:
    return os.environ.get("NEXUS_ENV") == "production"


def auth_mode() -> str:
    """account, static-token, demo or unconfigured. Accounts always win; production allows accounts only."""
    if auth.has_users():
        return "account"
    if not production() and os.environ.get("NEXUS_REVIEWERS"):
        return "static-token"
    return "demo" if not production() and os.environ.get("NEXUS_DEMO_MODE") == "1" else "unconfigured"


def _extract_token(
    req: Request | None,
    authorization: str | None = None,
    x_reviewer_token: str | None = None,
) -> tuple[str | None, bool]:
    """Return (token, came_from_cookie)."""
    if x_reviewer_token:
        return x_reviewer_token, False
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip(), False
    if req is not None:
        ck = req.cookies.get("nexus_session")
        if ck:
            return ck, True
    return None, False


def _current_user(req: Request | None, authorization: str | None, x_reviewer_token: str | None) -> tuple[dict[str, Any] | None, bool]:
    tok, from_cookie = _extract_token(req, authorization, x_reviewer_token)
    if not tok:
        return None, False
    return auth.user(tok), from_cookie


def _verify_csrf(req: Request, user: dict[str, Any], from_cookie: bool) -> None:
    if not from_cookie:
        return
    expected = user.get("csrf")
    provided = req.headers.get("x-csrf-token")
    if expected and provided != expected:
        raise HTTPException(403, "Invalid or missing CSRF token")


def _require_read_user(req: Request, authorization: str | None, x_reviewer_token: str | None) -> dict[str, Any] | None:
    if not auth.has_users() and not production():
        return None
    u, _ = _current_user(req, authorization, x_reviewer_token)
    if not u:
        raise HTTPException(401, "Authentication required")
    return u


def _check_origin(origin: str | None) -> None:
    if origin and not origin.startswith(("http://localhost:", "http://127.0.0.1:")):
        raise HTTPException(403, "Origin not allowed")


@router.get("/auth-mode")
def mode_info():
    has_u = auth.has_users()
    return {
        "mode": auth_mode(),
        "has_users": has_u,
        "auth_required": has_u or production(),
        "hash_algo": auth.hash_algo_name(),
        "registration_open": os.environ.get("NEXUS_ALLOW_REGISTRATION") == "1",
        "bootstrap_open": (not has_u) and (not production() or os.environ.get("NEXUS_ALLOW_BOOTSTRAP") == "1"),
    }


@router.get("/auth/me")
def auth_me(
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    u, _ = _current_user(req, authorization, x_reviewer_token)
    if not u:
        return {"authenticated": False, "user": None, **mode_info()}
    return {
        "authenticated": True,
        "user": {"name": u["name"], "role": u["role"], "expires": u["expires"]},
        "csrf": u["csrf"],
        **mode_info(),
    }


class Decision(BaseModel):
    decision: str = Field(pattern="^(approve|reject|changes|revoke|ready|close)$")
    reviewer: str = Field(min_length=2, max_length=80)
    comment: str = Field(default="", max_length=1000)
    patch_sha256: str | None = None
    expected_status: str | None = None


class Login(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=12, max_length=200)
    role: str = Field(default="user")


class StatusUpdate(BaseModel):
    disabled: bool


class RoleUpdate(BaseModel):
    role: str = Field(pattern="^(admin|approver|reviewer|user)$")


@router.post("/login")
def login(body: Login, req: Request, response: Response):
    _check_origin(req.headers.get("origin"))
    client_ip = req.client.host if req.client else ""
    meta = auth.login_with_meta(body.name, body.password, client_key=client_ip)
    if not meta:
        raise HTTPException(401, "Sign-in failed or temporarily locked (5 failed attempts lock for 15 minutes)")
    ttl = int(float(os.environ.get("NEXUS_SESSION_TTL", 3600)))
    response.set_cookie(
        key="nexus_session",
        value=meta["token"],
        max_age=max(0, ttl),
        httponly=True,
        samesite="lax",
        secure=production(),
        path="/",
    )
    return {
        "token": meta["token"],
        "csrf": meta["csrf"],
        "name": meta["name"],
        "role": meta["role"],
        "expires": meta["expires"],
    }


@router.post("/auth/bootstrap")
def bootstrap_admin(body: RegisterRequest, req: Request):
    """One-time setup to create the initial admin account when the users table is empty."""
    _check_origin(req.headers.get("origin"))
    if auth.has_users():
        raise HTTPException(403, "Bootstrap disabled: accounts already exist")
    if production() and os.environ.get("NEXUS_ALLOW_BOOTSTRAP") != "1":
        raise HTTPException(403, "Bootstrap disabled in production without NEXUS_ALLOW_BOOTSTRAP=1")
    try:
        info = auth.add_user(body.name, body.password, "admin")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Account already exists")
    return {"created": True, **info}


@router.post("/auth/register")
def register_user(
    body: RegisterRequest,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    """Controlled account creation.

    - Admins may create accounts with any role.
    - Public self-registration requires NEXUS_ALLOW_REGISTRATION=1 and ALWAYS creates role='user'.
    """
    _check_origin(req.headers.get("origin"))
    caller, from_cookie = _current_user(req, authorization, x_reviewer_token)
    if caller and caller["role"] == "admin":
        _verify_csrf(req, caller, from_cookie)
        target_role = body.role
    elif os.environ.get("NEXUS_ALLOW_REGISTRATION") == "1" and not production():
        if body.role != "user":
            raise HTTPException(403, "Self-registration can only create standard 'user' accounts")
        target_role = "user"
    else:
        raise HTTPException(403, "Registration is restricted. Ask an administrator to create your account.")
    try:
        info = auth.add_user(body.name, body.password, target_role)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username already exists")
    return {"created": True, **info}


@router.post("/logout")
def logout(
    req: Request,
    response: Response,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    tok, _ = _extract_token(req, authorization, x_reviewer_token)
    auth.logout(tok)
    response.delete_cookie("nexus_session", path="/")
    return {"signed_out": True}


@router.get("/admin/users")
def admin_list_users(
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    u, _ = _current_user(req, authorization, x_reviewer_token)
    if not u:
        raise HTTPException(401, "Authentication required")
    if u["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    return {"users": auth.list_users()}


@router.post("/admin/users/{name}/status")
def admin_set_status(
    name: str,
    body: StatusUpdate,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    u, from_cookie = _current_user(req, authorization, x_reviewer_token)
    if not u:
        raise HTTPException(401, "Authentication required")
    if u["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    _verify_csrf(req, u, from_cookie)
    if name == u["name"] and body.disabled:
        raise HTTPException(400, "Cannot disable your own active admin account")
    if not auth.set_user_disabled(name, body.disabled):
        raise HTTPException(404, "User not found")
    return {"name": name, "disabled": body.disabled}


@router.post("/admin/users/{name}/role")
def admin_set_role(
    name: str,
    body: RoleUpdate,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    u, from_cookie = _current_user(req, authorization, x_reviewer_token)
    if not u:
        raise HTTPException(401, "Authentication required")
    if u["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    _verify_csrf(req, u, from_cookie)
    if not auth.set_user_role(name, body.role):
        raise HTTPException(404, "User not found")
    return {"name": name, "role": body.role}


@router.get("/approvals")
def history(
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    caller = _require_read_user(req, authorization, x_reviewer_token)
    items = load()
    if caller and not auth.can_view_all(caller["role"]):
        items = [p for p in items if p.get("owner") == caller["name"]]
    return [
        {
            "id": p["id"],
            "created": p.get("created", 0),
            "status": p["status"],
            "owner": p.get("owner"),
            "cause": p["package"].get("Root cause diagnosis", "Not recorded (older record)"),
        }
        for p in items
    ]


@router.get("/approvals/{sid}")
def package(
    sid: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    caller = _require_read_user(req, authorization, x_reviewer_token)
    p = load(sid)
    if caller and not auth.can_view_all(caller["role"]) and p.get("owner") != caller["name"]:
        raise HTTPException(403, "Not authorized to view this approval package")
    return p


@router.post("/approvals/{sid}")
def decide(
    sid: str,
    d: Decision,
    req: Request,
    origin: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    _check_origin(origin)
    with LOCK:
        p = load(sid)
        who = {"reviewer": d.reviewer, "authenticated": False, "role": "demo"}
        mode = auth_mode()
        if mode == "unconfigured":
            raise HTTPException(503, "Approvals disabled: create a reviewer account, or set NEXUS_DEMO_MODE=1 for local demos")
        if mode != "demo":
            if mode == "account":
                user, from_cookie = _current_user(req, authorization, x_reviewer_token)
                if user and req is not None:
                    _verify_csrf(req, user, from_cookie)
            else:
                try:
                    reviewers = json.loads(os.environ["NEXUS_REVIEWERS"])
                except (KeyError, json.JSONDecodeError):
                    raise HTTPException(503, "Invalid NEXUS_REVIEWERS configuration")
                user = reviewers.get(x_reviewer_token or "")
            if not user:
                raise HTTPException(401, "Sign-in required")
            role = user.get("role", "user")
            if d.decision == "changes":
                if not auth.can_request_changes(role):
                    raise HTTPException(403, "Reviewer, approver, or admin role required")
            else:
                if not auth.can_approve(role):
                    raise HTTPException(403, "Approver role required")
            who = {"reviewer": user["name"], "authenticated": True, "role": role}

        if d.expected_status and p["status"] != d.expected_status:
            raise HTTPException(409, f"Approval state changed concurrently (expected {d.expected_status}, found {p['status']}). Refresh and review again.")
        if p.get("patch_sha256") and d.decision == "approve":
            if not d.patch_sha256 == p["patch_sha256"] == patch_hash(p["package"].get("Proposed patch")):
                raise HTTPException(409, "Patch hash missing or changed: review the current patch")
        allowed, result = MOVES[d.decision]
        if p["status"] not in allowed:
            raise HTTPException(409, f"Cannot {d.decision} from state {p['status']}")

        p["status"] = result
        seen = {k: v for k, v in p["package"].items() if k != "Human approval status"}
        p["decisions"].append(
            {
                **d.model_dump(exclude={"expected_status"}),
                **who,
                "mode": mode,
                "patch_sha256": p.get("patch_sha256"),
                "session": sid,
                "time": time.time(),
                "package_sha256": hashlib.sha256(json.dumps(seen, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
        p["package"]["Human approval status"] = p["status"]
        save(p)  # records the review only; never executes anything
    return p


def text(v: Any, depth: int = 0) -> str:
    if isinstance(v, dict):
        return "\n".join(f"{'  ' * depth}- {k}: {text(x, depth + 1).lstrip('- ')}" for k, x in v.items())
    if isinstance(v, list):
        return "\n" * (depth > 0) + "\n".join(f"{'  ' * depth}- {x}" for x in v)
    return str(v)


@router.get("/approvals/{sid}/events")
def events(
    sid: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    caller = _require_read_user(req, authorization, x_reviewer_token)
    p = load(sid)
    if caller and not auth.can_view_all(caller["role"]) and p.get("owner") != caller["name"]:
        raise HTTPException(403, "Not authorized to view audit events for this package")
    with closing(db()) as c:
        out = {
            "chain_intact": chain_intact(c),
            "events": [{**json.loads(b), "hash": h} for b, h in c.execute("SELECT body, hash FROM events WHERE sid = ? ORDER BY seq", (sid,))],
        }
    return out


@router.get("/approvals/{sid}/report", response_class=PlainTextResponse)
def report(
    sid: str,
    req: Request,
    authorization: str | None = Header(default=None),
    x_reviewer_token: str | None = Header(default=None),
):
    caller = _require_read_user(req, authorization, x_reviewer_token)
    p = load(sid)
    if caller and not auth.can_view_all(caller["role"]) and p.get("owner") != caller["name"]:
        raise HTTPException(403, "Not authorized to download this report")
    body = "".join(f"\n## {k}\n{text(v)}\n" for k, v in p["package"].items())
    log = "".join(
        f"\n- {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(x['time']))} {x['decision']} by {x['reviewer']}: {x['comment']} (package SHA-256 {x['package_sha256']})"
        for x in p["decisions"]
    )
    return PlainTextResponse(
        f"# NEXUS AI approval package {sid}\n\n**Status: {p['status']}**\n\n{p['notice']}\n{body}\n## Human decisions\n{log or 'None yet'}\n",
        headers={"Content-Disposition": f"attachment; filename={sid}-approval.md"},
    )
