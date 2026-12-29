"""Core logic tests. Run: python tests/test_v3.py (stubs web libraries only if absent)."""
import os, sys, types, pathlib, tempfile, time
from unittest.mock import MagicMock
root = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(root / "backend"))
for m in ("fastapi", "fastapi.concurrency", "fastapi.responses", "pydantic"):
    try: __import__(m)
    except ImportError: sys.modules[m] = MagicMock(BaseModel=object)
class Err(Exception):
    def __init__(self, code, detail=""): self.code = code
class Router:
    def __init__(self, **k): pass
    def get(self, *a, **k): return lambda f: f
    post = get
if isinstance(sys.modules["fastapi"], MagicMock):
    sys.modules["fastapi"].APIRouter, sys.modules["fastapi"].HTTPException = Router, Err
os.environ["NEXUS_DB"] = tempfile.mktemp()
os.environ["NEXUS_DEMO_MODE"] = "1"
os.environ.pop("ANTHROPIC_API_KEY", None)
import json, investigate as I, patches, remediation as R

def run(logs, metric="poolUtil", source="test"):
    pts = [{"metric": metric, "value": 10 if i < 8 else 100, "ts": i} for i in range(16)]
    s = {"service": "s", "source": source, "points": pts, "spans": [], "code": {}, "window": 600,
         "logs": [{"ts": 9, "level": "ERROR", "msg": m, "service": "s"} for m in logs]}
    for a in (I.observer, I.investigator, I.correlation, I.diagnostic, I.validator): a(s)
    return s["diagnosis"]

ok = run(["connection pool exhausted"])
assert ok["status"] == "diagnosed" and "not established" in ok["causation"]
assert run(["disk label printed", "conference room booked"])["status"] == "insufficient_evidence"
assert run(["pool is healthy"])["status"] == "insufficient_evidence"
assert run(["pool timeout 1", "pool timeout 2"])["confidence"] == ok["confidence"]
assert run(["connection pool exhausted"], source="SIMULATED")["evidence"][0]["classification"] == "SYNTHETIC"
assert patches.html_sink("a.innerHTML = safeHtml;") is None
assert ".textContent" in patches.html_sink("a.innerHTML = name;")
R.save({"id": "x", "status": "APPROVED", "decisions": [{"decision": "approve", "time": time.time() - 90000}], "package": {}})
assert R.load("x")["status"] == "APPROVAL EXPIRED"
print("V3 core checks passed")
for f in sorted((root / "samples").iterdir()):
    kind = f.suffix[1:]
    body = json.loads(f.read_text()) if kind == "json" else None
    if body is None:
        body = I.parse(f.name, f.read_bytes())
    if isinstance(body, dict) and "levels" in body:
        continue  # multi-level evaluation dataset is tested by tests/test_multilevel_eval.py
    pts, logs, spans, _ = I.normalize(body)
    s = {"service": "s", "source": "sample", "points": pts, "logs": [{**x, "service": "s"} for x in logs], "spans": spans, "code": {}}
    I.observer(s); I.investigator(s); I.correlation(s)
    if I.diagnostic(s).startswith("REQUEST"): I.investigator(s); I.correlation(s); I.diagnostic(s)
    I.validator(s); d = s["diagnosis"]
    print(f.name, "|", d["status"], "|", d["root_cause"], "|", d["confidence"])

dep = run(["upstream payment API timed out"], metric="apiLatency")
query = run(["slow query 2400 ms: seq scan on orders"], metric="dbLatency")
for d in (dep, query): print("synthetic |", d["status"], "|", d["root_cause"], "|", d["confidence"])
assert dep["component"] == "dependency" and query["component"] == "database"
if isinstance(sys.modules["fastapi"], MagicMock):
    R.save({"id": "y", "status": R.WAITING, "decisions": [], "package": {"plan": 1}})
    def act(what):
        q = types.SimpleNamespace(decision=what, patch_sha256=None, reviewer="QA", comment="", model_dump=lambda: {"decision": what})
        try: return R.decide("y", q, None, None)["status"]
        except Err as e: return e.code
    os.environ["NEXUS_ENV"] = "production"; assert act("approve") == 503
    del os.environ["NEXUS_ENV"]
    assert [act(x) for x in ("revoke", "approve", "approve", "revoke")] == [409, "APPROVED", 409, "REVOKED"]
    assert act("approve") == "APPROVED"
    p = R.load("y"); p["package"]["plan"] = 2; p["status"] = "APPROVED"; R.save(p)
    assert R.load("y")["status"] == "APPROVAL INVALIDATED: plan changed"
    print("approval checks passed (web framework stubbed)")

import auth
auth.add_user("al", "correct-horse-battery", "approver")
assert auth.login("al", "wrong") is None
tok = auth.login("al", "correct-horse-battery")
assert auth.user(tok)["role"] == "approver"
auth.logout(tok); assert auth.user(tok) is None
os.environ["NEXUS_SESSION_TTL"] = "-1"; assert auth.user(auth.login("al", "correct-horse-battery")) is None
R.save({"id": "old", "status": "APPROVED", "decisions": [], "package": {}})
os.environ["NEXUS_SESSION_TTL"] = "3600"
tok2 = auth.login("al", "correct-horse-battery")
try:
    R.history(types.SimpleNamespace(cookies={}), None, None)
    raise AssertionError("unauthenticated history should be rejected once accounts exist")
except Exception as exc:
    assert getattr(exc, "status_code", getattr(exc, "code", None)) == 401
assert any(x["id"] == "old" and x["status"] == "INTEGRITY_FAILURE" for x in R.history(types.SimpleNamespace(cookies={}), "Bearer " + tok2, None))
print("auth and legacy-record checks passed")

if isinstance(sys.modules["fastapi"], MagicMock):
    R.save({"id": "z", "status": R.WAITING, "decisions": [], "package": {"plan": 1}})
    def z(what, token=None):
        q = types.SimpleNamespace(decision=what, patch_sha256=None, reviewer="x", comment="", model_dump=lambda: {"decision": what})
        try: return R.decide("z", q, None, token)["status"]
        except Err as e: return e.code
    os.environ["NEXUS_REVIEWERS"] = json.dumps({"static": {"name": "S", "role": "approver"}})
    os.environ["NEXUS_SESSION_TTL"] = "3600"
    assert z("approve") == 401 and z("approve", "static") == 401  # accounts beat demo and static tokens
    auth.add_user("rev", "another-long-password", "reviewer")
    assert z("approve", auth.login("rev", "another-long-password")) == 403
    t = auth.login("al", "correct-horse-battery")
    assert [z(x, t) for x in ("ready", "approve", "approve", "ready", "close", "approve")] == [409, "APPROVED", 409, "READY_FOR_TEST", "CLOSED", 409]
    ev = R.events("z"); assert ev["chain_intact"] and ev["events"][-1]["previous"] == "READY_FOR_TEST" and ev["events"][-1]["actor"] == "al"
    c = R.db()
    with c:
        c.execute("DROP TRIGGER no_UPDATE"); c.execute("UPDATE events SET body = '{}' WHERE seq = 1")
    assert not R.chain_intact(c); c.close()
    for _ in range(5): auth.login("rev", "bad")
    assert auth.login("rev", "another-long-password") is None
    print("state machine, mode, audit tamper and lockout checks passed")
