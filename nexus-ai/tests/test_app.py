import io, os, pathlib, sys, zipfile
root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "backend"))
os.environ.pop("ANTHROPIC_API_KEY", None)
import pytest
from fastapi.testclient import TestClient
import main
c = TestClient(main.app)

def send(data, kind):
    return c.post("/api/v1/ingest?upload=true&source=test", content=data, headers={"content-type": kind})

def diagnosis(r):
    return c.get("/api/v1/sessions/" + r.json()["sessions"][0]).json()["diagnosis"]

@pytest.mark.parametrize("name,kind,expect", [
    ("db-pool-exhaustion.json", "application/json", "connection pool"),
    ("frontend-memory-leak.csv", "text/csv", "memory leak"),
    ("server-oom-incident.log", "text/plain", "out-of-memory")])
def test_samples(name, kind, expect):
    assert expect in diagnosis(send((root / "samples" / name).read_bytes(), kind))["root_cause"].lower()

@pytest.mark.parametrize("data,kind", [(b"", "text/csv"), (b"{bad", "application/json"), (b"[1]", "application/json"),
    (b"a,b\n1,2", "text/csv"), (b"not a zip", "application/zip"), (b"\xff\xfe\x00", "text/plain")])
def test_invalid(data, kind):
    assert send(data, kind).status_code == 422

def make_zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)
    return b.getvalue()

def test_zip_links_code_and_logs():
    log = (root / "samples/server-oom-incident.log").read_text()
    d = diagnosis(send(make_zip({"logs/a.log": log, "src/upload_handler.py": "x = 1"}), "application/zip"))
    assert any(e["kind"] == "code" for e in d["evidence"]) and "src/upload_handler.py" in d["files"]

def test_zip_traversal():
    assert send(make_zip({"../evil.py": "x"}), "application/zip").status_code == 422

def test_sessions_isolated_and_unknown():
    log = (root / "samples/server-oom-incident.log").read_bytes()
    a, b = send(log, "text/plain").json()["sessions"][0], send(log, "text/plain").json()["sessions"][0]
    assert a != b and c.get("/api/v1/sessions/nope").status_code == 404

def test_level2_gate():
    sid = c.post("/api/v1/demo").json()["sessions"][0]
    p = c.get(f"/api/v1/approvals/{sid}").json()
    assert p["status"] == "WAITING FOR HUMAN APPROVAL" and "No changes have been applied" in p["notice"]
    assert "orders_repo.py line 3" in str(p["package"]["Supporting evidence"]) and "Rollback plan" in p["package"]
    assert c.post(f"/api/v1/approvals/{sid}", json={"decision": "apply", "reviewer": "QA"}).status_code == 422
    ok = {"decision": "approve", "reviewer": "QA"}
    assert c.post(f"/api/v1/approvals/{sid}", json=ok).json()["status"] == "APPROVED"
    assert c.post(f"/api/v1/approvals/{sid}", json=ok).status_code == 409
    assert "Status: APPROVED" in c.get(f"/api/v1/approvals/{sid}/report").text

NEED = ["Incident summary", "Detected anomaly", "Root cause diagnosis", "Supporting evidence", "Confidence score", "Recommended remediation",
        "Alternative solutions", "Risk assessment", "Impact analysis", "Validation strategy", "Rollback plan", "Prerequisites",
        "Outstanding uncertainties", "Human approval status"]

@pytest.mark.parametrize("name,kind", [("db-pool-exhaustion.json", "application/json"), ("frontend-memory-leak.csv", "text/csv"), ("server-oom-incident.log", "text/plain")])
def test_sample_to_decision(name, kind):
    sid = send((root / "samples" / name).read_bytes(), kind).json()["sessions"][0]
    p = c.get(f"/api/v1/approvals/{sid}").json()
    assert all(k in p["package"] for k in NEED)
    assert c.post(f"/api/v1/approvals/{sid}", json={"decision": "reject", "reviewer": "QA"}).json()["status"] == "REJECTED"
    report = c.get(f"/api/v1/approvals/{sid}/report").text
    assert all("## " + k in report for k in NEED)

def test_code_is_inspected_not_run():
    bad = 'raise SystemExit("executed")\ndef load(f):\n    password = "hunter2"; return f.read()\n'
    d = diagnosis(send(make_zip({"a.log": (root / "samples/server-oom-incident.log").read_text(), "src/x.py": bad}), "application/zip"))
    hit = [e["text"] for e in d["evidence"] if e["kind"] == "code"]
    assert "line 3 in load()" in hit[0] and "hunter2" not in str(hit)

def test_host_and_origin_restrictions():
    assert c.get("/api/v1/approvals", headers={"host": "evil.example"}).status_code == 400
    assert "access-control-allow-origin" not in c.get("/api/v1/approvals", headers={"origin": "https://evil.example"}).headers
    assert c.post("/api/v1/demo", headers={"origin": "https://evil.example"}).status_code == 403

def test_otlp_logs_and_metrics():
    pts = [{"asDouble": 40 if i < 8 else 900, "timeUnixNano": str((1_700_000_000 + i) * 10**9)} for i in range(12)]
    res = {"attributes": [{"key": "service.name", "value": {"stringValue": "otel-svc"}}]}
    body = {"resourceMetrics": [{"resource": res, "scopeMetrics": [{"metrics": [{"name": "dbLatency", "gauge": {"dataPoints": pts}}]}]}]}
    before = {x["id"] for x in c.get("/api/v1/approvals").json()}
    assert c.post("/api/v1/otlp/v1/metrics", json=body).status_code == 200
    assert c.get("/api/v1/approvals").json()[0]["id"] not in before

def test_prometheus_poll(monkeypatch):
    import io, json, time, investigate
    seen = []
    result = {"data": {"result": [{"metric": {"job": "api"}, "values": [[time.time(), "5"]]}]}}
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.invalid")
    monkeypatch.setenv("PROMETHEUS_QUERIES", '{"dbLatency":"q"}')
    monkeypatch.setattr(investigate.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(json.dumps(result).encode()))
    monkeypatch.setattr(investigate, "process", lambda body, source: seen.append((body, source)))
    def stop(_): raise KeyboardInterrupt
    monkeypatch.setattr(investigate.time, "sleep", stop)
    with pytest.raises(KeyboardInterrupt):
        investigate.poll_prometheus()
    assert seen[0][1] == "live Prometheus" and seen[0][0]["metrics"][0]["service"] == "api"

def test_invented_llm_citation_is_dropped(monkeypatch):
    import investigate
    monkeypatch.setattr(investigate, "llm", lambda *a, **k: "Proven by [LOG-999].")
    d = diagnosis(send((root / "samples/server-oom-incident.log").read_bytes(), "text/plain"))
    assert d["explanation"] is None

def test_states_sinks_and_audit():
    d = diagnosis(send(make_zip({"a.log": (root / "samples/server-oom-incident.log").read_text(), "ui/a.js": "el.innerHTML = q;"}), "application/zip"))
    assert d["verification"] in ("HYPOTHESIS", "SUPPORTED") and "HTML sink" in str(d["evidence"])
    sid = c.post("/api/v1/demo").json()["sessions"][0]
    c.post(f"/api/v1/approvals/{sid}", json={"decision": "approve", "reviewer": "QA"})
    a = c.get(f"/api/v1/approvals/{sid}/events").json()
    assert a["chain_intact"] and [e["status"] for e in a["events"]][-1] == "APPROVED"

def test_patch_binding_and_roles(monkeypatch):
    import json, patches
    src = "def q(pool):\n    conn = pool.getconn()\n    return conn.execute('x').fetchall()\n"
    assert "finally:\n        pool.putconn(conn)" in patches.pool_leak(src)
    assert patches.pool_leak(src.replace("conn.execute('x').fetchall()", "conn")) is None
    sid = send(make_zip({"a.log": (root / "samples/server-oom-incident.log").read_text(), "ui/a.js": "el.innerHTML = q;\n"}), "application/zip").json()["sessions"][0]
    url = "/api/v1/approvals/" + sid
    p = c.get(url).json()
    assert "+el.textContent = q;" in p["package"]["Proposed patch"]["ui/a.js"]
    ok = {"decision": "approve", "reviewer": "typed"}
    assert c.post(url, json=ok).status_code == 409
    monkeypatch.setenv("NEXUS_REVIEWERS", json.dumps({"v": {"name": "Vi", "role": "viewer"}, "a": {"name": "Al", "role": "approver"}}))
    ok["patch_sha256"] = p["patch_sha256"]
    assert c.post(url, json=ok).status_code == 401
    assert c.post(url, json=ok, headers={"X-Reviewer-Token": "v"}).status_code == 403
    assert c.post(url, json=ok, headers={"X-Reviewer-Token": "a"}).json()["decisions"][-1]["reviewer"] == "Al"
