"""End-to-end real-HTTP integration tests for NEXUS AI V3.

Starts a live uvicorn instance against an isolated temp SQLite database and probes
all core endpoints using Python stdlib `urllib.request` (no pytest/httpx required).

Run:
  python tests/integration_verify.py
"""
from __future__ import annotations

import http.cookiejar
import io
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_zip(files: dict[str, str], duplicate: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
        if duplicate:
            z.writestr(duplicate, "duplicate-content")
    return buf.getvalue()


class Client:
    def __init__(self, base: str):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def req(self, method: str, path: str, body=None, headers: dict | None = None):
        hdrs = dict(headers or {})
        data = None
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        r = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(r, timeout=15) as resp:
                raw = resp.read()
                ct = resp.headers.get("Content-Type", "")
                parsed = json.loads(raw.decode()) if "json" in ct else raw.decode("utf-8", "replace")
                return resp.status, parsed, dict(resp.headers)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw.decode())
            except Exception:
                parsed = raw.decode("utf-8", "replace")
            return e.code, parsed, dict(e.headers)


def test_legacy_migration(tmp_dir: str) -> None:
    """Verify upgrading an older V2 users/packages DB preserves all rows."""
    legacy_db = os.path.join(tmp_dir, "legacy.db")
    c = sqlite3.connect(legacy_db)
    c.execute(
        "CREATE TABLE users (name TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('reviewer','approver')), salt BLOB NOT NULL, pw BLOB NOT NULL)"
    )
    c.execute("INSERT INTO users VALUES ('legacy_approver', 'approver', ?, ?)", (b"1" * 16, b"2" * 32))
    c.execute("CREATE TABLE packages (id TEXT PRIMARY KEY, body TEXT)")
    c.execute("INSERT INTO packages VALUES ('NEX-OLD', ?)", (json.dumps({"id": "NEX-OLD", "status": "APPROVED", "decisions": [], "package": {}}),))
    c.commit()
    c.close()

    env_backup = os.environ.get("NEXUS_DB")
    os.environ["NEXUS_DB"] = legacy_db
    sys.path.insert(0, str(BACKEND))
    import database, auth, remediation

    database.reset_init_cache()
    users = auth.list_users()
    assert any(u["name"] == "legacy_approver" and u["role"] == "approver" for u in users), "legacy user lost"
    auth.add_user("new_admin", "StrongAdminPass#2026", "admin")
    auth.add_user("new_user", "StrongUserPass#2026", "user")
    assert remediation.load("NEX-OLD")["status"] == "INTEGRITY_FAILURE"  # legacy unsigned approval flagged
    if env_backup is None:
        os.environ.pop("NEXUS_DB", None)
    else:
        os.environ["NEXUS_DB"] = env_backup
    print("[PASS] Legacy DB migration preserves existing records & enables admin/user roles")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        test_legacy_migration(tmp)

        db_file = os.path.join(tmp, "integration.db")
        port = free_port()
        env = os.environ.copy()
        env["NEXUS_DB"] = db_file
        env["NEXUS_ENV"] = "development"
        env["NEXUS_DEMO_MODE"] = "0"
        env["GEMINI_API_KEY"] = ""  # isolate from local backend/.env
        env["ANTHROPIC_API_KEY"] = ""
        env.pop("NEXUS_REVIEWERS", None)
        env.pop("NEXUS_ALLOW_REGISTRATION", None)

        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(BACKEND),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        base = f"http://127.0.0.1:{port}"
        try:
            # Wait for server
            ready = False
            for _ in range(40):
                try:
                    st_code, data, _ = Client(base).req("GET", "/health")
                    if st_code == 200 and data.get("status") == "healthy":
                        ready = True
                        break
                except Exception:
                    time.sleep(0.25)
            assert ready, "uvicorn server failed to start"
            print(f"[PASS] Server healthy on {base}")

            anon = Client(base)
            # 1. Health & Auth bootstrap
            code, health, _ = anon.req("GET", "/health")
            assert code == 200 and health["database_ok"] is True and health["writes_to_target"] == 0
            code, mode, _ = anon.req("GET", "/api/v1/auth-mode")
            assert code == 200 and mode["bootstrap_open"] is True and mode["has_users"] is False

            # 2. Bootstrap first admin (no hardcoded default password!)
            code, res, _ = anon.req("POST", "/api/v1/auth/bootstrap", {"name": "admin1", "password": "AdminPassword!2026"})
            assert code == 200 and res["role"] == "admin", (code, res)
            # Bootstrap permanently closed after first user
            code, _, _ = anon.req("POST", "/api/v1/auth/bootstrap", {"name": "admin2", "password": "AdminPassword!2026"})
            assert code == 403
            # Self-registration restricted by default
            code, _, _ = anon.req("POST", "/api/v1/auth/register", {"name": "hacker", "password": "HackerPassword!2026", "role": "admin"})
            assert code == 403
            # Protected endpoints now require auth
            for ep in ("/api/v1/approvals", "/api/v1/audit"):
                code, _, _ = anon.req("GET", ep)
                assert code == 401, (ep, code)
            print("[PASS] Bootstrap & unauthenticated protection enforced")

            # 3. Admin login with cookie + CSRF
            admin = Client(base)
            code, lg, _ = admin.req("POST", "/api/v1/login", {"name": "admin1", "password": "AdminPassword!2026"})
            assert code == 200 and lg["role"] == "admin" and lg["csrf"]
            csrf_admin = lg["csrf"]

            # Missing CSRF on cookie-authenticated mutation must be rejected (403)
            code, _, _ = admin.req("POST", "/api/v1/auth/register", {"name": "bob", "password": "BobPassword!2026", "role": "user"})
            assert code == 403, f"expected CSRF 403, got {code}"

            # Valid CSRF creates user, reviewer, approver
            for uname, urole in (("bob", "user"), ("rev1", "reviewer"), ("app1", "approver")):
                code, _, _ = admin.req(
                    "POST",
                    "/api/v1/auth/register",
                    {"name": uname, "password": "SharedTestPassword!2026", "role": urole},
                    headers={"X-CSRF-Token": csrf_admin},
                )
                assert code == 200, (uname, code)
            print("[PASS] Cookie + CSRF protection & RBAC account creation verified")

            # 4. Login lockout test (5 failures persist in SQLite)
            bad = Client(base)
            for _ in range(5):
                code, _, _ = bad.req("POST", "/api/v1/login", {"name": "bob", "password": "wrong-password"})
                assert code == 401
            code, _, _ = bad.req("POST", "/api/v1/login", {"name": "bob", "password": "SharedTestPassword!2026"})
            assert code == 401, "expected lockout after 5 failures"
            print("[PASS] Brute-force lockout (5 attempts) verified")

            # 5. File scanning & security checks (authenticated approver)
            approver = Client(base)
            code, lg_app, _ = approver.req("POST", "/api/v1/login", {"name": "app1", "password": "SharedTestPassword!2026"})
            assert code == 200
            csrf_app = lg_app["csrf"]

            # Empty / malformed / ZIP traversal
            code, _, _ = approver.req("POST", "/api/v1/ingest?upload=true", b"", headers={"Content-Type": "text/csv", "X-CSRF-Token": csrf_app})
            assert code == 422
            code, _, _ = approver.req("POST", "/api/v1/ingest?upload=true", b"{not-json", headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_app})
            assert code == 422
            code, _, _ = approver.req("POST", "/api/v1/ingest?upload=true", make_zip({"../escape.py": "x=1"}), headers={"Content-Type": "application/zip", "X-CSRF-Token": csrf_app})
            assert code == 422
            code, _, _ = approver.req("POST", "/api/v1/ingest?upload=true", b"not-a-zip", headers={"Content-Type": "application/zip", "X-CSRF-Token": csrf_app})
            assert code == 422

            # Standalone Python file with confirmed SyntaxError + secret redaction
            bad_py = b"def broken(\npassword = 'supersecretvalue123'\n"
            code, r_py, _ = approver.req(
                "POST",
                "/api/v1/ingest?upload=true&filename=broken.py",
                bad_py,
                headers={"Content-Type": "application/octet-stream", "X-Filename": "broken.py", "X-CSRF-Token": csrf_app},
            )
            assert code == 200 and r_py["sessions"], (code, r_py)
            code, sess_py, _ = approver.req("GET", f"/api/v1/sessions/{r_py['sessions'][0]}")
            assert code == 200
            ev_text = json.dumps(sess_py["diagnosis"]["evidence"])
            assert "SYNTAX_ERROR" in ev_text and "supersecretvalue123" not in ev_text

            # ZIP with duplicate file & real sample log + JS innerHTML sink
            oom_log = (ROOT / "samples/server-oom-incident.log").read_text()
            zdata = make_zip({"a.log": oom_log, "ui/view.js": "el.innerHTML = name;\n"}, duplicate="a.log")
            code, r_zip, _ = approver.req(
                "POST",
                "/api/v1/ingest?upload=true&filename=bundle.zip",
                zdata,
                headers={"Content-Type": "application/zip", "X-CSRF-Token": csrf_app},
            )
            assert code == 200 and r_zip["sessions"] and any("duplicate" in w.lower() for w in r_zip["warnings"])
            sid = r_zip["sessions"][0]
            print("[PASS] Scanner validation, ZIP security, syntax error detection & secret redaction verified")

            # 6. Human approval lifecycle + concurrency + RBAC
            reviewer = Client(base)
            code, lg_rev, _ = reviewer.req("POST", "/api/v1/login", {"name": "rev1", "password": "SharedTestPassword!2026"})
            assert code == 200
            csrf_rev = lg_rev["csrf"]

            code, pkg, _ = approver.req("GET", f"/api/v1/approvals/{sid}")
            assert code == 200 and pkg["status"] == "WAITING FOR HUMAN APPROVAL"
            # Reviewer CANNOT approve (403), CAN request changes (200)
            code, _, _ = reviewer.req("POST", f"/api/v1/approvals/{sid}", {"decision": "approve", "reviewer": "rev1", "patch_sha256": pkg["patch_sha256"]}, headers={"X-CSRF-Token": csrf_rev})
            assert code == 403
            code, pkg2, _ = reviewer.req("POST", f"/api/v1/approvals/{sid}", {"decision": "changes", "reviewer": "rev1", "comment": "Clarify rollback"}, headers={"X-CSRF-Token": csrf_rev})
            assert code == 200 and pkg2["status"] == "CHANGES REQUESTED"

            # Stale expected_status triggers concurrent conflict (409)
            code, _, _ = approver.req(
                "POST",
                f"/api/v1/approvals/{sid}",
                {"decision": "approve", "reviewer": "app1", "patch_sha256": pkg["patch_sha256"], "expected_status": "WAITING FOR HUMAN APPROVAL"},
                headers={"X-CSRF-Token": csrf_app},
            )
            assert code == 409

            # Concurrent race test: two simultaneous approves — exactly one succeeds, one gets 409!
            results = []
            def race():
                c_r = approver.req(
                    "POST",
                    f"/api/v1/approvals/{sid}",
                    {"decision": "approve", "reviewer": "app1", "patch_sha256": pkg["patch_sha256"], "expected_status": "CHANGES REQUESTED"},
                    headers={"X-CSRF-Token": csrf_app},
                )
                results.append(c_r[0])
            t1, t2 = threading.Thread(target=race), threading.Thread(target=race)
            t1.start(); t2.start(); t1.join(); t2.join()
            assert sorted(results) == [200, 409], f"expected [200, 409], got {results}"

            # Ready for test -> Revoke -> Verify hash chain & report download
            code, pkg_r, _ = approver.req("POST", f"/api/v1/approvals/{sid}", {"decision": "ready", "reviewer": "app1"}, headers={"X-CSRF-Token": csrf_app})
            assert code == 200 and pkg_r["status"] == "READY_FOR_TEST"
            code, pkg_rv, _ = approver.req("POST", f"/api/v1/approvals/{sid}", {"decision": "revoke", "reviewer": "app1"}, headers={"X-CSRF-Token": csrf_app})
            assert code == 200 and pkg_rv["status"] == "REVOKED"
            code, evs, _ = approver.req("GET", f"/api/v1/approvals/{sid}/events")
            assert code == 200 and evs["chain_intact"] is True and len(evs["events"]) >= 4
            code, md, _ = approver.req("GET", f"/api/v1/approvals/{sid}/report")
            assert code == 200 and "Status: REVOKED" in md
            print("[PASS] Human approval lifecycle, concurrency guard, RBAC & hash-chain integrity verified")

            # 7. Copilot API honest fallback & secret redaction
            code, cop, _ = approver.req(
                "POST",
                "/api/v1/assistant",
                {"message": "Why do you think this happened and what are the limits? api_key=sk-1234567890abcdef12345", "report": {"title": "Server out-of-memory pressure", "confidence": 40, "isUncertain": False, "evidence": [{"id": "LOG-1", "level": "ERROR", "source": "app.py:10", "msg": "cgroup memory limit hit"}]}},
                headers={"X-CSRF-Token": csrf_app},
            )
            assert code == 200 and cop["source"] == "fallback" and "kb-server-oom" in cop["kb_used"] and "sk-1234567890" not in cop["reply"]
            print("[PASS] Copilot transparent fallback, KB retrieval & secret redaction verified")

            # 8. Host & Origin protection + Logout revocation
            code, _, _ = anon.req("GET", "/api/v1/approvals", headers={"Host": "evil.example"})
            assert code == 400
            code, _, _ = approver.req("POST", "/api/v1/demo", headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf_app})
            assert code == 403
            code, _, _ = approver.req("POST", "/api/v1/logout", headers={"X-CSRF-Token": csrf_app})
            assert code == 200
            code, _, _ = approver.req("GET", "/api/v1/approvals")
            assert code == 401
            print("[PASS] Host/origin restrictions & logout session revocation verified")

            # 9. Admin users list & disable check
            code, ul, _ = admin.req("GET", "/api/v1/admin/users")
            assert code == 200 and len(ul["users"]) == 4 and "pw" not in json.dumps(ul)
            code, _, _ = reviewer.req("GET", "/api/v1/admin/users")
            assert code == 403
            print("[PASS] Admin user management & privilege boundary verified")

            print("\nALL INTEGRATION CHECKS PASSED.")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
