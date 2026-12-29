import json
import remediation
from test_app import c

def test_history_tolerates_incomplete_record():
    db = remediation.db()
    with db:
        db.execute("INSERT INTO packages VALUES (?,?)", ("old", json.dumps({"package": {}})))
    db.close()
    r = c.get("/api/v1/approvals")
    assert r.status_code == 200 and r.json()[0]["status"] == "UNKNOWN"
    assert c.get("/api/v1/approvals/old").status_code == 200
