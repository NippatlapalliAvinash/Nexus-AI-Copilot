import os, tempfile
import pytest
os.environ["NEXUS_DB"] = tempfile.mktemp()  # before app import: never touch a real database

@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("NEXUS_DEMO_MODE", "1")  # demo approval is now opt-in
    for name in ("NEXUS_REVIEWERS", "NEXUS_ENV"):
        monkeypatch.delenv(name, raising=False)
