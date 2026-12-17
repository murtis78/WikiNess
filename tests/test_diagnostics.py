"""WN-034. Offline, redacted, no user database."""
import json
import socket
import sqlite3
from contextlib import closing

import pytest
from typer.testing import CliRunner

from docs.v2.evidence.baseline import seed
from wikiness.cli import app
from wikiness.intake import apply_page
from wikiness.ledger import Ledger
from wikiness.maintenance import transfer


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network")
    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def call(path, *args, code=0):
    result = CliRunner().invoke(app, ["--db", str(path), "--json", *args])
    assert result.exit_code == code, result.output
    assert "\x1b" not in result.stdout
    return json.loads(result.stdout)


def test_missing_and_catalog_compatibility(tmp_path):
    path = tmp_path / "absent" / "test.db"
    report = call(path, "doctor")
    assert report["state"] == "absent" and report["fts5"] and not report["readable"]
    assert call(path, "sources", "status")["sources"]["nvd"] is None
    assert call(path, "sources", "list") == call(path, "sources")
    assert not path.parent.exists()
    for args in [["sources", "invalid"], ["sources", "status", "--category", "advisories"]]:
        assert CliRunner().invoke(app, args).exit_code == 2


@pytest.mark.parametrize("layout", ["initial", "late", "v2"])
def test_diagnostics_do_not_mutate_or_disclose(tmp_path, layout):
    old, new = tmp_path / "été 東京 1", tmp_path / "été 東京 2"
    seed(old, 3, "initial" if layout == "initial" else "late")
    with closing(sqlite3.connect(old)) as db:
        db.execute("INSERT INTO sync_state VALUES('kev','private',5)")
        db.commit()
    path = old
    if layout == "v2":
        transfer("migrate", old, new)
        path = new
        with closing(sqlite3.connect(path)) as db:
            apply_page(Ledger(db, cvss_order=()), "demo-test", "private", 1, [{"token": "private"}])
    def snapshot():
        return {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    before = snapshot()
    report = call(path, "doctor")
    assert report["state"] == layout and report["readable"] and report["fts5"]
    assert report["sources"]["nvd"]["records_synced"] == 3
    assert report["sources"]["kev"]["last_sync"] is None
    assert report["sources"]["epss"] is None
    assert report["synthetic_pages"] == ({"partial": 1} if layout == "v2" else {})
    status = call(path, "sources", "status")
    assert "private" not in str([report, status])
    assert "path" not in status and status["sources"] == report["sources"]
    result = CliRunner().invoke(app, ["--db", str(path), "doctor"])
    assert result.exit_code == 0 and "nvd" in result.stdout
    assert snapshot() == before


def test_recovery_required(tmp_path):
    path = tmp_path / "db"
    seed(path, 1)
    journal = tmp_path / "db-journal"
    journal.write_bytes(b"private")
    assert call(path, "doctor", code=6)["state"] == "recovery_required"
    assert journal.read_bytes() == b"private"
