import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from typer.testing import CliRunner

from docs.v2.evidence.baseline import SAMPLE_ID, seed
from wikiness.cli import app


def invoke(path, *args, code=0):
    r = CliRunner().invoke(app, ["--db", str(path), "--json", *map(str, args)])
    assert r.exit_code == code, (r.stdout, r.stderr, r.exception)
    return json.loads(r.stdout) if not code else r.stderr


@pytest.fixture
def legacy(tmp_path):
    p = tmp_path / "données # 東京.db"
    seed(p, 3)
    return p


@pytest.mark.parametrize("command", [("show", SAMPLE_ID), ("stats",), ("search", "demo"), ("prioritize",)])
def test_missing_never_created(tmp_path, command):
    p = tmp_path / "absent" / "data.sqlite"
    assert invoke(p, *command, code=1)
    assert not p.parent.exists()


@pytest.mark.parametrize("layout", ["initial", "late"])
def test_roundtrip(tmp_path, layout):
    old, new, restored = [tmp_path / name for name in ("source", "v2", "copie")]
    seed(old, 3, layout)
    before = old.read_bytes()
    assert invoke(old, "db", "status")["state"] == layout
    preview = invoke(old, "db", "migrate", "--output", new, "--dry-run")
    assert preview["state"] == "planned" and list(tmp_path.iterdir()) == [old]
    result = invoke(old, "db", "migrate", "--output", new)
    assert result["state"] == "completed"
    assert old.read_bytes() == before
    assert invoke(new, "db", "check")["state"] == "v2"
    assert invoke(new, "stats") == invoke(old, "stats")
    assert invoke(new, "show", SAMPLE_ID) == invoke(old, "show", SAMPLE_ID)
    with closing(sqlite3.connect(new)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT COUNT(*) FROM vulnerability_fts WHERE vulnerability_fts MATCH 'témoin'").fetchone() == (3,)
        assert db.execute("SELECT DISTINCT issuer FROM observations").fetchall() == [("legacy_unknown",)]
        assert db.execute("SELECT COUNT(DISTINCT legacy_rowid) FROM legacy_rows").fetchone() == (3,)
    backup = Path(result["backup"])
    assert invoke(old, "db", "restore", "--from", backup, "--output", restored)["state"] == "completed"
    assert invoke(restored, "db", "check")["state"] == layout
    assert invoke(restored, "show", SAMPLE_ID) == invoke(old, "show", SAMPLE_ID)
    invoke(new, "db", "migrate", "--output", tmp_path / "other", code=1)
    assert not (tmp_path / "other").exists()


def test_preserve_live_wal(legacy, tmp_path):
    dest = tmp_path / "snapshot"
    with closing(sqlite3.connect(legacy)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("UPDATE cve SET title='WAL validé'")
        conn.commit()
        conn.execute("UPDATE cve SET title='Non validé'")
        assert invoke(legacy, "show", SAMPLE_ID)["title"] == "WAL validé"
        invoke(legacy, "db", "backup", "--output", dest)
        conn.rollback()
    assert invoke(dest, "show", SAMPLE_ID)["title"] == "WAL validé"
    before = set(tmp_path.iterdir())
    invoke(legacy, "stats")
    assert set(tmp_path.iterdir()) == before


def test_collision(legacy, tmp_path):
    dest = tmp_path / "existing"
    dest.write_bytes(b"keep")
    invoke(legacy, "db", "migrate", "--output", dest, code=1)
    assert dest.read_bytes() == b"keep"


def test_status(tmp_path):
    p = tmp_path / "empty"
    assert invoke(p, "db", "status")["state"] == "absent"
    p.touch()
    assert invoke(p, "db", "status")["state"] == "empty"
    p.write_bytes(b"not sqlite")
    assert invoke(p, "db", "status")["state"] == "unreadable"
    invoke(p, "db", "check", code=1)


def test_refuse_future(legacy, tmp_path):
    with closing(sqlite3.connect(legacy)) as db:
        db.execute("PRAGMA user_version=9")
    before = legacy.read_bytes()
    assert invoke(legacy, "db", "status")["state"] == "future"
    invoke(legacy, "db", "migrate", "--output", tmp_path / "new", code=1)
    invoke(legacy, "stats", code=1)
    assert legacy.read_bytes() == before
