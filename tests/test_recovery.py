import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest

from docs.v2.evidence.baseline import seed
from wikiness import maintenance as m
from wikiness import migration, passive, storage


@pytest.fixture
def paths(tmp_path):
    source = tmp_path / "source.db"
    seed(source, 2)
    return source, tmp_path / "target.db"


@pytest.mark.parametrize("at", ["planned", "snapshot_ready", "building", "verified", "publishing", "completed"])
def test_resume_at_boundary(paths, at, monkeypatch):
    src, dest = paths
    save = m._save

    def stop(folder, report, state):
        save(folder, report, state)
        if state == at:
            raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(m, "_save", stop)
        with pytest.raises(KeyboardInterrupt):
            m.transfer("migrate", src, dest)
    assert dest.exists() == (at == "completed")
    report = m.transfer("migrate", src, dest, resume=True)
    assert report["state"] == "completed"
    assert passive.digest(dest) == report["sha256"]
    assert m.check(dest)["state"] == "v2"


def test_recover_after_link(paths, monkeypatch):
    src, dest = paths
    link = os.link

    def crash(*args):
        link(*args)
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", crash)
        with pytest.raises(KeyboardInterrupt):
            m.transfer("backup", src, dest)
    assert dest.exists()
    assert m.transfer("backup", src, dest, resume=True)["state"] == "completed"
    assert dest.stat().st_nlink == 1
    dest.write_bytes(b"edited")
    with pytest.raises(ValueError, match="recovery_required"):
        m.transfer("backup", src, dest, resume=True)
    assert dest.read_bytes() == b"edited"


def test_concurrent_process(paths):
    src, dest = paths
    folder = Path(f"{dest}.operation")
    folder.mkdir()
    with m._exclusive(folder):
        run = subprocess.run(
            [sys.executable, "-c",
             "from wikiness.maintenance import _exclusive; from pathlib import Path; import sys\n"
             "try:\n with _exclusive(Path(sys.argv[1])): sys.exit(1)\nexcept OSError: sys.exit(0)",
             str(folder)],
            env={**os.environ, "PYTHONPATH": str(Path("src").absolute())}, timeout=15,
        )
        assert run.returncode == 0
    assert not dest.exists()


def test_writer_after_snapshot(paths, monkeypatch):
    src, dest = paths
    orig = m.build

    def change(*args):
        orig(*args)
        with closing(sqlite3.connect(src)) as db:
            db.execute("UPDATE cve SET title='external change'")
            db.commit()

    monkeypatch.setattr(m, "build", change)
    with pytest.raises(ValueError, match="changed"):
        m.transfer("migrate", src, dest)
    with pytest.raises(ValueError, match="changed"):
        m.transfer("migrate", src, dest, resume=True)
    assert not dest.exists()


def test_collision_after_check(paths, monkeypatch):
    src, dest = paths
    link = os.link

    def compete(candidate, target):
        target.write_bytes(b"winner")
        link(candidate, target)

    monkeypatch.setattr(os, "link", compete)
    with pytest.raises(FileExistsError):
        m.transfer("backup", src, dest)
    assert dest.read_bytes() == b"winner"


@pytest.mark.parametrize("error", [PermissionError("denied"), OSError(28, "disk full")])
def test_write_failure(paths, error, monkeypatch):
    src, dest = paths
    before = src.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(m, "_sync", Mock(side_effect=error))
        with pytest.raises(OSError):
            m.transfer("backup", src, dest)
    assert not dest.exists() and src.read_bytes() == before
    assert m.transfer("backup", src, dest, resume=True)["state"] == "completed"
    assert dest.stat().st_nlink == 1


def test_rollback_on_denied_commit(paths, monkeypatch):
    src, dest = paths
    copy = migration._copy_rows

    def deny_commit(source, db, sha):
        copy(source, db, sha)
        db.set_authorizer(lambda op, arg, *_: sqlite3.SQLITE_DENY
                          if op == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT" else sqlite3.SQLITE_OK)

    with monkeypatch.context() as patch:
        patch.setattr(migration, "_copy_rows", deny_commit)
        with pytest.raises(sqlite3.DatabaseError, match="authorized"):
            m.transfer("migrate", src, dest)
    assert not dest.exists()
    assert m.transfer("migrate", src, dest, resume=True)["state"] == "completed"


def test_reindex_fts_on_copy(paths):
    src, dest = paths
    with closing(sqlite3.connect(src)) as db:
        db.execute("INSERT INTO cve_fts(cve_fts) VALUES('delete-all')")
        db.commit()
    with pytest.raises(sqlite3.DatabaseError):
        m.check(src)
    m.transfer("reindex", src, dest)
    assert m.check(dest)["integrity"] == "ok"
    with pytest.raises(sqlite3.DatabaseError):
        m.check(src)


def test_refuse_new_columns_and_foreign_tables(paths):
    src, dest = paths
    with closing(sqlite3.connect(src)) as db:
        db.execute("ALTER TABLE cve ADD COLUMN extra TEXT")
    with pytest.raises(ValueError, match="lossy"):
        m.transfer("migrate", src, dest)
    assert not dest.exists()


def test_legacy_writer_refuses_migrated_database(paths):
    src, dest = paths
    m.transfer("migrate", src, dest)
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        storage.open_db(dest)
    assert dest.read_bytes() == before


def test_bad_restore_hash(paths):
    src, dest = paths
    with pytest.raises(ValueError, match="digest"):
        m.transfer("restore", src, dest, expected_sha256="0" * 64)
    assert not dest.exists()


def test_recovery_journal(paths):
    src, dest = paths
    Path(f"{src}-journal").write_bytes(b"interrupted")
    assert passive.status(src) == "recovery_required"
    with pytest.raises(ValueError):
        m.transfer("backup", src, dest)
    assert not dest.exists()


def test_unexpected_table_cannot_vanish(paths):
    src, dest = paths
    with closing(sqlite3.connect(src)) as db:
        db.execute("CREATE TABLE additional(key TEXT)")
    with pytest.raises(ValueError):
        m.transfer("migrate", src, dest)
    assert not dest.exists()


def test_refuse_restore_of_altered_managed_backup(paths):
    src, dest = paths
    report = m.transfer("migrate", src, dest)
    backup = Path(report["backup"])
    with closing(sqlite3.connect(backup)) as db:
        db.execute("DELETE FROM cve")
        db.commit()
    restored = src.with_name("restored")
    with pytest.raises(ValueError, match="digest"):
        m.transfer("restore", backup, restored)
    assert not restored.exists()


def test_wal_alias_never_returns_stale_rows(paths, tmp_path):
    src, dest = paths
    alias = tmp_path / "alias"
    with closing(sqlite3.connect(src)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("UPDATE cve SET title='new value'")
        db.commit()
        os.link(src, alias)
        with pytest.raises(ValueError):
            m.transfer("migrate", alias, dest)
        alias.unlink()
        if os.name == "posix":
            alias.symlink_to(src)
            m.transfer("migrate", alias, dest)
            with passive.reader(dest) as migrated:
                assert migrated.execute("SELECT title FROM cve").fetchone()[0] == "new value"


@pytest.mark.parametrize("suffix", ["-wal", "-SHM", "-journal"])
def test_sidecar_destination(paths, suffix):
    src, _ = paths
    forbidden = Path(f"{src}{suffix}")
    with pytest.raises(ValueError):
        m.transfer("backup", src, forbidden)
    assert not forbidden.exists()


def test_v2_requires_whole_schema_and_opaque_anchors(paths):
    src, dest = paths
    m.transfer("migrate", src, dest)
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute("SELECT COUNT(*) FROM identifiers WHERE normalized_value=anchor_id").fetchone() == (0,)
        db.execute("DROP TABLE epss_history")
    with pytest.raises(ValueError):
        m.check(dest)


def test_lone_migration(tmp_path):
    db = tmp_path / "blank"
    seed(db, 0)
    target = tmp_path / "converted"
    result = m.transfer("migrate", db, target)
    assert m.check(target)["state"] == "v2"
    assert result == m.transfer("migrate", db, target, resume=True)
    with pytest.raises(FileExistsError):
        m.transfer("backup", db, target)
    with pytest.raises(ValueError):
        m.transfer("backup", db, target, resume=True)


def test_v2_missing_documents_detected_and_rebuilt(paths, tmp_path):
    src, dest = paths
    m.transfer("migrate", src, dest)
    with closing(sqlite3.connect(dest)) as db:
        db.execute("DELETE FROM search_documents")
        db.commit()
    with pytest.raises(ValueError):
        m.check(dest)
    rebuilt = tmp_path / "recreated"
    m.transfer("reindex", dest, rebuilt)
    with passive.reader(rebuilt) as db:
        assert db.execute("SELECT COUNT(*) FROM search_documents").fetchone()[0] == 2


def test_recovery_diagnostic(paths, monkeypatch):
    import json
    src, dest = paths
    with monkeypatch.context() as patch:
        patch.setattr(os, "link", Mock(side_effect=PermissionError("busy")))
        with pytest.raises(PermissionError):
            m.transfer("backup", src, dest)
    manifest = Path(f"{dest}.operation") / "manifest.json"
    failure = json.loads(manifest.read_text())
    assert failure["last_state"] == "publishing" and failure["state"] == "failed"
    Path(failure["candidate"]).write_bytes(b"tamper")
    with pytest.raises(ValueError):
        m.transfer("backup", src, dest, resume=True)
    assert json.loads(manifest.read_text())["state"] == "recovery_required"
    assert not dest.exists()


def test_resume_dry_run_never_publishes(paths, monkeypatch):
    src, dest = paths
    link = os.link

    def crash(*args):
        link(*args)
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", crash)
        with pytest.raises(KeyboardInterrupt):
            m.transfer("migrate", src, dest)
    folder = Path(f"{dest}.operation")
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(ValueError, match="dry-run"):
        m.transfer("migrate", src, dest, dry_run=True, resume=True)
    assert before == {p.name: p.read_bytes() for p in folder.iterdir()}
    src.rename(src.with_suffix(".moved"))
    assert m.transfer("migrate", src, dest, resume=True)["state"] == "completed"
    assert dest.stat().st_nlink == 1


def test_resume_restore_checks_requested_digest_even_if_original_moved(paths):
    src, dest = paths
    checksum = passive.digest(src)
    m.transfer("restore", src, dest, expected_sha256=checksum)
    manifest = Path(f"{dest}.operation") / "manifest.json"
    before = manifest.read_bytes()
    src.rename(src.with_suffix(".moved"))
    with pytest.raises(ValueError, match="digest"):
        m.transfer("restore", src, dest, expected_sha256="0" * 64, resume=True)
    assert manifest.read_bytes() == before
    assert m.transfer("restore", src, dest, expected_sha256=checksum, resume=True)["state"] == "completed"


def test_unmanaged_restore_needs_independent_checksum(paths):
    src, dest = paths
    with pytest.raises(ValueError, match="independent"):
        m.transfer("restore", src, dest)
    assert not dest.exists() and not Path(f"{dest}.operation").exists()


def test_manifest_and_operator_digest_must_agree(paths, tmp_path):
    src, dest = paths
    m.transfer("backup", src, dest)
    restored = tmp_path / "restored"
    with pytest.raises(ValueError, match="conflicts"):
        m.transfer("restore", dest, restored, expected_sha256="a" * 64)
    assert not restored.exists()


def test_no_space_before_snapshot_and_explicit_recovery(paths, monkeypatch):
    src, dest = paths
    with monkeypatch.context() as patch:
        disk = m.shutil.disk_usage(dest.parent)
        patch.setattr(m.shutil, "disk_usage", lambda _: disk._replace(free=0))
        with pytest.raises(OSError, match="Insufficient"):
            m.transfer("backup", src, dest)
    assert not dest.exists()
    with pytest.raises(FileExistsError, match="Operation exists"):
        m.transfer("backup", src, dest)
    with pytest.raises(ValueError, match="Manifest"):
        m.transfer("migrate", src, dest, resume=True)
    assert m.transfer("backup", src, dest, resume=True)["state"] == "completed"


def test_missing_publication_never_silently_recreated(paths):
    src, dest = paths
    m.transfer("backup", src, dest)
    dest.rename(dest.with_suffix(".moved"))
    with pytest.raises(ValueError, match="missing"):
        m.transfer("backup", src, dest, resume=True)
    assert not dest.exists()


@pytest.mark.parametrize("role", ["candidate", "backup"])
def test_resume_rejects_artifact_path_outside_operation(paths, monkeypatch, role):
    import json
    src, dest = paths
    stop = "snapshot_ready" if role == "backup" else "verified"
    save = m._save

    def interrupt(folder, report, state):
        save(folder, report, state)
        if state == stop:
            raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(m, "_save", interrupt)
        with pytest.raises(KeyboardInterrupt):
            m.transfer("migrate", src, dest)
    manifest = Path(f"{dest}.operation") / "manifest.json"
    report = json.loads(manifest.read_text())
    outside = src.with_suffix(".sqlite")
    outside.write_bytes(Path(report[role]).read_bytes())
    before = outside.read_bytes()
    report[role] = str(outside)
    manifest.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="Unexpected"):
        m.transfer("migrate", src, dest, resume=True)
    assert outside.read_bytes() == before and not dest.exists()


def test_legacy_invalid_version_and_incomplete_schema(tmp_path):
    db = tmp_path / "mystery"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE unrelated (id INTEGER)")
        assert passive.status(db) == "unreadable"
    old = tmp_path / "old"
    seed(old, 1, "initial")
    with closing(sqlite3.connect(old)) as conn:
        conn.execute("PRAGMA user_version=1")
    assert passive.status(old) == "unreadable"
    with pytest.raises(ValueError):
        m.transfer("migrate", old, tmp_path / "output")
