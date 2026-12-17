"""Non-creating SQLite readers. Never ask SQLite to recover the original WAL."""
from __future__ import annotations

import hashlib
import re
import shutil
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

DDL = Path(__file__).with_name("schema_v2.sql")
SUPPORTED = {"initial", "late", "v2"}


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fingerprint(path: Path) -> tuple[str, str | None]:
    wal = Path(f"{path}-wal")
    return digest(path), digest(wal) if wal.exists() else None


def layout(db: sqlite3.Connection) -> str:
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > 2:
        return "future"
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    if not tables and not version:
        return "empty"
    if not {"cve", "cve_fts", "sync_state"} <= tables:
        return "unreadable"
    if version == 2:
        required = set(re.findall(r"^CREATE (?:VIRTUAL )?TABLE (\w+)", DDL.read_text(encoding="utf-8"), re.M))
        required.add("legacy_sync_state")
        return "v2" if required <= tables else "unreadable"
    if version:
        return "unreadable"
    cols = {r[1] for r in db.execute("PRAGMA table_info(cve)")}
    if not {"cve_id", "title", "description", "updated_at", "sources_json", "references_json"} <= cols:
        return "unreadable"
    late = {"public_exploit_available", "poc_count"} & cols
    return "late" if len(late) == 2 else ("unreadable" if late else "initial")


@contextmanager
def _image(path: Path):
    path = path.resolve(strict=True)
    with path.open("rb") as stream:
        wal_mode = stream.read(20)[18:20] == b"\x02\x02"
    if wal_mode and path.stat().st_nlink != 1:
        raise ValueError("recovery_required: ambiguous WAL hard links")
    if Path(f"{path}-journal").exists():
        raise ValueError("recovery_required: rollback journal present")
    if not wal_mode:
        yield path
        return
    # SQLite can create -shm even with mode=ro. Only allow recovery on private
    # files. Reject a moving database rather than returning a torn snapshot.
    with TemporaryDirectory(prefix="wikiness-") as folder:
        local = Path(folder) / "snapshot"
        before = fingerprint(path)
        shutil.copyfile(path, local)
        if before[1] is not None:
            shutil.copyfile(f"{path}-wal", f"{local}-wal")
        if fingerprint(local) != before or fingerprint(path) != before:
            raise ValueError("Database changed during snapshot. Retry when idle.")
        yield local


@contextmanager
def reader(path: Path):
    with _image(path) as image:
        uri = image.absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            state = layout(db)
            if state not in SUPPORTED:
                raise ValueError(f"Unsupported database: {state}")
            yield db


def status(path: Path) -> str:
    try:
        if not path.exists():
            return "absent"
        with _image(path) as image:
            with closing(sqlite3.connect(image.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                return layout(db)
    except ValueError:
        return "recovery_required"
    except (OSError, sqlite3.Error):
        return "unreadable"
