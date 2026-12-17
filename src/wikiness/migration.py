"""Transactional, out-of-place conversion of the two historical layouts."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .passive import DDL, layout, reader
from .storage import _SCHEMA

HISTORICAL = {"initial", "late"}


# WN-023 projects historical rows only. Future observation policies must
# explicitly extend this projection before accepting non-legacy writers.
LEGACY_DOCUMENTS = """
    SELECT r.legacy_rowid, t.anchor_id, c.title, c.cve_id, '', c.description
    FROM legacy_rows r JOIN cve c ON r.cve_id=c.cve_id
    JOIN observation_targets t ON t.observation_id=r.observation_id
"""


def validate(db: sqlite3.Connection) -> None:
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("Foreign key violation")
    db.execute("INSERT INTO cve_fts(cve_fts,rank) VALUES('integrity-check',1)")
    if layout(db) == "v2":
        actual = db.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
        if (db.execute(f"SELECT COUNT(*) FROM ({LEGACY_DOCUMENTS})").fetchone()[0] != actual
                or db.execute("SELECT COUNT(*) FROM search_documents").fetchone()[0] != actual
                or db.execute(LEGACY_DOCUMENTS + " EXCEPT SELECT * FROM search_documents LIMIT 1").fetchone()):
            raise ValueError("Inconsistent historical projection")
        db.execute("INSERT INTO vulnerability_fts(vulnerability_fts,rank) VALUES('integrity-check',1)")


def check(path: Path) -> dict:
    # FTS5 checks require an INSERT. Only issue it against a disposable copy.
    with reader(path) as src, closing(sqlite3.connect("")) as copy:
        src.backup(copy)
        validate(copy)
        return {"state": layout(copy), "integrity": "ok"}


def _copy_rows(src: sqlite3.Connection, dst: sqlite3.Connection, sha: str) -> None:
    columns = [row[1] for row in dst.execute("PRAGMA table_info(cve)")]
    old = [row[1] for row in src.execute("PRAGMA table_info(cve)")]
    if layout(src) == "initial":
        columns = [c for c in columns if c not in {"public_exploit_available", "poc_count"}]
    tables = {r[1] for r in src.execute("PRAGMA table_list")
              if r[0] == "main" and r[2] != "shadow" and not r[1].startswith("sqlite_")}
    if tables != {"cve", "cve_fts", "sync_state"}:
        raise ValueError("Unexpected tables, refusing a lossy conversion")
    if set(old) != set(columns):
        raise ValueError("Unexpected columns, refusing a lossy conversion")
    fields = ",".join(columns)
    marks = ",".join("?" for _ in columns)
    dst.executemany(
        f"INSERT INTO cve(rowid,{fields}) VALUES(?,{marks})",
        src.execute(f"SELECT rowid,{fields} FROM cve"),
    )
    dst.executemany("INSERT INTO legacy_sync_state VALUES(?,?,?)", src.execute("SELECT * FROM sync_state"))
    now = datetime.now(timezone.utc).isoformat()
    dst.execute("INSERT INTO sources VALUES('legacy_unknown','Unknown historical attribution',1)")
    dst.execute("""INSERT INTO sync_runs(run_id,source_id,scope,status,started_at,finished_at)
                   VALUES(1,'legacy_unknown',?,'succeeded',?,?)""", (sha, now, now))
    for row in src.execute(f"SELECT rowid,{fields} FROM cve"):
        n, key = row["rowid"], row["cve_id"]
        anchor = uuid.uuid5(uuid.NAMESPACE_URL, "urn:wikiness:legacy:" + key).hex
        normalized = json.dumps(dict(row), ensure_ascii=False, sort_keys=True, allow_nan=False)
        checksum = hashlib.sha256(normalized.encode()).hexdigest()
        dst.execute("INSERT INTO source_records VALUES(?,'legacy_unknown',?)", (n, key))
        dst.execute("""INSERT INTO source_revisions(revision_id,record_id,source_id,run_id,
                    upstream_revision,normalized_sha256,observed_at,ingested_at)
                    VALUES(?,?,'legacy_unknown',1,?,?,?,?)""", (n, n, sha, checksum, now, now))
        dst.execute("INSERT INTO record_heads VALUES(?,?)", (n, n))
        dst.execute("INSERT INTO vulnerabilities VALUES(?,?)", (anchor, now))
        dst.execute("INSERT INTO identifiers VALUES(?,'CVE',?,?,?)", (n, key.upper(), key, anchor))
        dst.execute("INSERT INTO canonical_memberships VALUES(?,?)", (anchor, anchor))
        dst.execute("INSERT INTO observations VALUES(?,?,'legacy_row','text','legacy_unknown')", (n, n))
        dst.execute("INSERT INTO observation_targets VALUES(?,?)", (n, anchor))
        dst.execute("INSERT INTO legacy_rows VALUES(?,?,?,?)", (n, key, n, sha))
    dst.execute("INSERT INTO search_documents " + LEGACY_DOCUMENTS)
    # Compare values and rowids, not only cardinality. Ordering is explicit.
    for table, target, cols in (("cve", "cve", "rowid," + fields), ("sync_state", "legacy_sync_state", "*")):
        first = src.execute(f"SELECT {cols} FROM {table} ORDER BY 1")
        second = dst.execute(f"SELECT {cols} FROM {target} ORDER BY 1")
        if any(tuple(a) != tuple(b) for a, b in zip(first, second, strict=True)):
            raise ValueError("Historical rows differ")


def build(backup: Path, candidate: Path, sha: str) -> None:
    with reader(backup) as src, closing(sqlite3.connect(candidate)) as db:
        if layout(src) not in HISTORICAL:
            raise ValueError("Migration requires a historical database")
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            db.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA +
                             "\nALTER TABLE sync_state RENAME TO legacy_sync_state;\n" +
                             DDL.read_text(encoding="utf-8"))
            _copy_rows(src, db, sha)
            validate(db)
