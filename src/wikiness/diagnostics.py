"""Non-creating diagnostics. Never expose provider payloads or cursors."""
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import typer

from .passive import SUPPORTED, layout, reader, status
from .storage import get_sync_state


def _summary(db, name):
    item = get_sync_state(db, name)
    if not item:
        return None
    count = item["records_synced"]
    try:
        stamp = datetime.fromisoformat(item["last_sync"])
        last = stamp.astimezone(timezone.utc).isoformat() if stamp.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        last = None
    return {"last_sync": last, "records_synced": count if type(count) is int and count >= 0 else None}


def _fts5():
    try:
        with closing(sqlite3.connect(":memory:")) as test:
            test.execute("CREATE VIRTUAL TABLE probe USING fts5(title)")
        return True
    except sqlite3.Error:
        return False


def diagnose(path: Path, *, verbose: bool, machine: bool):
    sources = dict.fromkeys(("nvd", "epss", "kev"))
    pages = {}
    try:
        with reader(path) as db:
            state = layout(db)
            sources = {key: _summary(db, key) for key in sources}
            if state == "v2":
                pages = dict(db.execute("""SELECT status,COUNT(*) FROM sync_runs
                    WHERE source_id GLOB 'demo-*' AND scope GLOB 'fixture-v1/*'
                    AND status IN ('succeeded','partial','unchanged') GROUP BY status"""))
    except (sqlite3.Error, OSError, ValueError, IndexError):
        state = status(path)
        if state in SUPPORTED:
            state = "unreadable"
    result = {"state": state, "sources": sources, "synthetic_pages": pages}
    healthy = state in SUPPORTED or state == "absent"
    if verbose:
        ready = _fts5()
        healthy = healthy and ready
        action = ("check SQLite FTS5 support" if not ready else
                  "select a database with --db" if state == "absent" else
                  "db check" if healthy else "check permissions and recovery on a copy")
        result.update(path=str(path), readable=state in SUPPORTED, fts5=ready, action=action,
                      writable_hint=os.access(path, os.W_OK), sqlite=sqlite3.sqlite_version)
    if machine:
        typer.echo(json.dumps(result, indent=2))
    else:
        for key, value in result.items():
            typer.echo(f"{key}: {json.dumps(value)}")
    if not healthy:
        raise typer.Exit(6)
