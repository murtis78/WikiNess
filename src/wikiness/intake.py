"""WN-025. Local synthetic text pages only. No transport or real source registration."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import NamedTuple

from wikiness.ledger import FIXTURE_PROVIDER, Ledger, _now


class Result(NamedTuple):
    status: str
    imported: int
    unchanged: int
    invalid: int


def retry_delay(code, attempt: int, remaining: float, *, retry_after=0, jitter=0):
    """Policy simulation in seconds. None stops the attempt, including all redirects."""
    if code not in (429, 500, 502, 503, 504, "timeout") or attempt not in range(3):
        return None
    if not 0 <= jitter < 1 or retry_after < 0:
        raise ValueError("Invalid delay")
    delay = max(2 ** attempt + jitter, retry_after)
    return delay if delay <= remaining else None


def _digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _valid(row):
    if not isinstance(row, dict) or set(row) != {"document", "revision", "modified", "title"}:
        return False
    if not all(isinstance(v, str) and v.isprintable() and v.strip() and
               len(v) <= (4096 if k == "title" else 128) for k, v in row.items()):
        return False
    try:
        stamp = datetime.fromisoformat(row["modified"])
        if stamp.tzinfo is None:
            return False
        stamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return False
    return True


def apply_page(book: Ledger, source: str, scope: str, number: int, items, *, snapshot_size=None) -> Result:
    """One numbered delta, or a whole bounded snapshot with explicit record count.

    A snapshot never infers a withdrawal. New generations require new scopes.
    """
    if not re.fullmatch(r"demo-[a-z0-9-]{1,32}", source) or not re.fullmatch(r"[a-z0-9-]{1,32}", scope):
        raise ValueError("Invalid synthetic source or scope")
    if type(number) is not int or number < 1 or not isinstance(items, (list, tuple)) or len(items) > 100:
        raise ValueError("Invalid page")
    snapshot = snapshot_size is not None
    if snapshot and (type(snapshot_size) is not int or len(items) != snapshot_size):
        raise ValueError("Incomplete snapshot")
    # Freeze input before the digest and validation, including nested objects.
    encoded = json.dumps(items, allow_nan=False)
    if len(encoded) > 2_000_000:
        raise ValueError("Page too large")
    rows = json.loads(encoded)
    checkpoint = {"number": number, "digest": _digest([snapshot, rows])}
    scope = "fixture-v1/" + scope
    sql = book.db.execute
    with book._transaction():
        sql("INSERT INTO sources VALUES(?,?,1) ON CONFLICT DO NOTHING", (source, FIXTURE_PROVIDER))
        descriptor = sql("SELECT provider,descriptor_version FROM sources WHERE source_id=?", (source,))
        if tuple(descriptor.fetchone()) != (FIXTURE_PROVIDER, 1):
            raise ValueError("Incompatible fixture descriptor")
        previous = sql("SELECT contract_version,checkpoint_json FROM sync_state "
                       "WHERE source_id=? AND scope=?", (source, scope)).fetchone()
        last = json.loads(previous[1]) if previous else {"number": 0}
        if previous and (
            previous[0] != 1 or not isinstance(last, dict) or set(last) != {"number", "digest"}
            or type(last["number"]) is not int or last["number"] < 1
            or not isinstance(last["digest"], str) or not re.fullmatch("[0-9a-f]{64}", last["digest"])
        ):
            raise ValueError("Incompatible checkpoint")
        if last == checkpoint:
            return Result("unchanged", 0, 0, 0)
        if number != last["number"] + 1:
            raise ValueError("Stale or noncontiguous checkpoint")
        started = _now()
        run = sql("INSERT INTO sync_runs(source_id,scope,status,started_at) VALUES(?,?,'running',?)",
                  (source, scope, started)).lastrowid
        imported = invalid = 0
        seen = set()
        for index, row in enumerate(rows):
            if not _valid(row):
                invalid += 1
                if snapshot or invalid > 10:
                    raise ValueError("Invalid snapshot or quarantine budget exceeded")
                sql("""INSERT INTO quarantine_entries(run_id,source_locator,digest,diagnostic_code,observed_at)
                       VALUES(?,?,?,'invalid_record',?) ON CONFLICT DO NOTHING""",
                    (run, str(index), _digest(row), started))
                continue
            doc = row["document"]
            if snapshot:
                if doc in seen:
                    raise ValueError("Duplicate snapshot document")
                seen.add(doc)
            _, created = book._record(source, doc, row["revision"], row["modified"],
                                      [(source, doc)], {"title": row["title"]}, run=run)
            imported += int(created)
        if imported:
            book._refresh("system", "local page")
        status = "partial" if invalid else ("succeeded" if imported else "unchanged")
        result = Result(status, imported, len(rows) - imported - invalid, invalid)
        sql("UPDATE sync_runs SET status=?,finished_at=?,counts_json=?,diagnostic_code=? WHERE run_id=?",
            (status, _now(), json.dumps(result._asdict()), "invalid_record" if invalid else None, run))
        sql("""INSERT INTO sync_state VALUES(?,?,1,?,?) ON CONFLICT(source_id,scope)
               DO UPDATE SET checkpoint_json=excluded.checkpoint_json, run_id=excluded.run_id""",
            (source, scope, json.dumps(checkpoint), run))
        sql("""DELETE FROM quarantine_entries WHERE quarantine_id IN (
               SELECT q.quarantine_id FROM quarantine_entries q JOIN sync_runs r USING(run_id)
               WHERE r.source_id=? AND r.scope=?
               ORDER BY q.quarantine_id DESC LIMIT -1 OFFSET 100)""", (source, scope))
        return result
