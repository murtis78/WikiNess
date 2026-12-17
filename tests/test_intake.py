"""Offline batch contracts. No upstream records or network."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from docs.v2.evidence.baseline import seed
from wikiness.ledger import Ledger
from wikiness.maintenance import transfer
from wikiness.intake import apply_page, retry_delay

CASES = {row["id"]: row for row in json.loads(
    Path("docs/v2/evidence/corpus.json").read_text(encoding="utf-8"))["cases"]}
ITEM = dict(document="note-1", revision="1", modified="2026-01-01T00:00:00Z", title="Édition 1")


@pytest.fixture
def book(tmp_path):
    old, new = tmp_path / "old", tmp_path / "épreuve v2"
    seed(old, 1)
    transfer("migrate", old, new)
    with closing(sqlite3.connect(new, timeout=0)) as db:
        yield Ledger(db, cvss_order=())
        assert not db.in_transaction
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def page(book, *items, **kwargs):
    return apply_page(book, "demo-a", "one", kwargs.pop("number", 1), items, **kwargs)


def state(book):
    return list(book.db.iterdump())


def test_s01_quarantine_replay_and_resume(book):
    bad = CASES["S01"]["input"] | {"field": "never retained"}
    assert page(book, bad, ITEM, ITEM) == ("partial", 1, 1, 1)
    before = state(book)
    assert "never retained" not in repr(before)
    assert page(book, bad, ITEM, ITEM) == ("unchanged", 0, 0, 0)
    assert state(book) == before
    for number in [1, 3]:
        with pytest.raises(ValueError, match="checkpoint"):
            page(book, ITEM, number=number)
    assert state(book) == before
    assert page(book, ITEM, number=2) == ("unchanged", 0, 1, 0)
    assert apply_page(book, "demo-b", "one", 1, [ITEM]).imported == 1
    assert apply_page(book, "demo-a", "two", 1, [ITEM]).unchanged == 1
    assert book.db.execute("SELECT COUNT(*) FROM sync_state").fetchone()[0] == 3


def test_s02_reject_partial_snapshot_and_divergent_revisions(book):
    page(book, ITEM)
    before = state(book)
    case = CASES["S02"]
    with pytest.raises(ValueError):
        page(book, *([ITEM] * case["chunks_delivered"]), number=2, snapshot_size=case["chunks_promised"])
    with pytest.raises(ValueError):
        page(book, {}, number=2, snapshot_size=1)
    with pytest.raises(ValueError, match="Divergent"):
        page(book, ITEM | {"document": "second"}, ITEM | {"title": "different"}, number=2)
    assert before == state(book)
    assert page(book, ITEM, number=2, snapshot_size=1).unchanged == 1


@pytest.mark.parametrize("bad", [{"title": "bad"}, ITEM | {"title": 4}, ITEM | {"modified": "bad"},
                                  ITEM | {"title": "x"*4097}, ITEM | {"title": "\x1b[0m"}])
def test_bad_row_cannot_leak_or_partially_write(book, bad):
    assert page(book, bad) == ("partial", 0, 0, 1)
    assert book.db.execute("SELECT COUNT(*) FROM source_records WHERE source_id='demo-a'").fetchone()[0] == 0


def test_no_advance_after_interrupt_or_failed_commit(book, monkeypatch):
    before = state(book)
    with monkeypatch.context() as m:
        def stop(*args):
            raise KeyboardInterrupt
        m.setattr(book, "_refresh", stop)
        with pytest.raises(KeyboardInterrupt):
            page(book, ITEM)
    assert state(book) == before
    book.db.set_authorizer(lambda op, arg, *_: sqlite3.SQLITE_DENY
                           if op == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT" else sqlite3.SQLITE_OK)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            page(book, ITEM)
    finally:
        book.db.set_authorizer(None)
    assert state(book) == before
    assert page(book, ITEM).imported == 1


def test_bounds_and_descriptor(book):
    before = state(book)
    for args in [("real", "one", 1, [ITEM]), ("demo-a", "", 1, [ITEM]), ("demo-a", "one", True, [ITEM]),
                 ("demo-a", "one", 1, [ITEM]*101), ("demo-a", "one", 1, [{}]*11)]:
        with pytest.raises(ValueError):
            apply_page(book, *args)
    assert before == state(book)


def test_no_remote_requests_and_finite_retry_budget():
    assert CASES["S03"]["redirect"].startswith("https:")
    for code in (301, 302, 307, 308, 401, 403, 404):
        assert retry_delay(code, 0, 60) is None
    assert retry_delay(429, 0, 5, retry_after=6) is None
    assert retry_delay(429, 0, 6, retry_after=6) == 6
    for code in (500, 503, 504, "timeout"):
        assert [retry_delay(code, n, 9, jitter=0.25) for n in range(4)] == [1.25, 2.25, 4.25, None]


@pytest.mark.parametrize("provider,version", [("other", 1), ("demo-a", 2), ("demo-a", 1)])
def test_never_adopt_an_existing_provider(book, provider, version):
    book.db.execute("INSERT INTO sources VALUES('demo-a',?,?)", (provider, version))
    book.db.commit()
    before = state(book)
    with pytest.raises(ValueError, match="descriptor"):
        page(book, ITEM)
    assert state(book) == before


@pytest.mark.parametrize("checkpoint", [{"number": True}, {"number": 1, "digest": "broken"},
                                        {"number": True, "digest": "a"*64}, [], None])
def test_never_overwrite_a_damaged_cursor(book, checkpoint):
    page(book, ITEM)
    book.db.execute("UPDATE sync_state SET checkpoint_json=?", (json.dumps(checkpoint),))
    book.db.commit()
    before = state(book)
    with pytest.raises(ValueError, match="checkpoint"):
        page(book, ITEM, number=2)
    assert state(book) == before


def test_quarantine_retention_per_scope(book):
    apply_page(book, "demo-a", "other", 1, [{}])
    for n in range(1, 12):
        assert page(book, *[{"i": i} for i in range(10)], number=n).invalid == 10
    assert dict(book.db.execute("""SELECT scope, COUNT(*) FROM quarantine_entries
                                  JOIN sync_runs USING(run_id) GROUP BY scope""")) == {
        "fixture-v1/one": 100, "fixture-v1/other": 1}


def test_pagination_cannot_promote_a_duplicate_snapshot(book):
    before = state(book)
    with pytest.raises(ValueError):
        page(book, ITEM, ITEM, snapshot_size=2)
    assert state(book) == before


def test_writer_contention_and_retry(book):
    path = book.db.execute("PRAGMA database_list").fetchone()[2]
    with closing(sqlite3.connect(path)) as rival:
        rival.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            page(book, ITEM)
        rival.rollback()
        assert page(book, ITEM).imported == 1
        assert apply_page(Ledger(rival, cvss_order=()), "demo-a", "one", 1, [ITEM]).status == "unchanged"


def test_public_record_cannot_replace_a_synthetic_head(book):
    page(book, ITEM)
    before = state(book)
    with pytest.raises(ValueError, match="descriptor"):
        book.record("demo-a", "note-1", "2", "2026-02-01T00:00:00Z", [("OTHER", "alpha")],
                    {"title": "other"})
    assert state(book) == before
