import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest

from wikiness.models import CVERecord
from wikiness.storage import get_cve, init_schema, open_db, upsert_cve


CVE_ID = "CVE-2099-0001"


@pytest.mark.parametrize("kev_first", [False, True])
def test_upsert_retains_both_known_sources_in_either_order(db, kev_first):
    nvd = CVERecord(CVE_ID, title="NVD title", cvss_score=6.0, sources=["NVD"])
    kev = CVERecord(CVE_ID, title="KEV title", kev=True, sources=["CISA_KEV"])
    for record in ((kev, nvd) if kev_first else (nvd, kev)):
        upsert_cve(db, record)
    upsert_cve(db, CVERecord(CVE_ID, epss_score=0.25))

    result = get_cve(db, CVE_ID)
    assert result.sources == ["CISA_KEV", "NVD"]
    assert result.title == ("NVD title" if kev_first else "KEV title")
    assert result.cvss_score == 6.0
    assert result.kev is True
    assert result.epss_score == 0.25


def test_new_record_stores_unique_sorted_source_names(db):
    upsert_cve(db, CVERecord(CVE_ID, sources=["Émetteur", "NVD", "NVD"]))
    assert get_cve(db, CVE_ID).sources == ["NVD", "Émetteur"]


def test_new_record_accepts_empty_sources(db):
    upsert_cve(db, CVERecord(CVE_ID, sources=[]))
    assert get_cve(db, CVE_ID).sources == []


def test_upsert_merges_historical_duplicates_and_replayed_source(db):
    db.execute(
        "INSERT INTO cve(cve_id, sources_json, updated_at) VALUES (?, ?, ?)",
        (CVE_ID, '["NVD","Archive","NVD"]', "2099-01-01"),
    )
    for _ in range(2):
        upsert_cve(db, CVERecord(CVE_ID, sources=["CISA_KEV", "NVD"]))
    assert get_cve(db, CVE_ID).sources == ["Archive", "CISA_KEV", "NVD"]


def test_concurrent_upserts_preserve_every_committed_source(tmp_path):
    path = tmp_path / "concurrent.sqlite"
    with closing(open_db(path)) as db:
        init_schema(db)
    sources = ["A", "B", "C", "D"]
    ready = Barrier(len(sources))

    def publish(source):
        with closing(open_db(path)) as db:
            ready.wait(timeout=10)
            upsert_cve(db, CVERecord(CVE_ID, sources=[source]))

    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        list(pool.map(publish, sources))
    with closing(open_db(path)) as db:
        assert get_cve(db, CVE_ID).sources == sources


def test_invalid_historical_source_shape_does_not_invent_source_names(db):
    db.execute(
        "INSERT INTO cve(cve_id, sources_json, updated_at) VALUES (?, ?, ?)",
        (CVE_ID, '"NVD"', "2099-01-01"),
    )
    db.commit()
    with pytest.raises(ValueError):
        upsert_cve(db, CVERecord(CVE_ID, sources=["CISA_KEV"]))
    assert db.execute("SELECT sources_json FROM cve").fetchone()[0] == '"NVD"'
    assert not db.in_transaction


@pytest.mark.parametrize("sources_json", ['"NVD"', "null"])
def test_invalid_historical_sources_leave_deferred_transaction_without_writer_lock(tmp_path, sources_json):
    path = tmp_path / "historical.sqlite"
    second_id = "CVE-2099-0002"
    with closing(open_db(path)) as caller, closing(open_db(path)) as writer:
        init_schema(caller)
        caller.execute(
            "INSERT INTO cve(cve_id, sources_json, updated_at) VALUES (?, ?, ?)",
            (CVE_ID, sources_json, "2099-01-01"),
        )
        caller.commit()
        writer.execute("PRAGMA busy_timeout = 0")
        caller.execute("BEGIN")

        with pytest.raises(ValueError):
            upsert_cve(caller, CVERecord(CVE_ID, sources=["CISA_KEV"]))

        assert caller.in_transaction
        upsert_cve(writer, CVERecord(second_id, sources=["NVD"]))
        assert get_cve(writer, second_id).sources == ["NVD"]
        assert writer.execute("SELECT sources_json FROM cve WHERE cve_id = ?", (CVE_ID,)).fetchone()[0] == sources_json
        caller.rollback()


def test_deferred_snapshot_cannot_overwrite_a_concurrently_committed_source(tmp_path):
    path = tmp_path / "snapshot.sqlite"
    with closing(open_db(path)) as caller, closing(open_db(path)) as writer:
        init_schema(caller)
        upsert_cve(caller, CVERecord(CVE_ID, sources=["Archive"]))
        caller.execute("BEGIN")
        assert get_cve(caller, CVE_ID).sources == ["Archive"]
        upsert_cve(writer, CVERecord(CVE_ID, sources=["NVD"]))

        incoming = CVERecord(CVE_ID, sources=["CISA_KEV"])
        with pytest.raises(sqlite3.OperationalError) as error:
            upsert_cve(caller, incoming)

        assert error.value.sqlite_errorcode == sqlite3.SQLITE_BUSY_SNAPSHOT
        assert caller.in_transaction
        caller.rollback()
        upsert_cve(caller, incoming)
        assert get_cve(writer, CVE_ID).sources == ["Archive", "CISA_KEV", "NVD"]


@pytest.mark.parametrize("existing", [False, True], ids=["insert", "update"])
@pytest.mark.parametrize(
    "sources",
    [
        pytest.param(None, id="none"),
        pytest.param("NVD", id="string"),
        pytest.param(1, id="number"),
        pytest.param(("NVD",), id="tuple"),
        pytest.param({"NVD": True}, id="mapping"),
        pytest.param([1], id="number-member"),
        pytest.param(["NVD", None], id="none-member"),
        pytest.param([["NVD"]], id="nested-list"),
    ],
)
def test_invalid_incoming_sources_preserve_database(db, sources, existing):
    if existing:
        upsert_cve(db, CVERecord(CVE_ID, title="Original", sources=["Archive"]))
    before = db.execute("SELECT * FROM cve").fetchall()

    with pytest.raises(ValueError):
        upsert_cve(db, CVERecord(CVE_ID, title="Replacement", sources=sources))

    assert db.execute("SELECT * FROM cve").fetchall() == before
    assert not db.in_transaction


def test_invalid_incoming_sources_leave_deferred_transaction_without_writer_lock(tmp_path):
    path = tmp_path / "deferred.sqlite"
    with closing(open_db(path)) as caller, closing(open_db(path)) as writer:
        init_schema(caller)
        writer.execute("PRAGMA busy_timeout = 0")
        caller.execute("BEGIN")

        with pytest.raises((TypeError, ValueError)):
            upsert_cve(caller, CVERecord(CVE_ID, sources=None))

        assert caller.in_transaction
        upsert_cve(writer, CVERecord(CVE_ID, sources=["NVD"]))
        assert get_cve(writer, CVE_ID).sources == ["NVD"]
        caller.rollback()


def test_invalid_incoming_sources_leave_callers_pending_changes_uncommitted(tmp_path):
    path = tmp_path / "pending.sqlite"
    with closing(open_db(path)) as caller, closing(open_db(path)) as reader:
        init_schema(caller)
        upsert_cve(caller, CVERecord(CVE_ID, title="Original", sources=["Archive"]))
        caller.execute("UPDATE cve SET title = ? WHERE cve_id = ?", ("Pending", CVE_ID))

        with pytest.raises(ValueError):
            upsert_cve(caller, CVERecord(CVE_ID, title="Replacement", sources="NVD"))

        assert caller.in_transaction
        assert get_cve(caller, CVE_ID).title == "Pending"
        assert get_cve(reader, CVE_ID).title == "Original"
        caller.rollback()
        assert get_cve(caller, CVE_ID).title == "Original"


def test_failed_commit_rolls_back_only_the_upsert_in_callers_transaction(tmp_path):
    path = tmp_path / "commit-busy.sqlite"
    with closing(open_db(path)) as caller:
        init_schema(caller)
        upsert_cve(caller, CVERecord(CVE_ID, title="Original", sources=["NVD"]))
        assert caller.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
        caller.execute("PRAGMA busy_timeout=0")
        with closing(sqlite3.connect(path)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT title FROM cve").fetchone()
            caller.execute("UPDATE cve SET title = 'Pending' WHERE cve_id = ?", (CVE_ID,))
            with pytest.raises(sqlite3.OperationalError) as error:
                upsert_cve(caller, CVERecord(CVE_ID, title="Failed", sources=["CISA_KEV"]))
            assert error.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
            assert caller.in_transaction
        caller.commit()
        with closing(open_db(path)) as verifier:
            saved = get_cve(verifier, CVE_ID)
            assert (saved.title, saved.sources) == ("Pending", ["NVD"])
