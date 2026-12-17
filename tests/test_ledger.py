"""WN-024 — offline P01 and I01–I03. All identifiers and data are fictional."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from docs.v2.evidence.baseline import seed
from wikiness.maintenance import transfer
from wikiness.migration import check

CORPUS = json.loads(Path("docs/v2/evidence/corpus.json").read_text(encoding="utf-8"))
CASES = {row["id"]: row for row in CORPUS["cases"]}
A, B, C = [(ns, value) for ns, value in zip(
    ["CVE", "OSV", "GHSA"], CORPUS["identifiers"].values(), strict=True
)]
WHEN = "2026-01-01T00:00:00Z"


@pytest.fixture
def book(tmp_path):
    from wikiness.ledger import Ledger
    src, dest = tmp_path / "old", tmp_path / "v2"
    seed(src, 1)
    transfer("migrate", src, dest)
    with closing(sqlite3.connect(dest)) as db:
        yield Ledger(db, cvss_order=("editor-demo", "nvd-demo"))
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert check(dest)["integrity"] == "ok"


def add(book, doc, targets, relation="equivalent", **options):
    return book.record("authority", doc, "1", WHEN, targets, {"alias": relation}, **options)["alias"]


def test_p01_two_scores_and_replay(book):
    for _ in range(2):
        for row in CASES["P01"]["observations"]:
            facts = ({"cvss": ("3.1", row["value"], None)} if row["field"] == "cvss"
                     else {"kev": (WHEN[:10], "confirmed")})
            book.record(row["source"], row["key"], "1", WHEN, [A], facts)
    assert book.db.execute("SELECT COUNT(*) FROM cvss_metrics").fetchone()[0] == 2
    assert book.db.execute("SELECT COUNT(*) FROM kev_entries").fetchone()[0] == 1
    assert book.db.execute("SELECT COUNT(*) FROM observations WHERE issuer!='legacy_unknown'").fetchone()[0] == 3
    assert book.resolve(A) == book.resolve(("cve", A[1].lower()))
    assert book.db.execute("SELECT issuer,score FROM canonical_projections JOIN observations "
                           "USING(observation_id) JOIN cvss_metrics USING(observation_id)").fetchall() == [
                               ("editor-demo", 6.4)]
    before = book.projections()
    book.rebuild()
    assert book.projections() == before


def test_i01_confirmation_required_and_transitive_conflict(book):
    labels = dict(zip(CORPUS["anchor_ids"], (A, B, C), strict=True))
    claims = [add(book, f"claim-{i}", [labels[left], labels[right]], relation)
              for i, (left, relation, right) in enumerate(CASES["I01"]["claims"])]
    assert len({book.resolve(k) for k in (A, B, C)}) == 3
    book.confirm(claims[0], "reviewer", "decision AB")
    assert book.resolve(A) == book.resolve(B)
    assert book.confirm(claims[1], "reviewer", "decision BC") == "conflict"
    assert book.resolve(C) != book.resolve(A)
    assert book.db.execute("SELECT COUNT(*) FROM identity_operations WHERE kind='conflict'").fetchone()[0]


def test_i02_retraction_replays_remaining_independent_decisions(book):
    ab = add(book, "claim-ab", [A, B])
    bc = add(book, "claim-bc", [B, C])
    book.record("source", "record", "1", WHEN, [B], {"title": "Synthetic"})
    assert book.confirm(ab, "qa", "AB") == "merge"
    book.confirm(bc, "qa", "BC")
    assert book.resolve(C) == book.resolve(A)
    book.withdraw(ab, "qa", "AB withdrawn")
    assert book.resolve(A) != book.resolve(B) == book.resolve(C)
    assert book.projections()[0][0] == book.resolve(B)
    book.withdraw(bc, "qa", "BC withdrawn")
    assert len({book.resolve(k) for k in (A, B, C)}) == 3
    assert book.db.execute("SELECT COUNT(*) FROM identity_operations WHERE reverses_id IS NOT NULL").fetchone()[0] == 2
    assert book.db.execute("SELECT COUNT(*) FROM text_facts").fetchone()[0] == 1
    with pytest.raises(ValueError):
        book.confirm(ab, "qa", "unavailable")


def test_i03_document_cooccurrence_does_not_establish_identity(book):
    notice = book.record("authority", "bulletin", "1", WHEN, [A, C], {"advisory": "demo"})
    assert book.resolve(A) != book.resolve(C)
    assert book.db.execute("SELECT COUNT(*) FROM observation_targets WHERE observation_id=?",
                           (notice["advisory"],)).fetchone() == (len(CASES["I03"]["targets"]),)
    assert book.db.execute("SELECT COUNT(*) FROM alias_claims").fetchone() == (0,)
    with pytest.raises(ValueError):
        book.confirm(add(book, "link", [A, C], "related"), "qa", "not equivalent")


def test_obsolete_revision_and_revocation(book):
    current = book.record("source", "a", "2", "2026-02-01T00:00:00Z", [C], {"title": "new"})
    old = book.record("source", "a", "1", WHEN, [C], {"title": "old"})
    assert book.record("source", "a", "1", WHEN, [C], {"title": "old"}) == old
    assert book.projections() == [(book.resolve(C), "title", current["title"])]
    book.withdraw(current["title"], "qa", "correction")
    book.rebuild()
    assert book.projections() == []
    assert book.db.execute("SELECT COUNT(*) FROM text_facts").fetchone() == (2,)


def test_atomic_fact_and_decision_failures(book):
    with pytest.raises((ValueError, sqlite3.IntegrityError)):
        book.record("source", "bad", "1", WHEN, [B], {"title": "rollback", "cvss": ("3.1", 11, None)})
    assert book.db.execute("SELECT COUNT(*) FROM text_facts").fetchone() == (0,)
    assert book.db.execute("SELECT COUNT(*) FROM source_records WHERE source_id='source'").fetchone() == (0,)
    ab = add(book, "AB", [A, B])
    book.db.execute("""CREATE TEMP TRIGGER fail BEFORE INSERT ON identity_moves
                       BEGIN SELECT RAISE(ABORT, 'stop'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        book.confirm(ab, "qa", "abort")
    assert book.resolve(A) != book.resolve(B)
    assert book.db.execute("SELECT COUNT(*) FROM identity_operations").fetchone() == (0,)


def test_replay_does_not_replace_history_or_change_provider(book):
    facts = {"title": "Synthetic", "description": "Historical note"}
    refs = book.record("provider", "bulletin", "1", WHEN, [B], facts, issuer="editor")
    before = book.projections()
    with pytest.raises(ValueError, match="Divergent"):
        book.record("provider", "bulletin", "1", WHEN, [B], facts, issuer="other")
    assert before == book.projections()
    assert book.db.execute("SELECT DISTINCT source_id,issuer FROM source_revisions "
                           "JOIN observations USING(revision_id) WHERE observation_id=?",
                           (refs["title"],)).fetchone() == ("provider", "editor")


def test_contradiction_after_decision_requires_review(book):
    ab = add(book, "AB", [A, B])
    book.confirm(ab, "qa", "approved")
    assert book.confirm(ab, "qa", "approved") == "unchanged"
    conflict = add(book, "disagreement", [A, B], "distinct")
    assert book.resolve(A) != book.resolve(B)
    book.withdraw(conflict, "qa", "withdrawn")
    book.rebuild()
    assert book.resolve(A) != book.resolve(B)
    book.confirm(ab, "qa", "reviewed")
    assert book.resolve(A) == book.resolve(B)


def test_claim_revision_supersedes_its_previous_decision(book):
    ab = add(book, "AB", [A, B])
    book.confirm(ab, "qa", "reviewed")
    book.record("authority", "AB", "2", "2026-02-02T00:00:00+00:00", [A, B], {"alias": "related"})
    assert book.resolve(A) != book.resolve(B)
    assert book.db.execute("SELECT COUNT(*) FROM identity_operations WHERE kind='retract'").fetchone()[0] == 1


def test_rebuild_stable_after_reopen_and_wrong_version(book):
    from wikiness.ledger import Ledger
    with closing(sqlite3.connect(":memory:")) as empty, pytest.raises(ValueError):
        Ledger(empty, cvss_order=())
    a = book.record("issuer", "first", "1", WHEN, [A], {"cvss": ("3.1", 8.5, None)})
    b = book.record("issuer", "second", "1", WHEN, [A], {"cvss": ("4.0", 5.5, None)})
    assert book.projections()[0][2] == b["cvss"]
    book.withdraw(b["cvss"], "review", "deprecated")
    book.withdraw(b["cvss"], "review", "deprecated")
    assert book.projections()[0][2] == a["cvss"]
    assert book.db.execute("SELECT COUNT(*) FROM observation_events WHERE state='withdrawn'").fetchone()[0] == 1
    with pytest.raises(KeyError):
        book.withdraw(9999999, "review", "absent")
    with pytest.raises(KeyError):
        book.resolve(B)


@pytest.mark.parametrize("targets,facts", [
    ([], {"title": "demo"}), ([A, A], {"title": "demo"}), ([B], {"title": "  "}),
    ([B], {"cvss": ("3.1", True, None)}), ([B], {"alias": "equivalent"}),
    ([C], {"kev": ("2026-02-30", "confirmed")}),
])
def test_bad_facts_do_not_create_records(book, targets, facts):
    with pytest.raises(ValueError):
        book.record("source", "bad", "1", WHEN, targets, facts)
    assert not book.db.execute("SELECT 1 FROM source_records WHERE source_id='source'").fetchone()


def test_preserve_history_and_reject_ambiguous_revision(book):
    with pytest.raises(ValueError):
        book.record("legacy_unknown", "legacy", "1", WHEN, [B], {"title": "demo"})
    with pytest.raises(ValueError):
        book.record("source", "doc", "1", "2026-01-01", [B], {"title": "demo"})
    legacy = book.db.execute("SELECT observation_id FROM legacy_rows").fetchone()[0]
    with pytest.raises(ValueError):
        book.withdraw(legacy, "operator", "cannot retroactively change legacy data")


def test_multiple_proofs_survive_single_withdrawal(book):
    ab = add(book, "AB", [A, B])
    second = add(book, "second", [A, B])
    book.confirm(ab, "reviewer", "decision")
    book.confirm(second, "reviewer", "independent")
    book.withdraw(ab, "reviewer", "superseded")
    assert book.resolve(A) == book.resolve(B)
    book.withdraw(second, "reviewer", "last evidence withdrawn")
    assert book.resolve(A) != book.resolve(B)


def test_preserve_dated_score_provenance(book):
    facts = {"epss": ("2026-01-01", 0.1, 0.2, "demo-model"), "cwe": "CWE-DEMO"}
    refs = book.record("feed", "demo", "1", WHEN, [C], facts, issuer="provider",
                       origin="https://example.test/record")
    assert book.db.execute("SELECT score_date,score,model_version FROM epss_history WHERE observation_id=?",
                           (refs["epss"],)).fetchone() == ("2026-01-01", 0.1, "demo-model")
    assert book.db.execute("SELECT origin_url FROM source_revisions JOIN observations USING(revision_id) "
                           "WHERE observation_id=?", (refs["cwe"],)).fetchone() == ("https://example.test/record",)


def test_iterable_targets_preserved_on_first_insert_and_replay(book):
    args = ("issuer", "bulletin", "1", WHEN)
    first = book.record(*args, iter([A, C]), {"advisory": "demo"})
    assert book.record(*args, [A, C], {"advisory": "demo"}) == first
    assert book.db.execute("SELECT COUNT(*) FROM observation_targets WHERE observation_id=?",
                           (first["advisory"],)).fetchone() == (2,)


def test_withdrawal_event_identifies_actor_reason_and_fact(book):
    oid = book.record("provider", "doc", "1", WHEN, [A], {"title": "demo"})["title"]
    book.withdraw(oid, "reviewer", "retraction of incorrect data")
    row = book.db.execute("""SELECT actor,rationale FROM identity_operations
        WHERE kind='retract' AND json_extract(rationale,'$.observation_id')=?""", (oid,)).fetchone()
    assert row and row[0] == "reviewer"
    event = book.db.execute("SELECT event_id FROM observation_events WHERE observation_id=? AND state='withdrawn'",
                            (oid,)).fetchone()[0]
    assert json.loads(row[1]) == {"reason": "retraction of incorrect data", "observation_id": oid, "event_id": event}


def test_policy_does_not_change_silently_across_callers(book):
    from wikiness.ledger import Ledger
    book.record("editor-demo", "entry", "1", WHEN, [A], {"cvss": ("3.1", 6.4, None)})
    book.record("nvd-demo", "entry", "1", WHEN, [A], {"cvss": ("3.1", 8.5, None)})
    initial = book.projections()
    with pytest.raises(ValueError, match="policy"):
        Ledger(book.db, cvss_order=("nvd-demo", "editor-demo")).rebuild()
    assert book.projections() == initial


def test_attribution_distinguishes_record_and_issuer(book):
    ref = book.record("provider", "entry", "2", WHEN, [B], {"title": "demo"},
                      issuer="editor", origin="https://example.test/notice")
    assert book.db.execute("SELECT source_id,issuer,upstream_modified_at,origin_url FROM observations "
                           "JOIN source_revisions USING(revision_id) WHERE observation_id=?",
                           (ref["title"],)).fetchone() == (
                               "provider", "editor", "2026-01-01T00:00:00.000000+00:00", "https://example.test/notice")
    with pytest.raises(ValueError):
        book.record("provider", "entry", "3", WHEN, [B], {"title": "demo"}, origin="https://example.test/?x=1")
    with pytest.raises(ValueError):
        book.record("provider", "entry", "4", WHEN, [B], {"title": "demo"}, issuer="legacy_unknown")
    with pytest.raises(ValueError):
        book.record("provider", "entry", "5", WHEN, [B], {"epss": ("2026-01-01", False, 0.1, "demo")})


def test_invalid_and_undated_authority_inputs(book):
    with pytest.raises(ValueError):
        book.record("provider", "entry", "1", WHEN, [B], {"title": "demo"}, origin="http://example.test")
    with pytest.raises(ValueError):
        book.record("provider", "entry", "2", WHEN, [B], {"epss": ("2026-01-01", True, None, "demo")})
    with pytest.raises(ValueError):
        book.record("provider", "entry", "3", WHEN, [B], {"description": "note"}, issuer=" ")


def test_failed_commit_rolls_back_source_and_identity(book):
    before = book.projections()
    book.db.set_authorizer(lambda op, arg, *_: sqlite3.SQLITE_DENY
                           if op == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT" else sqlite3.SQLITE_OK)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            book.record("authority", "bad", "1", WHEN, [B], {"title": "demo"})
    finally:
        book.db.set_authorizer(None)
    assert not book.db.in_transaction and book.projections() == before
    assert not book.db.execute("SELECT 1 FROM source_records WHERE source_id='authority'").fetchone()
    with pytest.raises(KeyError):
        book.resolve(B)


def test_duplicate_issuer_cannot_change_existing_policy(book):
    from wikiness.ledger import Ledger
    with pytest.raises(ValueError, match="Duplicate"):
        Ledger(book.db, cvss_order=("editor", "nvd", "editor"))


def test_retraction_rationale_is_queryable_across_revision_changes(book):
    ab = add(book, "claim", [A, B])
    book.confirm(ab, "qa", "reviewed")
    book.record("authority", "claim", "2", "2026-03-01T00:00:00Z", [A, B], {"alias": "related"})
    row = book.db.execute("""SELECT actor, json_extract(rationale,'$.observation_id'),
                            json_extract(rationale,'$.reason') FROM identity_operations
                            WHERE kind='retract'""").fetchone()
    assert row == ("system", ab, "revision")


def test_target_iterator_is_consumed_before_write_lock(book):
    def targets():
        assert not book.db.in_transaction
        yield A

    assert book.record("demo", "first", "1", WHEN, targets(), {"title": "first"})["title"]
