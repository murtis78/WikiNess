"""Check Gate 0 traceability, references, fixtures and the isolated DDL sketch."""
from __future__ import annotations

import argparse
import graphlib
import hashlib
import json
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from baseline import seed

EVIDENCE = Path(__file__).resolve().parent
V2 = EVIDENCE.parent
REPO = V2.parent.parent


def graph_and_matrix() -> tuple[str, int, int]:
    requirements = {
        row[0]: row[1]
        for row in table_rows(V2 / "sdd.md")
        if re.fullmatch(r"[FQ]\d{2}", row[0])
    }
    dependencies = {}
    tickets = {}
    for row in table_rows(V2 / "backlog.md"):
        if not re.fullmatch(r"WN-\d{3}(\.\d{2})?", row[0]):
            continue
        ticket, title, depends_on, _, requirement_cell = row
        assert ticket not in dependencies, ticket
        dependencies[ticket] = re.findall(r"WN-\d{3}(?:\.\d{2})?", depends_on)
        tickets[ticket] = (title, requirement_cell.split())
    assert len(requirements) == 15
    assert {f"WN-{number:03d}" for number in range(20, 40)} <= tickets.keys()
    for ticket, prerequisites in dependencies.items():
        assert ticket not in prerequisites
        assert set(prerequisites) <= tickets.keys(), (ticket, prerequisites)
        assert set(tickets[ticket][1]) <= requirements.keys(), ticket
    assert len(tuple(graphlib.TopologicalSorter(dependencies).static_order())) == len(tickets)
    release_prerequisites = {"WN-026", "WN-031", "WN-032", "WN-033", "WN-034", "WN-035.01"}
    assert release_prerequisites <= set(dependencies["WN-035.02"])
    assert "WN-035.02" not in dependencies["WN-035.01"]
    assert set(tickets["WN-035.02"][1]) == requirements.keys()

    result = [
        "# Matrice de traçabilité bidirectionnelle",
        "",
        "Dérivée des identifiants du [SDD](sdd.md) et du [backlog](backlog.md). "
        "La présence d’un ticket atteste la couverture du plan. "
        "La réalisation repose sur les preuves associées aux critères d’acceptation.",
        "",
        "## Exigences vers tickets",
        "",
        "| Exigence | Contrat | Tickets |",
        "|---|---|---|",
    ]
    for requirement, description in requirements.items():
        covered_by = [key for key, (_, ids) in tickets.items() if requirement in ids]
        assert covered_by, requirement
        result.append(f"| {requirement} | {description} | {', '.join(covered_by)} |")
    result.extend(["", "## Tickets vers exigences", "", "| Ticket | Livrable | Exigences |", "|---|---|---|"])
    for ticket, (title, ids) in tickets.items():
        result.append(f"| {ticket} | {title} | {', '.join(ids)} |")
    return "\n".join(result) + "\n", len(requirements), len(tickets)


def table_rows(path: Path):
    for line in path.read_text().splitlines():
        if line.startswith("| ") and line.endswith(" |"):
            yield [cell.strip() for cell in line.strip("|").split("|")]


def verify_docs() -> int:
    paths = sorted([*V2.glob("*.md"), *(REPO / "docs" / "adr").glob("*.md")])
    for path in paths:
        body = path.read_text()
        assert body.count("```") % 2 == 0, path
        assert all(line.rstrip() == line for line in body.splitlines()), path
        for href in re.findall(r"\]\(([^ )]+)\)", body):
            if "://" not in href:
                assert (path.parent / href.split("#", 1)[0]).exists(), (path, href)
    assert set(re.findall(r"^\| (REV-\d{3})", (V2 / "architecture-review.md").read_text(), re.M)) == {
        f"REV-{number:03d}" for number in range(1, 21)
    }
    return len(paths)


def verify_captures() -> None:
    main = json.loads((EVIDENCE / "cli-main.json").read_text())
    pr = json.loads((EVIDENCE / "cli-pr1.json").read_text())
    assert (EVIDENCE / "cli-post-integration.json").read_bytes() == (EVIDENCE / "cli-pr1.json").read_bytes()
    assert {key: pr[key] for key in main} == main
    assert len(pr["sources"]["stdout"]) == 25
    assert set(pr["sources"]["stdout"][0]) == {"name", "category", "url", "purpose", "sync"}
    assert main["missing"]["exit_code"] == 1
    assert main["malformed_fts"]["stdout"] == []
    assert main["show"]["stdout"]["priority"]["final_score"] == 14.1
    corpus = json.loads((EVIDENCE / "corpus.json").read_text())
    assert corpus["synthetic"]
    assert len({case["id"] for case in corpus["cases"]}) == len(corpus["cases"])


def verify_closure_artifacts() -> None:
    reviewed = [
        row[0] for row in table_rows(V2 / "acceptance-review.md") if row[0].startswith("WN-")
    ]
    tickets = [
        row[0] for row in table_rows(V2 / "backlog.md") if row[0].startswith("WN-")
    ]
    assert reviewed == tickets, "Each ticket needs a matching acceptance review"
    coverage = json.loads((EVIDENCE / "coverage.json").read_text())["references"]
    integrated = coverage["post_integration"]
    assert integrated["revision"] == "6f91abe0106697357fdca4e73120ab44990020cc"
    assert integrated["tests_passed"] == 117
    for metric in ("package", "core"):
        assert integrated[metric] == coverage["pr1"][metric]
    license_text = (REPO / "LICENSE").read_bytes()
    assert hashlib.sha256(license_text).hexdigest() == (
        "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
    )


def verify_historical_fixtures() -> None:
    with tempfile.TemporaryDirectory(prefix="WikiNess vérification ") as workspace:
        for layout in ("initial", "late"):
            path = Path(workspace) / f"{layout} base.db"
            seed(path, 3, layout)
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                names = {row[1] for row in db.execute("PRAGMA table_info(cve)")}
                assert {"public_exploit_available", "poc_count"}.issubset(names) == (layout == "late")
                assert db.execute("PRAGMA user_version").fetchone()[0] == 0
                assert db.execute("SELECT COUNT(*) FROM cve").fetchone()[0] == 3
                assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def expect_integrity_error(db: sqlite3.Connection, query: str, values: tuple = ()) -> None:
    try:
        db.execute(query, values)
    except sqlite3.IntegrityError:
        return
    raise AssertionError(f"Expected constraint did not apply: {query}")


def verify_design_ddl() -> None:
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript((EVIDENCE / "schema-v2-design.sql").read_text())
        db.executescript(
            """
            INSERT INTO sources VALUES ('a','Example A',1), ('b','Example B',1);
            INSERT INTO sync_runs(run_id,source_id,scope,status)
                VALUES (1,'a','all','running'), (2,'b','all','running');
            INSERT INTO source_records(record_id,source_id,external_id)
                VALUES (1,'a','demo-a'), (2,'b','demo-b');
            INSERT INTO vulnerabilities VALUES ('v1','2099-01-01'),('v2','2099-01-01');
            INSERT INTO identifiers VALUES (1,'cve','CVE-2099-0001','CVE-2099-0001','v1');
            INSERT INTO search_documents VALUES (1,'v1','Témoin','CVE-2099-0001','Composant','Vérification');
            """
        )
        revision = """INSERT INTO source_revisions
            (record_id,source_id,run_id,upstream_revision,normalized_sha256,observed_at,ingested_at)
            VALUES (1,?,?, 'v1', ?, '2099-01-01','2099-01-01')"""
        expect_integrity_error(db, revision, ("a", 2, "a" * 64))
        expect_integrity_error(db, revision, ("b", 2, "a" * 64))
        db.execute(revision, ("a", 1, "a" * 64))
        expect_integrity_error(db, revision, ("a", 1, "a" * 64))
        expect_integrity_error(db, "INSERT INTO source_records(source_id,external_id) VALUES ('a','demo-a')")
        expect_integrity_error(db, "INSERT INTO sync_state VALUES ('a','other',1,'{}',1)")
        expect_integrity_error(db, "INSERT INTO identifiers VALUES (2,'cve','CVE-2099-0001','CVE-2099-0001','v2')")
        db.execute("INSERT INTO sync_snapshots VALUES (1,'a','all','generation-1',1,'building')")
        db.execute("INSERT INTO snapshot_records VALUES (1,'a',1,1)")
        publish = "INSERT INTO snapshot_heads(source_id,scope,snapshot_id) VALUES ('a','all',1)"
        expect_integrity_error(db, publish)
        db.execute("UPDATE sync_snapshots SET state='verified' WHERE snapshot_id=1")
        db.execute(publish)
        db.execute("INSERT INTO observations VALUES (1,1,'score','cvss','Example A')")
        expect_integrity_error(db, "INSERT INTO cvss_metrics VALUES (1,'3.1',11,'HIGH',NULL)")
        db.execute("INSERT INTO cvss_metrics VALUES (1,'3.1',8.5,'HIGH',NULL)")
        db.execute("INSERT INTO observation_targets VALUES (1,'v1')")
        db.execute("INSERT INTO canonical_projections VALUES ('v1','demo-v1','cvss',1)")
        assert db.execute("SELECT rowid FROM vulnerability_fts WHERE vulnerability_fts MATCH 'témoin'").fetchall() == [(1,)]
        db.execute("UPDATE search_documents SET title='Nouveau libellé' WHERE search_id=1")
        assert db.execute("SELECT rowid FROM vulnerability_fts WHERE vulnerability_fts MATCH 'témoin'").fetchall() == []
        assert db.execute("SELECT rowid FROM vulnerability_fts WHERE vulnerability_fts MATCH 'libellé'").fetchall() == [(1,)]
        db.execute("DELETE FROM search_documents WHERE search_id=1")
        assert db.execute("SELECT rowid FROM vulnerability_fts WHERE vulnerability_fts MATCH 'libellé'").fetchall() == []
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-matrix", action="store_true")
    args = parser.parse_args()
    output, requirement_count, ticket_count = graph_and_matrix()
    matrix = V2 / "traceability-matrix.md"
    if args.write_matrix:
        matrix.write_text(output)
    assert matrix.read_text() == output
    verify_captures()
    verify_closure_artifacts()
    verify_historical_fixtures()
    verify_design_ddl()
    doc_count = verify_docs()
    print(f"{doc_count} documents, {requirement_count} exigences, {ticket_count} tickets sans cycle")
    print("Contrats historiques communs, fixtures 0.1 et maquette SQL/FTS vérifiés")


if __name__ == "__main__":
    main()
