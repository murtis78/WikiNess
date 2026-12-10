"""Produce Gate 0 evidence from a clean WikiNess checkout and synthetic data."""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
SAMPLE_ID = "CVE-2099-0001"
STAMP = "2099-02-01T00:00:00Z"


def synthetic_rows(size: int):
    for index in range(1, size + 1):
        title = f"Composant témoin {index % 97}"
        yield (
            f"CVE-2099-{index:04}", title, "Module synthétique pour la revue",
            8.5, "HIGH", 0.3, index % 2, STAMP,
        )


def seed(path: Path, size: int, layout: str = "late") -> None:
    with closing(sqlite3.connect(path)) as db:
        db.executescript((ROOT / f"schema-0.1-{layout}.sql").read_text())
        db.executemany(
            """INSERT INTO cve(cve_id,title,description,cvss_score,cvss_severity,
                               epss_score,kev,updated_at) VALUES (?,?,?,?,?,?,?,?)""",
            synthetic_rows(size),
        )
        db.execute(
            "UPDATE cve SET sources_json=?, references_json=? WHERE cve_id=?",
            ('["NVD"]', '["https://example.test/advisory/1"]', SAMPLE_ID),
        )
        db.execute("INSERT INTO sync_state VALUES ('nvd', ?, ?)", (STAMP, size))
        if layout == "late":
            db.execute(
                "UPDATE cve SET public_exploit_available=1, poc_count=1 WHERE cve_id=?",
                (SAMPLE_ID,),
            )
        db.commit()


def capture(path: Path, catalog: bool) -> dict:
    from typer.testing import CliRunner
    from wikiness.cli import app

    commands = {
        "search": ["--json", "search", SAMPLE_ID.lower()],
        "show": ["--json", "show", SAMPLE_ID],
        "markdown": ["show", SAMPLE_ID, "--format", "markdown"],
        "stats": ["--json", "stats"],
        "priority": ["--json", "prioritize", "--limit", "2"],
        "missing": ["--json", "show", "CVE-2099-9999"],
        "malformed_fts": ["--json", "search", '"unterminated'],
    }
    if catalog:
        commands["sources"] = ["--json", "sources"]
        commands["sources_advisories"] = ["--json", "sources", "--category", "advisories"]
    outputs = {}
    runner = CliRunner()
    for name, args in commands.items():
        with patch("socket.socket", side_effect=AssertionError("unexpected network access")) as socket_mock:
            result = runner.invoke(app, ["--db", str(path), *args], env={"COLUMNS": "100", "NO_COLOR": "1"})
        socket_mock.assert_not_called()
        if result.exception and not isinstance(result.exception, SystemExit):
            raise result.exception
        output = result.stdout
        if "--json" in args and result.exit_code == 0:
            output = json.loads(output)
        outputs[name] = {"exit_code": result.exit_code, "stdout": output, "stderr": result.stderr}
    return outputs


def timing(samples: list[float]) -> dict:
    ordered = sorted(samples)
    return {
        "samples": len(samples),
        "p50_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 3),
    }


def audit_provenance(path: Path) -> dict:
    from wikiness.models import CVERecord
    from wikiness.storage import get_cve, init_schema, open_db, upsert_cve

    with closing(open_db(path)) as db:
        init_schema(db)
        upsert_cve(db, CVERecord(cve_id=SAMPLE_ID, title="Origine NVD", cvss_score=6.0, sources=["NVD"]))
        upsert_cve(db, CVERecord(cve_id=SAMPLE_ID, title="Origine KEV", kev=True, sources=["CISA_KEV"]))
        record = get_cve(db, SAMPLE_ID)
        return {
            "synthetic": True,
            "cve_id": SAMPLE_ID,
            "source_titles": {"NVD": "Origine NVD", "CISA_KEV": "Origine KEV"},
            "result": {"title": record.title, "cvss": record.cvss_score, "sources": record.sources},
        }


def peak_rss() -> dict:
    try:
        import resource
    except ImportError:
        return {"available": False}
    return {
        "unit": "bytes" if sys.platform == "darwin" else "KiB",
        "process": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "max_child": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    }


def benchmark(path: Path, row_count: int) -> dict:
    from wikiness.search import fts_search
    from wikiness.storage import open_db

    queries = ["témoin", "module", "absent", "synthétique", SAMPLE_ID]
    search_durations = []
    cli_durations = []
    startup_durations = []
    with closing(open_db(path)) as db:
        for query in queries:
            fts_search(db, query)
        for query in queries * 40:
            started = time.perf_counter_ns()
            fts_search(db, query)
            search_durations.append((time.perf_counter_ns() - started) / 1e6)
        for destinations, starter, command in (
            (startup_durations, [""], ["--help"]),
            (cli_durations, queries, ["--db", str(path), "--json", "search"]),
        ):
            for query in (starter * 30)[:30]:
                args = command + ([query] if query else [])
                started = time.perf_counter_ns()
                subprocess.run([sys.executable, "-m", "wikiness.cli", *args], check=True, capture_output=True)
                destinations.append((time.perf_counter_ns() - started) / 1e6)
        files = {
            "main_bytes": path.stat().st_size,
            "wal_bytes": Path(f"{path}-wal").stat().st_size if Path(f"{path}-wal").exists() else 0,
            "shm_bytes": Path(f"{path}-shm").stat().st_size if Path(f"{path}-shm").exists() else 0,
        }
    return {
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "os": platform.platform(),
        "cpus_visible": os.cpu_count(),
        "rows": row_count,
        "queries": queries,
        "warm_read": timing(search_durations),
        "process_start_plus_help": timing(startup_durations),
        "end_to_end_cli": timing(cli_durations),
        "sqlite_bytes": files,
        "peak_rss": peak_rss(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["capture", "bench", "fixtures", "provenance"])
    parser.add_argument("--rows", type=int, default=25000)
    parser.add_argument("--catalog", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="WikiNess preuve ") as directory:
        path = Path(directory) / "données historiques.db"
        if args.mode == "provenance":
            print(json.dumps(audit_provenance(path), ensure_ascii=False, indent=2))
            return
        if args.mode == "fixtures":
            if args.output is None:
                parser.error("fixtures requires --output")
            args.output.mkdir(parents=True, exist_ok=True)
            for layout in ("initial", "late"):
                file_path = Path(directory) / f"{layout}.db"
                seed(file_path, 3, layout)
                with (args.output / file_path.name).open("xb") as target, file_path.open("rb") as source:
                    shutil.copyfileobj(source, target)
            return
        seed(path, args.rows if args.mode == "bench" else 3)
        results = benchmark(path, args.rows) if args.mode == "bench" else capture(path, args.catalog)
        print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
