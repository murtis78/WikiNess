"""Exercise the installed CLI and Python SQLite on a disposable database."""

import argparse
import json
import os
import platform
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from wikiness.models import CVERecord
from wikiness.storage import init_schema, open_db, upsert_cve

CVE_ID = "CVE-2099-99001"
TITLE = "Témoin de recherche 東京"
DESCRIPTION = "Données synthétiques."


def seed(path: Path) -> None:
    with closing(open_db(path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        init_schema(db)
        upsert_cve(db, CVERecord(cve_id=CVE_ID, title=TITLE, description=DESCRIPTION))


def run_cli(launcher: list[str], db: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*launcher, "--db", str(db), *args],
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        timeout=30,
    )


def check_cli(launcher: list[str], db: Path) -> None:
    for args in (("doctor",), ("sources", "status")):
        result = run_cli(launcher, db, "--json", *args)
        assert result.returncode == 0 and not result.stderr, result.stderr
        assert json.loads(result.stdout)["state"] == "late"
    found = run_cli(launcher, db, "--json", "search", "témoin")
    assert found.returncode == 0 and not found.stderr, found.stderr
    record, = json.loads(found.stdout)
    assert (record["cve_id"], record["title"], record["description"]) == (CVE_ID, TITLE, DESCRIPTION)

    shown = run_cli(launcher, db, "show", CVE_ID, "--format", "markdown")
    assert shown.returncode == 0 and not shown.stderr, shown.stderr
    assert shown.stdout.startswith(f"# {CVE_ID}\n")
    assert TITLE in shown.stdout

    rejected = run_cli(launcher, db, "show", CVE_ID, "--format", "été")
    assert rejected.returncode == 1 and not rejected.stdout, rejected
    assert "Unknown format 'été'." in rejected.stderr, rejected.stderr


def check_long_path(launcher: list[str], short_db: Path) -> None:
    path = short_db
    while len(str(path)) <= 260:
        path = path.parent / ("segment " + "x" * 32) / path.name

    try:
        seed(path)
    except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 206:
            raise
        print("::warning::Windows refused the long database path (WinError 206).")
        return
    except sqlite3.OperationalError as exc:
        if os.name != "nt" or exc.sqlite_errorcode not in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_CANTOPEN_FULLPATH):
            raise
        print(f"::warning::Windows SQLite refused the long database path ({exc.sqlite_errorname}).")
        return

    check_cli(launcher, path)
    print(f"FTS5 and UTF-8 CLI results verified at a {len(str(path))}-character path.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--powershell", action="store_true", help="Invoke the installed CLI from PowerShell.")
    args = parser.parse_args()
    launcher = ["wikiness"]
    if args.powershell:
        launcher = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(Path(__file__).with_name("smoke.ps1"))]

    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}, SQLite {sqlite3.sqlite_version}")
    with tempfile.TemporaryDirectory(prefix="WikiNess smoke ") as temp:
        db = Path(temp) / "Données 東京" / "base de test.db"
        seed(db)
        check_cli(launcher, db)
        print("WAL, FTS5 and UTF-8 CLI streams verified on a Unicode path with spaces.")
        check_long_path(launcher, db)


if __name__ == "__main__":
    main()
