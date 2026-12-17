import json
import os
import shutil
import socket
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from docs.v2.evidence.baseline import ROOT as EVIDENCE
from docs.v2.evidence.baseline import SAMPLE_ID, seed
from wikiness import cli


CAPTURE = json.loads((EVIDENCE / "cli-post-integration.json").read_text(encoding="utf-8"))
TERMINAL_CAPTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "cli-terminal-0.1.json").read_text(encoding="utf-8")
)
OPTIONAL_COLUMNS = {"public_exploit_available", "poc_count"}
DATABASE_COMMANDS = {
    "search": ["--json", "search", SAMPLE_ID.lower()],
    "show": ["--json", "show", SAMPLE_ID],
    "markdown": ["show", SAMPLE_ID, "--format", "markdown"],
    "stats": ["--json", "stats"],
    "priority": ["--json", "prioritize", "--limit", "2"],
    "missing": ["--json", "show", "CVE-2099-9999"],
    "malformed_fts": ["--json", "search", '"unterminated'],
}
SOURCE_COMMANDS = {
    "sources": ["--json", "sources"],
    "sources_advisories": ["--json", "sources", "--category", "advisories"],
}
TERMINAL_COMMANDS = {
    "show": ["show", SAMPLE_ID],
    "stats": ["stats"],
    "sources_advisories": ["sources", "--category", "advisories"],
    "search_empty": ["search", "module", "--min-epss", "0.5"],
    "priority_empty": ["prioritize", "--min-epss", "0.5"],
    "invalid_format": ["show", SAMPLE_ID, "--format", "XML"],
    "incompatible_formats": ["--json", "show", SAMPLE_ID, "--format", "markdown"],
}


@pytest.fixture
def historical_db(tmp_path):
    folder = tmp_path / "Espace témoin"
    folder.mkdir()
    path = folder / "Données 0.1.sqlite"
    seed(path, 3, "late")
    return path


@pytest.fixture
def profile_database(tmp_path, monkeypatch):
    path = tmp_path / "Profil utilisateur" / ".wikiness" / "wikiness.db"
    monkeypatch.setattr(cli, "DEFAULT_DB_PATH", path)
    return path


@pytest.fixture
def run_offline(monkeypatch, profile_database):
    def run(path, args):
        denied = Mock(side_effect=AssertionError("Consultation attempted to use the network"))
        with monkeypatch.context() as blocked:
            for name in ("socket", "create_connection", "getaddrinfo"):
                blocked.setattr(socket, name, denied)
            result = CliRunner().invoke(
                cli.app,
                ["--db", str(path), *args],
                env={"COLUMNS": "200", "NO_COLOR": "1", "FORCE_COLOR": None},
                catch_exceptions=False,
            )
        denied.assert_not_called()
        return result

    return run


def capture_output(result, *, as_json=False):
    assert "\x1b" not in result.stdout + result.stderr
    stdout = json.loads(result.stdout) if as_json and result.exit_code == 0 else result.stdout
    return {"exit_code": result.exit_code, "stdout": stdout, "stderr": result.stderr}


def file_snapshot(directory):
    return {path.relative_to(directory): path.read_bytes() for path in directory.rglob("*") if path.is_file()}


def read_historical_data(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        columns = {row["name"] for row in db.execute("PRAGMA table_info(cve)")}
        rows = [
            {name: row[name] for name in columns - OPTIONAL_COLUMNS}
            for row in db.execute("SELECT * FROM cve ORDER BY cve_id")
        ]
        sync_state = [tuple(row) for row in db.execute("SELECT * FROM sync_state ORDER BY source")]
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    return columns, rows, sync_state


@pytest.mark.parametrize("name", DATABASE_COMMANDS)
def test_post_integration_cli_snapshot(historical_db, run_offline, name):
    args = DATABASE_COMMANDS[name]
    result = run_offline(historical_db, args)
    assert capture_output(result, as_json="--json" in args) == CAPTURE[name]


@pytest.mark.parametrize("name", SOURCE_COMMANDS)
def test_source_catalog_preserves_json_without_creating_a_database(tmp_path, run_offline, name):
    path = tmp_path / "Dossier absent" / "Données locales.sqlite"
    result = run_offline(path, SOURCE_COMMANDS[name])
    assert capture_output(result, as_json=True) == CAPTURE[name]
    assert not path.parent.exists()


@pytest.mark.parametrize("name", TERMINAL_COMMANDS)
def test_historical_terminal_output(historical_db, run_offline, name):
    result = run_offline(historical_db, TERMINAL_COMMANDS[name])
    output = capture_output(result)
    if name == "stats":
        output["stdout"] = output["stdout"].replace(str(historical_db), "<database>")
    assert output == TERMINAL_CAPTURE[name]


@pytest.mark.parametrize("layout", ["initial", "late"])
def test_consultation_of_historical_copy_preserves_user_files(tmp_path, profile_database, run_offline, layout):
    profile_database.parent.mkdir(parents=True)
    seed(profile_database, 3, layout)
    (profile_database.parent / "Notes personnelles.txt").write_text("Brouillon privé", encoding="utf-8")
    user_files = file_snapshot(profile_database.parent)
    historical_columns, rows, sync_state = read_historical_data(profile_database)
    assert historical_columns & OPTIONAL_COLUMNS == (OPTIONAL_COLUMNS if layout == "late" else set())

    copy = tmp_path / "Copie de consultation — données.sqlite"
    shutil.copyfile(profile_database, copy)
    report = capture_output(run_offline(copy, ["--json", "show", SAMPLE_ID]), as_json=True)
    assert report["exit_code"] == 0
    assert report["stderr"] == ""
    assert report["stdout"]["title"] == "Composant témoin 1"
    assert report["stdout"]["public_exploit_available"] is (layout == "late")
    assert report["stdout"]["poc_count"] == (1 if layout == "late" else 0)
    # WN-023 must not upgrade even the disposable working copy.
    assert read_historical_data(copy) == (historical_columns, rows, sync_state)
    assert copy.read_bytes() == profile_database.read_bytes()
    assert file_snapshot(profile_database.parent) == user_files


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX directory permissions are verified on Linux")
def test_prepared_wal_remains_unchanged_in_read_only_directory(historical_db, run_offline):
    folder = historical_db.parent
    with closing(sqlite3.connect(historical_db)) as keeper:
        assert keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        assert keeper.execute("SELECT COUNT(*) FROM cve").fetchone()[0] == 3
        paths = [historical_db, Path(f"{historical_db}-wal"), Path(f"{historical_db}-shm")]
        before = file_snapshot(folder)
        assert set(before) == {path.relative_to(folder) for path in paths}
        try:
            folder.chmod(0o555)
            for path in paths:
                path.chmod(0o444)
            if os.access(folder, os.W_OK) or any(os.access(path, os.W_OK) for path in paths):
                pytest.skip("Runner can bypass the POSIX write permissions")

            for name, args in (DATABASE_COMMANDS | SOURCE_COMMANDS).items():
                result = run_offline(historical_db, args)
                assert capture_output(result, as_json="--json" in args) == CAPTURE[name], name
            assert file_snapshot(folder) == before
        finally:
            folder.chmod(0o755)
            for path in paths:
                path.chmod(0o644)


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        pytest.param(["search", "CVE-2099-9999"], [], id="exact-id-missing"),
        pytest.param(["search", "CVE-2099-0002", "--kev-only"], [], id="exact-id-kev-filter"),
        pytest.param(["search", SAMPLE_ID, "--min-epss", "0.31"], [], id="exact-id-epss-filter"),
        pytest.param(
            ["search", "témoin", "--min-epss", "0.3", "--kev-only"],
            [SAMPLE_ID, "CVE-2099-0003"],
            id="accented-fts-with-filters",
        ),
        pytest.param(
            ["prioritize", "--min-epss", "0.3", "--kev-only"],
            [SAMPLE_ID, "CVE-2099-0003"],
            id="prioritize-with-filters",
        ),
    ],
)
def test_historical_search_filters(historical_db, run_offline, args, expected):
    result = run_offline(historical_db, ["--json", *args])
    output = capture_output(result, as_json=True)
    assert output["exit_code"] == 0
    assert output["stderr"] == ""
    assert [record["cve_id"] for record in output["stdout"]] == expected
