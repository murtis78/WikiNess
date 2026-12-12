"""Contract tests on actual build products. Run with Python -X utf8."""

import ctypes
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(output):
    assert len(list(output.glob("*.whl"))) == 1, "expected a single wheel"
    wheel, = output.glob("*.whl")
    sdist, = output.glob("*.tar.gz")
    bundle, = output.glob("wikiness-dev-*.zip")
    sbom = output / "sbom.cdx.json"
    assert set(output.iterdir()) == {wheel, sdist, bundle, sbom, output / "SHA256SUMS"}
    assert sorted((output / "SHA256SUMS").read_text().splitlines()) == sorted(
        f"{digest(path)}  {path.name}" for path in (wheel, sdist, sbom, bundle)
    )
    source = Path("src/wikiness")
    files = {path.as_posix(): path.read_bytes() for path in source.rglob("*")
             if path.suffix in {".py", ".sql"}}
    with tarfile.open(sdist) as archive:
        members = {member.name.split("/", 1)[1]: member for member in archive if member.isfile()}
        assert set(members) == set(files) | {"README.md", "LICENSE", "NOTICE", "pyproject.toml", "PKG-INFO"}
        for path, content in files.items():
            assert archive.extractfile(members[path]).read() == content
    with zipfile.ZipFile(wheel) as archive:
        assert {path for path in archive.namelist() if ".dist-info/" not in path} == {
            path.removeprefix("src/") for path in files
        }
        for path, content in files.items():
            assert archive.read(path.removeprefix("src/")) == content

    bom = json.loads(sbom.read_text())
    assert bom["bomFormat"] == "CycloneDX"
    assert {"CPython", "SQLite", "OpenSSL", "pyinstaller", "httpx", "rich", "typer"} <= {
        item["name"] for item in bom["components"]
    }
    hashes = {item["name"]: item["hashes"][0]["content"] for item in bom["components"]
              if item["type"] == "file"}
    exe = "wikiness.exe" if os.name == "nt" else "wikiness"
    with zipfile.ZipFile(bundle) as archive:
        assert set(archive.namelist()) == set(hashes)
        assert {"LICENSE", "NOTICE", "DEVELOPMENT.md", "demo.db", exe} <= set(hashes)
        for name, sha256 in hashes.items():
            assert name == "demo.db" or not name.lower().endswith((".db", ".sqlite", ".sqlite3", ".wal", ".csv", ".jsonl"))
            assert hashlib.sha256(archive.read(name)).hexdigest() == sha256
        with tempfile.TemporaryDirectory(prefix="WikiNess été 東京 ") as temp:
            archive.extractall(temp)
            executable = Path(temp, exe)
            executable.chmod(0o755)
            if os.name == "nt":
                data = executable.read_bytes()
                pe, = struct.unpack_from("<I", data, 0x3c)
                assert data[pe:pe + 6] == b"PE\0\0\x64\x86"  # IMAGE_FILE_MACHINE_AMD64
                sqlite, = Path(temp).rglob("sqlite3.dll")
                dll = ctypes.CDLL(str(sqlite))
                assert dll.sqlite3_compileoption_used(b"ENABLE_FTS5") == 1
                dll.sqlite3_libversion.restype = ctypes.c_char_p
                assert dll.sqlite3_libversion().decode() == sqlite3.sqlite_version
                # Release the DLL before Windows cleans the temporary tree.
                import _ctypes
                _ctypes.FreeLibrary(dll._handle)
                print(f"Windows x64 SHA-256 {digest(executable)}, SQLite {sqlite3.sqlite_version} FTS5")
            db = Path(temp, "données été 東京", "test.db")
            db.parent.mkdir()
            shutil.copyfile(Path(temp, "demo.db"), db)
            def run(source, *args):
                result = subprocess.run(
                    [str(executable), "--db", str(source), "--json", *map(str, args)],
                    env={**os.environ, "PATH": "", "PYTHONPATH": ""}, cwd=temp,
                    capture_output=True, timeout=60,
                )
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)

            before = digest(db)
            assert run(db, "stats")["total_cves"] == 1
            target = db.with_name("copie V2.db")
            restored = db.with_name("restaurée.db")
            migration = run(db, "db", "migrate", "--output", target)
            assert migration["state"] == "completed"
            assert run(target, "db", "check")["state"] == "v2"
            assert run(target, "stats") == run(db, "stats")
            recovery = run(db, "db", "restore", "--from", migration["backup"],
                           "--sha256", migration["backup_sha256"], "--output", restored)
            assert recovery["state"] == "completed"
            assert run(restored, "stats") == run(db, "stats")
            assert digest(db) == before
            print("Frozen CLI migration, check, recovery and original digest verified")
            with closing(sqlite3.connect(db)) as conn:
                assert conn.execute("SELECT cve_id, title FROM cve").fetchall() == [
                    ("DEMO", "Témoin synthétique 東京")
                ]
                assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
                assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                assert conn.execute("SELECT COUNT(*) FROM cve_fts").fetchone() == (1,)
                assert "fts5" in conn.execute(
                    "SELECT sql FROM sqlite_master WHERE name='cve_fts'"
                ).fetchone()[0].lower()
    print("Verified sdist, wheel, SBOM, ZIP, SHA-256, offline stats, WAL, FTS5 and Unicode")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
