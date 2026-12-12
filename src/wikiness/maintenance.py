"""Write only new targets. Persist evidence before crossing a publication boundary."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import uuid
from contextlib import suppress
from contextlib import closing, contextmanager
from pathlib import Path

from .migration import LEGACY_DOCUMENTS, HISTORICAL, build, check, validate
from .passive import SUPPORTED, digest, fingerprint, reader, status


def _sync(path: Path) -> None:
    with path.open("r+b") as f:
        os.fsync(f.fileno())


def _sync_dir(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _save(folder: Path, report: dict, state: str) -> None:
    report["state"] = state
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as out:
        out.write(json.dumps(report, sort_keys=True).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, folder / "manifest.json")
    _sync_dir(folder)


@contextmanager
def _exclusive(folder: Path):
    # Advisory OS locks are released even if the process is killed.
    with (folder / "lock").open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _backup(source: Path, output: Path, *, reindex: bool = False) -> None:
    with reader(source) as src, closing(sqlite3.connect(output)) as dst:
        src.backup(dst)
        if dst.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            raise ValueError("Cannot seal SQLite backup")
        with dst:
            if reindex:
                dst.execute("INSERT INTO cve_fts(cve_fts) VALUES('rebuild')")
                if dst.execute("PRAGMA user_version").fetchone()[0] == 2:
                    dst.execute("INSERT OR REPLACE INTO search_documents " + LEGACY_DOCUMENTS)
                    dst.execute("INSERT INTO vulnerability_fts(vulnerability_fts) VALUES('rebuild')")
            validate(dst)
    _sync(output)


def _fresh(folder: Path) -> Path:
    with tempfile.NamedTemporaryFile(suffix=".sqlite", dir=folder, delete=False) as f:
        return Path(f.name)


def _verify(path: Path, sha: str) -> None:
    if path.is_symlink() or fingerprint(path) != (sha, None):
        raise ValueError("recovery_required: unexpected content or sidecar")
    check(path)


def _guard_output(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        if os.path.lexists(f"{path}{suffix}"):
            raise FileExistsError(f"Destination occupied: {path}{suffix}")


def _restore_digest(source: Path, expected: str | None) -> str:
    # Private backups are next to their manifest. Standalone copies need
    # either their publication record or a digest obtained independently.
    for folder, field in ((source.parent, "backup"), (Path(f"{source}.operation"), "output")):
        manifest = folder / "manifest.json"
        if manifest.is_file():
            record = json.loads(manifest.read_text(encoding="utf-8"))
            if record.get(field) == str(source):
                value = record["backup_sha256" if field == "backup" else "sha256"]
                if expected is not None and value != expected:
                    raise ValueError("Backup digest conflicts with manifest")
                return value
    if not expected:
        raise ValueError("An independent --sha256 digest is required for unmanaged files")
    return expected


def _finish_existing(folder, action, source, output, expected_sha256):
    if folder.is_symlink() or output.is_symlink() or (folder / "lock").is_symlink():
        raise ValueError("Unsafe workspace")
    with _exclusive(folder):
        report = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        if (report.get("action") != action or report.get("source") != str(source)
                or report.get("output") != str(output)
                or report.get("last_state", report["state"]) not in {"publishing", "completed"}):
            raise ValueError("Manifest does not match request")
        if expected_sha256 is not None and report["original"] != [expected_sha256, None]:
            raise ValueError("Backup digest mismatch")
        candidate = Path(report["candidate"])
        if (candidate.parent != folder or candidate.is_symlink() or candidate.suffix != ".sqlite"
                or candidate == Path(report["backup"])):
            raise ValueError("Unsafe candidate")
        if candidate.exists() and candidate.samefile(output):
            if digest(output) != report["sha256"]:
                raise ValueError("recovery_required: published file changed")
            candidate.unlink()
        _verify(output, report["sha256"])
        report.pop("last_state", None)
        report.pop("diagnostic", None)
        _save(folder, report, "completed")
        return report


@contextmanager
def _record_errors(folder, report):
    try:
        yield
    except (OSError, sqlite3.Error, ValueError) as error:
        report.update(last_state=report["state"], diagnostic=type(error).__name__)
        with suppress(OSError):
            _save(folder, report, "recovery_required" if isinstance(error, ValueError) else "failed")
        raise


def transfer(action: str, source: Path, output: Path, *, dry_run=False, resume=False,
             expected_sha256: str | None = None) -> dict:
    source, output = source.resolve(), output.absolute()
    if output.name.lower().endswith(("-wal", "-shm", "-journal")):
        raise ValueError("Destination reserved for SQLite sidecars")
    folder = output.with_name(output.name + ".operation")
    if action not in {"backup", "migrate", "restore", "reindex"}:
        raise ValueError("Invalid maintenance action")
    if resume and dry_run:
        raise ValueError("Choose either --resume or --dry-run")
    if resume and output.exists():
        return _finish_existing(folder, action, source, output, expected_sha256)
    if action == "restore":
        expected_sha256 = _restore_digest(source, expected_sha256)
        if fingerprint(source) != (expected_sha256, None):
            raise ValueError("Backup digest mismatch")
    state = status(source)
    if state not in (HISTORICAL if action == "migrate" else SUPPORTED):
        raise ValueError(f"Unsupported source: {state}")
    identity = dict(action=action, source=str(source), output=str(output), layout=state,
                    version=2 if action == "migrate" else 0 if state != "v2" else 2)
    if not resume:
        _guard_output(output)
        if os.path.lexists(folder):
            raise FileExistsError("Operation exists. Inspect the manifest before resuming.")
    size = source.stat().st_size
    wal = Path(f"{source}-wal")
    if wal.exists():
        size += wal.stat().st_size
    free = shutil.disk_usage(output.parent).free
    if dry_run:
        return dict(identity, state="planned", source_bytes=size, free_bytes=free,
                    directory=str(folder), lock="exclusive destination, idle source",
                    steps=["backup", "build", "integrity, foreign keys, FTS", "publish without overwrite"])
    if not resume:
        folder.mkdir(mode=0o700)
    if (folder.is_symlink() or folder.resolve() != output.parent.resolve() / folder.name
            or (folder / "lock").is_symlink() or (folder / "manifest.json").is_symlink()):
        raise ValueError("Unsafe workspace")
    with _exclusive(folder):
        if resume:
            report = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            if not isinstance(report, dict) or any(report.get(k) != v for k, v in identity.items()):
                raise ValueError("Manifest does not match request")
        else:
            report = dict(identity, operation=uuid.uuid4().hex, original=list(fingerprint(source)))
            _save(folder, report, "planned")
        if report["state"] == "failed":
            report["state"] = report.pop("last_state")
            report.pop("diagnostic")
        with _record_errors(folder, report):
            return _execute(action, source, output, folder, report, free, expected_sha256, size)


def _execute(action, source, output, folder, report, free, expected_sha256, size):
    _guard_output(output)
    if report["state"] == "completed":
        raise ValueError("recovery_required: published file missing")
    if list(fingerprint(source)) != report["original"]:
        raise ValueError("Source changed. Start again with a fresh destination.")
    if expected_sha256 is not None and report["original"] != [expected_sha256, None]:
        raise ValueError("Backup digest mismatch")
    if report["state"] == "planned":
        if free < size:
            raise OSError("Insufficient free space")
        backup = _fresh(folder)
        _backup(source, backup, reindex=action == "reindex")
        report.update(backup=str(backup), backup_sha256=digest(backup))
        _save(folder, report, "snapshot_ready")
    if report["state"] in {"snapshot_ready", "building"}:
        backup = Path(report["backup"])
        if backup.parent != folder:
            raise ValueError("Unexpected backup path")
        _verify(backup, report["backup_sha256"])
        candidate = _fresh(folder)
        report["candidate"] = str(candidate)
        _save(folder, report, "building")
        if action == "migrate":
            build(backup, candidate, report["backup_sha256"])
        else:
            shutil.copyfile(backup, candidate)
        _sync(candidate)
        report["sha256"] = digest(candidate)
        _verify(candidate, report["sha256"])
        _save(folder, report, "verified")
    if report["state"] not in {"verified", "publishing"}:
        raise ValueError("Unknown operation state")
    candidate = Path(report["candidate"])
    if candidate.parent != folder or candidate.suffix != ".sqlite" or candidate == Path(report["backup"]):
        raise ValueError("Unexpected candidate path")
    _verify(candidate, report["sha256"])
    _save(folder, report, "publishing")
    if list(fingerprint(source)) != report["original"]:
        raise ValueError("Source changed during backup")
    _guard_output(output)
    # Hard linking fails atomically on collision, including on NTFS.
    os.link(candidate, output)
    _sync_dir(output.parent)
    candidate.unlink()
    _sync_dir(folder)
    _verify(output, report["sha256"])
    _save(folder, report, "completed")
    return report
