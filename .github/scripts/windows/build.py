"""Build development packages in a new directory from the repository root."""

import hashlib
import json
import os
import platform
import shutil
import sqlite3
import ssl
import subprocess
import sys
import sysconfig
import tempfile
import zipfile
from contextlib import closing
from importlib.metadata import distributions
from pathlib import Path

HERE = Path(__file__).resolve().parent


def demo(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(Path("docs/v2/evidence/schema-0.1-late.sql").read_text(encoding="utf-8"))
        db.execute("INSERT INTO cve(cve_id, title, updated_at) VALUES (?, ?, ?)",
                   ("DEMO", "Témoin synthétique 東京", "2000-01-01T00:00:00Z"))
        db.commit()


def inventory(folder, commit):
    licenses = folder / "licenses"
    licenses.mkdir()
    python_license = Path(sys.base_prefix, "LICENSE.txt")
    if not python_license.exists():
        python_license = Path(sysconfig.get_path("stdlib"), "LICENSE.txt")
    shutil.copyfile(python_license, licenses / "CPython.txt")
    components = [
        {"type": "platform", "name": "CPython", "version": platform.python_version()},
        {"type": "library", "name": "SQLite", "version": sqlite3.sqlite_version},
        {"type": "library", "name": "OpenSSL", "version": ssl.OPENSSL_VERSION},
    ]
    for dist in sorted(distributions(), key=lambda d: d.name.lower()):
        name = dist.name.lower().replace("_", "-")
        components.append({"type": "library", "name": name, "version": dist.version,
                           "purl": f"pkg:pypi/{name}@{dist.version}"})
        for item in dist.files or []:
            if ".dist-info/" in str(item) and item.name.lower().startswith(("license", "notice", "copying")):
                target = licenses / name / str(item).split(".dist-info/", 1)[1]
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item.locate(), target)
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            components.append({"type": "file", "name": path.relative_to(folder).as_posix(),
                               "hashes": [{"alg": "SHA-256", "content": digest(path)}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "wikiness",
                                       "version": f"dev-{commit}"}}, "components": components}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(output, stage):
    output.mkdir()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    tracked = subprocess.check_output(["git", "ls-files", "src/wikiness"], text=True).splitlines()
    for name in ["pyproject.toml", "README.md", "LICENSE", "NOTICE", *tracked]:
        if name in tracked and Path(name).suffix not in {".sql", ".py"}:
            raise ValueError(f"Unreviewed package input: {name}")
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(name, stage / name)
    subprocess.run([sys.executable, "-m", "hatchling", "build", "-d", str(output)],
                   cwd=stage, check=True)
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--onedir", "--noupx", "--name", "wikiness",
         "--collect-data", "wikiness", "--log-level", "WARN", str(HERE / "launcher.py")],
        cwd=stage, env={**os.environ, "PYTHONPATH": str(stage / "src")}, check=True,
    )
    folder = stage / "dist/wikiness"
    for name in ("NOTICE", "LICENSE"):
        shutil.copyfile(stage / name, folder / name)
    shutil.copyfile(HERE / "DEVELOPMENT.md", folder / "DEVELOPMENT.md")
    demo(folder / "demo.db")
    sbom = inventory(folder, commit)
    (output / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    with zipfile.ZipFile(output / f"wikiness-dev-{commit}.zip", "x", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(folder))
    hashes = [f"{digest(path)}  {path.name}\n" for path in sorted(output.iterdir())]
    (output / "SHA256SUMS").write_text("".join(hashes), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        build(Path(sys.argv[1]).resolve(), Path(work))
