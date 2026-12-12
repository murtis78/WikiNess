"""Explicit SQLite maintenance commands."""
import json
import sqlite3
from pathlib import Path
from typing import Optional

import typer

from .maintenance import transfer
from .migration import check
from .passive import status


def register(app, source_path):
    group = typer.Typer(help="Inspect or copy a local database without replacing it.")
    app.add_typer(group, name="db")

    def run(operation, *args, **kwargs):
        try:
            result = operation(*args, **kwargs)
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            typer.echo(f"Database operation failed: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(json.dumps(result, indent=2))

    @group.command("status")
    def db_status():
        typer.echo(json.dumps({"state": status(source_path())}))

    @group.command("check")
    def db_check():
        run(check, source_path())

    @group.command()
    def migrate(output: Path = typer.Option(..., "--output"), dry_run: bool = False, resume: bool = False):
        """Convert an idle historical database to a new V2 file."""
        run(transfer, "migrate", source_path(), output, dry_run=dry_run, resume=resume)

    @group.command()
    def backup(output: Path = typer.Option(..., "--output"), resume: bool = False):
        run(transfer, "backup", source_path(), output, resume=resume)

    @group.command()
    def restore(source: Path = typer.Option(..., "--from"), output: Path = typer.Option(..., "--output"),
                sha256: Optional[str] = None, resume: bool = False):
        run(transfer, "restore", source, output, expected_sha256=sha256, resume=resume)

    @group.command()
    def reindex(output: Path = typer.Option(..., "--output"), resume: bool = False):
        run(transfer, "reindex", source_path(), output, resume=resume)
