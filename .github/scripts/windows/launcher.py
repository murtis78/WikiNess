"""Entrypoint for the unmodified WikiNess CLI on a Windows console or pipe."""

import sys
from multiprocessing import freeze_support

if __name__ == "__main__":
    freeze_support()
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    from wikiness.cli import app

    app()
