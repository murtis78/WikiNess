"""Summarize measured line and branch coverage by module and scope."""

import json
import os
from pathlib import Path


def rate(covered: int, total: int) -> str:
    return f"{covered}/{total} ({covered / total:.2%})" if total else "n/a (0/0)"


def row(label: str, counts: dict) -> str:
    lines = rate(counts["covered_lines"], counts["num_statements"])
    branches = rate(counts["covered_branches"], counts["num_branches"])
    return f"| {label} | {lines} | {branches} |"


def main() -> None:
    measurement = json.loads(Path("coverage.json").read_text(encoding="utf-8"))
    if not measurement["meta"]["branch_coverage"]:
        raise ValueError("The coverage measurement must include branches.")
    baseline = json.loads(Path("docs/v2/evidence/coverage.json").read_text(encoding="utf-8"))
    modules = {
        name.replace("\\", "/").removeprefix("src/wikiness/"): data["summary"]
        for name, data in measurement["files"].items()
    }
    core_modules = baseline["core_modules"] + ["migration.py", "maintenance.py", "passive.py", "ledger.py", "intake.py", "diagnostics.py"]
    core = {
        metric: sum(modules[module][metric] for module in core_modules)
        for metric in ("covered_lines", "num_statements", "covered_branches", "num_branches")
    }
    markdown = "\n".join([
        "## Coverage",
        "",
        "Core includes the Gate 0 baseline plus migration, maintenance, passive readers, the observation ledger, local intake and diagnostics.",
        "",
        "| Scope | Lines | Branches |",
        "| --- | ---: | ---: |",
        row("**Package**", measurement["totals"]),
        row("**Core**", core),
        *(row(f"`{module}`", counts) for module, counts in sorted(modules.items())),
        "",
    ])
    Path("coverage-report.md").write_text(markdown, encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as file:
            file.write(markdown)
    if core["covered_lines"] * 100 < core["num_statements"] * 90:
        raise SystemExit("Core line coverage is below 90%")


if __name__ == "__main__":
    main()
