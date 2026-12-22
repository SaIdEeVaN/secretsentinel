#!/usr/bin/env python3
"""Pin the backend's declared dependency ranges for the dependency scan.

    python scripts/resolve_backend_deps.py backend/pyproject.toml <output.txt>

Asks pip which versions it would install today for the core dependencies and
every extra, and writes them as name==version lines. Nothing is installed, and
only wheels are considered, so no package's setup code runs either.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path


def declared(pyproject: str) -> list[str]:
    project = tomllib.loads(pyproject)["project"]
    extras = project.get("optional-dependencies", {}).values()
    return sorted({*project["dependencies"], *(dep for extra in extras for dep in extra)})


def pins(report: dict) -> list[str]:
    found = (item["metadata"] for item in report["install"])
    return sorted(f"{meta['name']}=={meta['version']}" for meta in found)


def main(source: str, output: str) -> None:
    command = [
        sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", "--dry-run",
        "--ignore-installed", "--only-binary", ":all:", "--report", "-",
        *declared(Path(source).read_text(encoding="utf-8")),
    ]
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True)
    lines = pins(json.loads(result.stdout))
    Path(output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"resolved {len(lines)} packages")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
