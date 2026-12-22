"""The dependency scan only sees what this script lists, so nothing may be left out."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("resolve_backend_deps", ROOT / "scripts" / "resolve_backend_deps.py")
resolve_backend_deps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(resolve_backend_deps)


def test_core_dependencies_and_every_extra_are_included():
    declared = resolve_backend_deps.declared((ROOT / "backend" / "pyproject.toml").read_text(encoding="utf-8"))
    names = " ".join(declared).lower()
    for package in ("pyyaml", "sqlalchemy", "fastapi", "uvicorn", "eth-account", "psycopg", "pytest", "httpx"):
        assert package in names


def test_pip_report_becomes_exact_pins():
    report = {"install": [{"metadata": {"name": "uvicorn", "version": "0.30.1"}}, {"metadata": {"name": "h11", "version": "0.16.0"}}]}
    assert resolve_backend_deps.pins(report) == ["h11==0.16.0", "uvicorn==0.30.1"]
