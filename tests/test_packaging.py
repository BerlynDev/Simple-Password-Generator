"""
Tests for the packaging glue: the commands `pip install .` creates, `--version`
and `python -m pwgen`.

pip only reads pyproject.toml at install time, so a typo in an entry point
(e.g. `pwgen.cli:mian`) would pass every other test and only fail for the
user after installing. These tests resolve each entry point the way pip's
launchers do.
"""

import importlib
import runpy
import tomllib
from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest

import pwgen.cli as cli
import pwgen.gui

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
PROJECT = PYPROJECT["project"]


def _resolve(target: str) -> object:
    module_name, _, attr = target.partition(":")
    return getattr(importlib.import_module(module_name), attr)


def test_entry_points_resolve_to_functions():
    targets = {**PROJECT["scripts"], **PROJECT["gui-scripts"]}
    assert set(targets) == {"pg", "pg-gui"}
    for target in targets.values():
        assert callable(_resolve(target))


def test_pg_command_is_the_cli():
    assert _resolve(PROJECT["scripts"]["pg"]) is cli.main


def test_pg_gui_opens_gui_on_default_vault(monkeypatch: pytest.MonkeyPatch):
    calls: list[Path] = []
    monkeypatch.setattr(pwgen.gui, "run", calls.append)

    _resolve(PROJECT["gui-scripts"]["pg-gui"])()  # type: ignore[operator]

    assert calls == [cli.DEFAULT_VAULT]


def test_dist_name_matches_pyproject():
    # --version looks the version up under DIST_NAME; a rename in one
    # place only would make it always say "not installed".
    assert cli.DIST_NAME == PROJECT["name"]


def test_runtime_dependencies_match_requirements_txt():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    requirements = [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]
    assert PROJECT["dependencies"] == requirements


def test_only_the_package_is_installed():
    assert PYPROJECT["tool"]["setuptools"]["packages"] == ["pwgen"]


def test_version_flag_prints_installed_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr(cli, "version", lambda name: "9.8.7")

    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "pg 9.8.7"


def test_version_flag_without_install(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    def not_installed(name: str) -> str:
        raise PackageNotFoundError(name)

    monkeypatch.setattr(cli, "version", not_installed)

    with pytest.raises(SystemExit):
        cli.main(["--version"])

    assert "not installed" in capsys.readouterr().out


def test_python_dash_m_pwgen_runs_the_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr("sys.argv", ["pwgen", "gen", "--length", "12"])

    runpy.run_module("pwgen", run_name="__main__")

    assert len(capsys.readouterr().out.strip()) == 12
