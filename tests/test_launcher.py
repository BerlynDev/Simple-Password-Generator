"""
Tests for gui_launcher.py, the entry point PyInstaller packages into the .exe.

The .exe is built by hand, so nothing else would notice if a refactor broke
the launcher (e.g. renaming `run` or moving DEFAULT_VAULT). These tests run
it the same way Python does, with the real GUI swapped for a stub.
"""

import runpy
from pathlib import Path

import pytest

import pwgen.gui
from pwgen.cli import DEFAULT_VAULT

LAUNCHER = Path(__file__).resolve().parent.parent / "gui_launcher.py"


def test_launcher_opens_gui_on_default_vault(monkeypatch: pytest.MonkeyPatch):
    calls: list[Path] = []
    monkeypatch.setattr(pwgen.gui, "run", calls.append)

    # run_name="__main__" is what happens when the .exe (or `python
    # gui_launcher.py`) starts it.
    runpy.run_path(str(LAUNCHER), run_name="__main__")

    assert calls == [DEFAULT_VAULT]


def test_importing_launcher_does_not_open_gui(monkeypatch: pytest.MonkeyPatch):
    calls: list[Path] = []
    monkeypatch.setattr(pwgen.gui, "run", calls.append)

    runpy.run_path(str(LAUNCHER), run_name="gui_launcher")

    assert calls == []
