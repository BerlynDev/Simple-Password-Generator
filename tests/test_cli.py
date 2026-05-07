"""
Tests for pwgen.cli.

We use two pytest features here for the first time:

- `monkeypatch`: temporarily replace functions for the duration of a test.
  We use it to stub out `getpass.getpass` so tests don't try to read a
  real password from a terminal.
- `capsys`: capture anything printed to stdout / stderr during a test
  so we can assert on it.
"""

import sys
import pytest
from pathlib import Path

from pwgen.cli import main


def _stub_getpass(*answers: str):
    """
    Build a function that returns the given strings, in order, on each call.
    Used to fake getpass returning specific master passwords.
    """
    queue = list(answers)
    def fake(_prompt: str = ""):
        return queue.pop(0)
    return fake


# --- init flow -----------------------------------------------------------

def test_init_creates_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    vault = tmp_path / "v.json"
    # init prompts twice (password + confirm).
    monkeypatch.setattr("getpass.getpass", _stub_getpass("hunter2", "hunter2"))
    main(["--vault", str(vault), "init"])
    assert vault.exists()


def test_init_refuses_mismatched_passwords(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("hunter2", "hunter3"))
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "init"])
    assert not vault.exists()


def test_init_refuses_existing_vault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    vault.write_text("{}")  # any pre-existing file is enough
    monkeypatch.setattr("getpass.getpass", _stub_getpass("a", "a"))
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "init"])


# --- add / list / get / remove round trip --------------------------------

def test_full_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"

    # 1. init
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master", "master"))
    main(["--vault", str(vault), "init"])

    # 2. add — getpass needs to return "master" for the open call
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master"))
    main([
        "--vault", str(vault), "add", "github",
        "--username", "me", "--length", "16", "--charset", "full",
    ])
    out, _ = capsys.readouterr()
    # The generated password is the only thing on stdout; capture it.
    generated = out.strip().splitlines()[-1]
    assert len(generated) == 16

    # 3. list
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master"))
    main(["--vault", str(vault), "list"])
    out, _ = capsys.readouterr()
    assert "github" in out
    assert "me" in out
    # The actual password must NEVER appear in `list` output.
    assert generated not in out

    # 4. get — password DOES appear here, by design.
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master"))
    main(["--vault", str(vault), "get", "github"])
    out, _ = capsys.readouterr()
    assert generated in out

    # 5. remove
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master"))
    main(["--vault", str(vault), "remove", "github"])

    # 6. list again — should be empty
    monkeypatch.setattr("getpass.getpass", _stub_getpass("master"))
    main(["--vault", str(vault), "list"])
    out, err = capsys.readouterr()
    assert "(vault is empty)" in err  # empty-vault message goes to stderr


def test_get_nonexistent_label_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "get", "missing"])


# --- gen (no vault required) ---------------------------------------------

def test_gen_prints_password_without_vault(capsys: pytest.CaptureFixture):
    # `gen` doesn't open a vault — should work even with no vault file at all.
    main(["gen", "--length", "12", "--charset", "alphanum"])
    out, err = capsys.readouterr()
    pw = out.strip()
    assert len(pw) == 12
    # stdout has only the password (clean for piping)
    assert "\n" not in pw
    # stderr is empty unless --show-strength
    assert err == ""


def test_gen_with_strength_writes_to_stderr(capsys: pytest.CaptureFixture):
    main(["gen", "--length", "20", "--show-strength"])
    out, err = capsys.readouterr()
    # The password is on stdout, the strength info is on stderr.
    assert len(out.strip()) == 20
    assert "bits" in err


# --- vault not found -----------------------------------------------------

def test_open_missing_vault_errors(tmp_path: Path):
    missing = tmp_path / "doesnt-exist.json"
    with pytest.raises(SystemExit):
        main(["--vault", str(missing), "list"])


# --- wrong password ------------------------------------------------------

def test_wrong_master_password_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("right", "right"))
    main(["--vault", str(vault), "init"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("WRONG"))
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "list"])
