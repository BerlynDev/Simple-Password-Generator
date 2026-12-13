"""
Tests for pwgen.cli.

We use two pytest features here for the first time:

- `monkeypatch`: temporarily replace functions for the duration of a test.
  We use it to stub out `getpass.getpass` so tests don't try to read a
  real password from a terminal.
- `capsys`: capture anything printed to stdout / stderr during a test
  so we can assert on it.
"""

import json
from pathlib import Path

import pytest

from pwgen import storage
from pwgen.cli import main
from pwgen.storage import Entry, Vault
from pwgen.wordlist import WORDS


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


# --- friendly errors instead of tracebacks -------------------------------

@pytest.mark.parametrize("bad", ["5", "abc", "-1"])
def test_gen_rejects_bad_length_with_usage_error(
    bad: str, capsys: pytest.CaptureFixture
):
    # argparse exits with code 2 and a short message — no traceback.
    with pytest.raises(SystemExit) as exc:
        main(["gen", "--length", bad])
    assert exc.value.code == 2
    _, err = capsys.readouterr()
    assert "--length" in err
    assert "Traceback" not in err


def test_add_rejects_short_length_before_asking_for_master(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Validation happens at parse time, so getpass is never called.
    def must_not_prompt(_prompt=""):
        raise AssertionError("should not prompt for a password")
    monkeypatch.setattr("getpass.getpass", must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "add", "x", "--length", "4"])
    assert exc.value.code == 2


def test_import_csv_missing_file_is_a_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    # No getpass stub needed: the file is checked BEFORE the master prompt.
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "import-csv", str(tmp_path / "nope.csv")])
    assert "cannot read" in str(exc.value.code)


def test_import_csv_adds_one_entry_per_non_empty_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    csv = tmp_path / "SavedPws.csv"
    csv.write_text("first\n\n  second  \n", encoding="utf-8")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-csv", str(csv)])
    _, err = capsys.readouterr()
    assert "Imported 2" in err

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", "imported-2"])
    out, _ = capsys.readouterr()
    assert "password: second" in out


# --- --password reads from a hidden prompt, never from argv --------------

def test_add_with_password_flag_prompts_and_stores_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    # master, then the entry password twice (confirm).
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "my-own-pw", "my-own-pw"))
    main(["--vault", str(vault), "add", "bank", "--password"])
    capsys.readouterr()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", "bank"])
    out, _ = capsys.readouterr()
    assert "password: my-own-pw" in out


def test_add_with_password_flag_rejects_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "aaa", "bbb"))
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "add", "bank", "--password"])


def test_password_value_on_command_line_is_rejected(tmp_path: Path):
    # The old `--password VALUE` form must not silently work anymore:
    # argparse sees VALUE as an unexpected extra argument.
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "add", "bank", "--password", "s3cret"])
    assert exc.value.code == 2


# --- edit ------------------------------------------------------------------

def _must_not_prompt(_prompt: str = "") -> str:
    raise AssertionError("should not prompt for a password")


def _init_with_entry(vault: Path, monkeypatch: pytest.MonkeyPatch, *extra: str) -> None:
    """Create a vault (master "m") holding one entry labelled "github"."""
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "add", "github", "--username", "me", *extra])


def _get(
    vault: Path, label: str,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
) -> str:
    """Run `get <label>` and return its stdout."""
    capsys.readouterr()
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", label])
    return capsys.readouterr().out


def test_edit_username_and_clear_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch, "--notes", "old note")

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "edit", "github", "--username", "new-me", "--notes", ""])

    out = _get(vault, "github", monkeypatch, capsys)
    assert "username: new-me" in out
    assert "notes" not in out          # cleared with --notes ""
    assert "updated :" in out


def test_edit_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "edit", "github", "--new-label", "github-work"])

    assert "label   : github-work" in _get(vault, "github-work", monkeypatch, capsys)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit):                       # the old label is gone
        main(["--vault", str(vault), "get", "github"])


def test_edit_password_prompts_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)

    # master, then the new password twice (confirmation).
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "typed-pw", "typed-pw"))
    main(["--vault", str(vault), "edit", "github", "--password"])

    assert "password: typed-pw" in _get(vault, "github", monkeypatch, capsys)


def test_edit_generate_prints_new_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    capsys.readouterr()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main([
        "--vault", str(vault), "edit", "github",
        "--generate", "--length", "32", "--charset", "alphanum",
    ])
    new_pw = capsys.readouterr().out.strip()

    assert len(new_pw) == 32
    assert new_pw.isalnum()
    assert f"password: {new_pw}" in _get(vault, "github", monkeypatch, capsys)


def test_edit_without_changes_fails_before_prompting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "edit", "github"])
    assert "nothing to change" in str(exc.value.code)


def test_edit_length_without_generate_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "edit", "github", "--length", "30"])
    assert "--generate" in str(exc.value.code)


def test_edit_password_and_generate_are_exclusive(tmp_path: Path):
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "edit", "x", "--password", "--generate"])
    assert exc.value.code == 2


def test_edit_missing_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "edit", "gitlab", "--username", "x"])
    assert "no entry" in str(exc.value.code)


def test_edit_refuses_ambiguous_legacy_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A vault from before labels were unique: two "github" entries.
    # (add() refuses duplicates now, so plant the second one directly.)
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    v = Vault.open(vault, "m")
    v._entries.append(Entry(label="GitHub", password="other"))
    v.save()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "edit", "github", "--username", "x"])
    assert "2 entries" in str(exc.value.code)


def test_add_duplicate_label_fails_before_password_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)

    # Only the master password is available: asking for the entry password
    # would pop from an empty queue and fail the test.
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "add", "GitHub", "--password"])
    assert "already exists" in str(exc.value.code)
    assert len(Vault.open(vault, "m").list_all()) == 1


def test_add_empty_label_is_rejected_before_unlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "add", "   "])
    assert "empty" in str(exc.value.code)


def test_edit_and_remove_match_label_case_insensitively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)                     # label "github"

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "edit", "GITHUB", "--username", "x"])
    assert Vault.open(vault, "m").list_all()[0].username == "x"

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "remove", "GitHub"])
    assert Vault.open(vault, "m").list_all() == []


def test_edit_rename_onto_existing_label_is_a_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "add", "gmail"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "edit", "gmail", "--new-label", "GitHub"])
    assert "already exists" in str(exc.value.code)


def test_import_csv_twice_keeps_labels_unique(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    csv = tmp_path / "SavedPws.csv"
    csv.write_text("one\ntwo\n", encoding="utf-8")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    other = tmp_path / "Other.csv"
    other.write_text("three\nfour\n", encoding="utf-8")
    for path in (csv, other):
        monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
        main(["--vault", str(vault), "import-csv", str(path)])

    labels = [e.label for e in Vault.open(vault, "m").list_all()]
    assert labels == ["imported-1", "imported-2", "imported-3", "imported-4"]


def test_import_csv_twice_adds_nothing_the_second_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    csv = tmp_path / "SavedPws.csv"
    csv.write_text("one\ntwo\none\n", encoding="utf-8")      # "one" twice in the file
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-csv", str(csv)])
    assert "Imported 2 password(s)." in capsys.readouterr().err

    before = vault.read_bytes()
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-csv", str(csv)])
    err = capsys.readouterr().err
    assert "Imported 0 password(s). Skipped 2 already in the vault." in err
    assert vault.read_bytes() == before                    # nothing to save: not rewritten
    assert len(Vault.open(vault, "m").list_all()) == 2


def test_import_csv_skips_passwords_stored_under_other_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    Vault.create(vault, "m")
    v = Vault.open(vault, "m")
    v.add(Entry(label="github", password="two"))
    v.save()
    csv = tmp_path / "SavedPws.csv"
    csv.write_text("one\ntwo\n", encoding="utf-8")

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-csv", str(csv)])
    passwords = sorted(e.password for e in Vault.open(vault, "m").list_all())
    assert passwords == ["one", "two"]


def test_import_csv_notes_name_the_file_not_its_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    folder = tmp_path / "private folder"
    folder.mkdir()
    csv = folder / "SavedPws.csv"
    csv.write_text("one\n", encoding="utf-8")
    Vault.create(vault, "m")

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-csv", str(csv)])
    (entry,) = Vault.open(vault, "m").list_all()
    assert entry.notes == "imported from SavedPws.csv"


# --- get: exact label by default, --search for part of it -------------------

def _vault_with(vault: Path, *labels: str) -> None:
    """A vault (master "m") with one entry per label; password = "pw-" + label."""
    v = Vault.create(vault, "m")
    for label in labels:
        v.add(Entry(label=label, password=f"pw-{label}"))
    v.save()


def test_get_shows_only_the_entry_with_that_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _vault_with(vault, "github", "github-work", "gitlab")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", "GitHub"])          # case doesn't matter
    out = capsys.readouterr().out
    assert "password: pw-github\n" in out
    assert "pw-github-work" not in out and "pw-gitlab" not in out


def test_get_with_part_of_a_label_names_matches_without_passwords(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _vault_with(vault, "github", "gitlab", "bank")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "get", "git"])
    message = str(exc.value.code)
    assert "no entry is labelled 'git'" in message
    assert "github, gitlab" in message and "--search" in message
    assert "pw-" not in message + capsys.readouterr().out   # no password shown


def test_get_suggestions_are_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _vault_with(vault, *(f"site{i:02}" for i in range(13)))
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "get", "site"])
    message = str(exc.value.code)
    assert "site09" in message and "site10" not in message
    assert "and 3 more" in message


def test_get_with_nothing_similar_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _vault_with(vault, "github")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "get", "bank"])
    assert str(exc.value.code) == "no entry is labelled 'bank'"


def test_get_search_shows_every_label_containing_the_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _vault_with(vault, "github", "gitlab", "bank")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", "--search", "GIT"])
    out = capsys.readouterr().out
    assert "pw-github" in out and "pw-gitlab" in out and "pw-bank" not in out

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "get", "--search", "zzz"])
    assert "no entries match 'zzz'" in str(exc.value.code)


def test_edit_with_same_value_is_a_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "edit", "github", "--username", "me"])
    assert "nothing to change" in str(exc.value.code)


# --- change-master ---------------------------------------------------------

STRONG = "four random words together"     # long enough not to trigger the warning


def test_change_master_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)                     # master "m"
    capsys.readouterr()

    # current, new, confirm new
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", STRONG, STRONG))
    main(["--vault", str(vault), "change-master"])
    _, err = capsys.readouterr()

    assert "Master password changed" in err
    assert "warning" not in err
    assert Vault.open(vault, STRONG).list_all()[0].label == "github"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    with pytest.raises(SystemExit):                          # old one is dead
        main(["--vault", str(vault), "list"])


def test_change_master_wrong_current_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("WRONG"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "change-master"])
    assert "wrong master password" in str(exc.value.code)
    Vault.open(vault, "m")                                   # unchanged


def test_change_master_mismatched_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", STRONG, STRONG + "x"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "change-master"])
    assert "don't match" in str(exc.value.code)
    Vault.open(vault, "m")                                   # unchanged


def test_change_master_same_password_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m", "m"))
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "change-master"])
    assert "same as the current" in str(exc.value.code)


def test_weak_master_password_warns_but_is_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)                     # "m" is weak...
    _, err = capsys.readouterr()
    assert "looks weak" in err                               # ...so init warned

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "hunter2", "hunter2"))
    main(["--vault", str(vault), "change-master"])
    _, err = capsys.readouterr()
    assert "looks weak" in err
    assert "Master password changed" in err
    Vault.open(vault, "hunter2")


# --- passphrases -------------------------------------------------------------

def _is_passphrase(pw: str, words: int, separator: str = "-") -> bool:
    """
    True if `pw` is exactly `words` wordlist words joined by `separator`.

    A plain split isn't enough: four EFF words contain a hyphen
    ("drop-down", "t-shirt", ...), so with the default "-" separator
    "t-shirt-cable" is 2 words, not 3. Try every way of regrouping the
    pieces instead.
    """
    known = {w.lower() for w in WORDS}
    parts = pw.lower().split(separator)

    def fits(start: int, remaining: int) -> bool:
        if start == len(parts):
            return remaining == 0
        return remaining > 0 and any(
            separator.join(parts[start:end]) in known and fits(end, remaining - 1)
            for end in range(start + 1, len(parts) + 1)
        )

    return fits(0, words)


@pytest.mark.parametrize("pw, words", [
    ("t-shirt-cable-yo-yo", 3),     # hyphenated words count once
    ("t-shirt-cable", 2),
    ("cable-cable", 3),
    ("cable-notaword", 2),
])
def test_is_passphrase_helper(pw: str, words: int):
    expected = pw in {"t-shirt-cable-yo-yo", "t-shirt-cable"}
    assert _is_passphrase(pw, words) is expected


def test_gen_passphrase_defaults(capsys: pytest.CaptureFixture):
    main(["gen", "--passphrase", "--show-strength"])
    out, err = capsys.readouterr()
    assert _is_passphrase(out.strip(), 6)
    assert "77.5 bits (strong)" in err


@pytest.mark.parametrize("argv, words, sep", [
    (["--words", "4"], 4, "-"),                       # --words implies --passphrase
    (["--separator", "."], 6, "."),                   # so does --separator
    (["--words", "5", "--separator", " "], 5, " "),
])
def test_gen_passphrase_options(argv, words, sep, capsys: pytest.CaptureFixture):
    main(["gen", *argv])
    assert _is_passphrase(capsys.readouterr().out.rstrip("\n"), words, sep)


def test_gen_capitalize(capsys: pytest.CaptureFixture):
    main(["gen", "--capitalize"])
    parts = capsys.readouterr().out.strip().split("-")
    assert len(parts) == 6
    assert all(p[0].isupper() for p in parts)


@pytest.mark.parametrize("argv", [
    ["--words", "3"],
    ["--words", "21"],
    ["--separator", "x"],
])
def test_gen_bad_passphrase_options_are_usage_errors(argv):
    with pytest.raises(SystemExit) as exc:
        main(["gen", *argv])
    assert exc.value.code == 2


@pytest.mark.parametrize("argv", [
    ["--words", "6", "--length", "20"],
    ["--passphrase", "--charset", "alpha"],
])
def test_gen_mixing_passphrase_and_character_options_fails(argv):
    with pytest.raises(SystemExit) as exc:
        main(["gen", *argv])
    assert "--length/--charset" in str(exc.value.code)


def test_add_with_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])
    capsys.readouterr()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "add", "wifi", "--words", "5", "--separator", " "])
    printed = capsys.readouterr().out.rstrip("\n")

    assert _is_passphrase(printed, 5, " ")
    assert Vault.open(vault, "m").list_all()[0].password == printed


def test_add_password_flag_with_generation_options_fails_before_unlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "add", "x", "--password", "--words", "6"])
    assert "don't apply" in str(exc.value.code)


def test_edit_generate_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _init_with_entry(vault, monkeypatch)
    capsys.readouterr()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "edit", "github", "--generate", "--passphrase"])
    printed = capsys.readouterr().out.strip()

    assert _is_passphrase(printed, 6)
    assert Vault.open(vault, "m").list_all()[0].password == printed


def test_edit_words_without_generate_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "edit", "github", "--words", "6"])
    assert "--generate" in str(exc.value.code)


def test_weak_master_warning_suggests_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(tmp_path / "v.json"), "init"])
    assert "pg gen --passphrase" in capsys.readouterr().err


def test_weak_master_warning_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    # "Password1!" passed silently before: four kinds of characters
    # looked "strong" by entropy alone.
    monkeypatch.setattr("getpass.getpass", _stub_getpass("Password1!", "Password1!"))
    main(["--vault", str(tmp_path / "v.json"), "init"])
    err = capsys.readouterr().err
    assert "looks weak: it's a common password with small changes" in err
    assert (tmp_path / "v.json").exists()                   # warned, not refused


# --- automatic KDF upgrade -------------------------------------------------------

def _legacy_vault(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A PBKDF2 vault with one entry, as older versions created them."""
    current = storage.KDF_FOR_NEW_VAULTS
    monkeypatch.setattr(
        storage, "KDF_FOR_NEW_VAULTS", storage.KdfParams(storage.PBKDF2_SHA256, 1_000),
    )
    v = Vault.create(path, "m")
    v.add(Entry(label="github", password="secret"))
    v.save()
    monkeypatch.setattr(storage, "KDF_FOR_NEW_VAULTS", current)


def test_unlocking_legacy_vault_upgrades_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _legacy_vault(vault, monkeypatch)

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "list"])
    out, err = capsys.readouterr()
    assert "Upgraded vault key derivation: pbkdf2-sha256 -> argon2id." in err
    assert "github" in out                                   # command still ran
    assert json.loads(vault.read_text())["kdf"] == "argon2id"

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "list"])
    assert "Upgraded" not in capsys.readouterr().err         # only the first time


def test_vault_from_before_normalization_is_rekeyed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    decomposed = "contraseña"                      # "ñ" as "n" + combining tilde
    monkeypatch.setattr(storage, "normalize_master_password", lambda p: p)
    v = Vault.create(vault, decomposed)                   # as older versions did
    v.add(Entry(label="github", password="secret"))
    v.save()
    monkeypatch.undo()

    monkeypatch.setattr("getpass.getpass", _stub_getpass(decomposed))
    main(["--vault", str(vault), "list"])
    out, err = capsys.readouterr()
    assert "accented letters" in err
    assert "Upgraded vault key derivation" not in err      # same KDF as before
    assert "github" in out

    monkeypatch.setattr("getpass.getpass", _stub_getpass("contraseña"))
    main(["--vault", str(vault), "list"])
    assert "accented" not in capsys.readouterr().err      # only the first time


def test_failed_upgrade_warns_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    _legacy_vault(vault, monkeypatch)

    def fail(_self: Vault, _pw: str) -> None:
        raise OSError("disk full")
    monkeypatch.setattr(Vault, "upgrade_kdf", fail)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "get", "github"])
    out, err = capsys.readouterr()

    assert "could not upgrade" in err
    assert "password: secret" in out
    assert json.loads(vault.read_text())["kdf"] == "pbkdf2-sha256"


# --- import-browser --------------------------------------------------------

BRAVE_CSV = (
    "name,url,username,password,note\n"
    "github.com,https://github.com/login,me,gh-secret,\n"
    "github.com,https://github.com/login,work,gh-work,\n"
)


def _vault_with_master(vault: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "m"))
    main(["--vault", str(vault), "init"])


def test_import_browser_adds_entries_and_warns_to_delete_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault, csv = tmp_path / "v.json", tmp_path / "Brave Passwords.csv"
    csv.write_text(BRAVE_CSV, encoding="utf-8")
    _vault_with_master(vault, monkeypatch)

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-browser", str(csv)])
    _, err = capsys.readouterr()
    assert "Imported 2 password(s)." in err
    assert "Now delete" in err and "plain text" in err

    entries = Vault.open(vault, "m").list_all()
    assert [(e.label, e.username, e.password) for e in entries] == [
        ("github.com", "me", "gh-secret"),
        ("github.com-2", "work", "gh-work"),
    ]


def test_import_browser_twice_skips_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault, csv = tmp_path / "v.json", tmp_path / "export.csv"
    csv.write_text(BRAVE_CSV, encoding="utf-8")
    _vault_with_master(vault, monkeypatch)
    for _ in range(2):
        monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
        main(["--vault", str(vault), "import-browser", str(csv)])

    _, err = capsys.readouterr()
    assert "Imported 0 password(s)." in err
    assert "Skipped 2 already in the vault." in err
    assert "different password" not in err
    assert len(Vault.open(vault, "m").list_all()) == 2


def test_import_browser_lists_changed_passwords(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault, csv = tmp_path / "v.json", tmp_path / "export.csv"
    _vault_with_master(vault, monkeypatch)
    csv.write_text(BRAVE_CSV, encoding="utf-8")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-browser", str(csv)])
    capsys.readouterr()

    # A later export: the personal GitHub password was changed since.
    csv.write_text(BRAVE_CSV.replace("gh-secret", "gh-new"), encoding="utf-8")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-browser", str(csv)])
    _, err = capsys.readouterr()

    assert "Imported 1 password(s)." in err
    assert "Skipped 1 already in the vault." in err
    assert "1 account(s) were already saved with a different password" in err
    assert "github.com-3 and github.com (user: me)" in err
    assert "Now delete" in err
    passwords = {e.label: e.password for e in Vault.open(vault, "m").list_all()}
    assert passwords == {"github.com": "gh-secret", "github.com-2": "gh-work",
                         "github.com-3": "gh-new"}


@pytest.mark.parametrize(("content", "message"), [
    ("just-a-password\n", "not a browser password export"),
    ("name,url,username,password\n", "no passwords found"),
])
def test_import_browser_rejects_bad_file_before_unlocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, message: str
):
    vault, csv = tmp_path / "v.json", tmp_path / "export.csv"
    csv.write_text(content, encoding="utf-8")
    _vault_with_master(vault, monkeypatch)

    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(vault), "import-browser", str(csv)])
    assert message in str(exc.value.code)


def test_import_browser_missing_file_is_a_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "import-browser",
              str(tmp_path / "nope.csv")])
    assert "cannot read" in str(exc.value.code)


def test_import_browser_accepts_byte_order_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault, csv = tmp_path / "v.json", tmp_path / "export.csv"
    csv.write_text(BRAVE_CSV, encoding="utf-8-sig")
    _vault_with_master(vault, monkeypatch)

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "import-browser", str(csv)])
    assert len(Vault.open(vault, "m").list_all()) == 2


# --- export-keepass --------------------------------------------------------

def test_export_keepass_writes_a_file_keepass_can_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    from pykeepass import PyKeePass

    vault, kdbx = tmp_path / "v.json", tmp_path / "out.kdbx"
    _vault_with_master(vault, monkeypatch)
    v = Vault.open(vault, "m")
    v.add(Entry(label="github", username="me", password="gh-secret"))
    v.save()

    # master password, then the KeePass file password twice
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "kp-pass", "kp-pass"))
    main(["--vault", str(vault), "export-keepass", str(kdbx)])
    assert "Exported 1 password(s)" in capsys.readouterr().err

    [entry] = PyKeePass(str(kdbx), password="kp-pass").entries
    assert (entry.title, entry.username, entry.password) == ("github", "me", "gh-secret")


def test_export_keepass_refuses_to_overwrite_before_unlocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    kdbx = tmp_path / "out.kdbx"
    kdbx.write_bytes(b"someone's existing database")
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit) as exc:
        main(["--vault", str(tmp_path / "v.json"), "export-keepass", str(kdbx)])
    assert "already exists" in str(exc.value.code)
    assert kdbx.read_bytes() == b"someone's existing database"


def test_export_keepass_force_overwrites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from pykeepass import PyKeePass

    vault, kdbx = tmp_path / "v.json", tmp_path / "out.kdbx"
    kdbx.write_bytes(b"old")
    _vault_with_master(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "kp", "kp"))
    main(["--vault", str(vault), "export-keepass", str(kdbx), "--force"])
    assert PyKeePass(str(kdbx), password="kp").entries == []


def test_export_keepass_mismatched_passwords_write_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault, kdbx = tmp_path / "v.json", tmp_path / "out.kdbx"
    _vault_with_master(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "one", "two"))
    with pytest.raises(SystemExit, match="don't match"):
        main(["--vault", str(vault), "export-keepass", str(kdbx)])
    assert not kdbx.exists()


def test_export_keepass_warns_about_weak_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault, kdbx = tmp_path / "v.json", tmp_path / "out.kdbx"
    _vault_with_master(vault, monkeypatch)
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "abc", "abc"))
    main(["--vault", str(vault), "export-keepass", str(kdbx)])
    assert "looks weak" in capsys.readouterr().err
    assert kdbx.exists()


# --- list order -------------------------------------------------------------

def _vault_to_sort(vault: Path) -> None:
    v = Vault.create(vault, "m")
    v.add(Entry(label="netflix", username="me", password="12345678",
                created_at="2025-03-01T10:00:00+00:00"))
    v.add(Entry(label="Amazon", username="zoe", password="123456",
                created_at="2024-01-01T10:00:00+00:00"))
    v.add(Entry(label="banco", username="ana", password="1234567890",
                created_at="2026-07-01T10:00:00+00:00"))
    v.save()


def _listed(vault: Path, monkeypatch: pytest.MonkeyPatch,
            capsys: pytest.CaptureFixture, *options: str) -> list[str]:
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "list", *options])
    out, _ = capsys.readouterr()
    return [line.split("\t")[0] for line in out.splitlines()]


@pytest.mark.parametrize(("options", "expected"), [
    ((), ["Amazon", "banco", "netflix"]),                     # A to Z by default
    (("--sort", "username"), ["banco", "netflix", "Amazon"]),  # ana, me, zoe
    (("--sort", "created"), ["Amazon", "netflix", "banco"]),   # oldest first
    (("--sort", "length"), ["Amazon", "netflix", "banco"]),
    (("--reverse",), ["netflix", "banco", "Amazon"]),
    (("--sort", "created", "--reverse"), ["banco", "netflix", "Amazon"]),  # newest first
])
def test_list_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    options: tuple[str, ...], expected: list[str],
):
    vault = tmp_path / "v.json"
    _vault_to_sort(vault)
    assert _listed(vault, monkeypatch, capsys, *options) == expected


def test_list_shows_and_sorts_by_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
):
    vault = tmp_path / "v.json"
    v = Vault.create(vault, "m")
    v.add(Entry(label="Work mail", password="p", notes="URL: https://mail.google.com/"))
    v.add(Entry(label="wifi", password="p"))
    v.add(Entry(label="Amazon", password="p", notes="URL: https://www.amazon.com/x"))
    v.save()

    monkeypatch.setattr("getpass.getpass", _stub_getpass("m"))
    main(["--vault", str(vault), "list", "--sort", "site"])
    out, _ = capsys.readouterr()
    rows = [line.split("\t") for line in out.splitlines()]
    assert [(r[0], r[-1]) for r in rows] == [
        ("Amazon", "amazon.com"), ("Work mail", "google.com"), ("wifi", ""),
    ]


def test_list_rejects_unknown_sort(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("getpass.getpass", _must_not_prompt)
    with pytest.raises(SystemExit):
        main(["--vault", str(tmp_path / "v.json"), "list", "--sort", "password"])


# --- another program changed the vault while the command ran -----------------

def test_edit_refuses_to_overwrite_a_change_made_meanwhile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    vault = tmp_path / "v.json"
    v = Vault.create(vault, "m")
    v.add(Entry(label="github", password="old"))
    v.save()

    # Someone else (e.g. the GUI) saves while `pg edit` waits for the
    # typed password: simulate it from inside the second prompt.
    answers = iter(["m", "new-pw"])

    def fake_getpass(prompt: str = "") -> str:
        if prompt == "Confirm: ":
            other = Vault.open(vault, "m")
            other.add(Entry(label="from-gui", password="x"))
            other.save()
            return "new-pw"
        return next(answers)
    monkeypatch.setattr("getpass.getpass", fake_getpass)

    with pytest.raises(SystemExit, match="changed by another program"):
        main(["--vault", str(vault), "edit", "github", "--password"])

    on_disk = {e.label: e.password for e in Vault.open(vault, "m").list_all()}
    assert on_disk == {"github": "old", "from-gui": "x"}


# --- backup ------------------------------------------------------------------

def _must_not_ask(_prompt: str = "") -> str:
    raise AssertionError("pg backup copies the encrypted file: no password needed")


def test_backup_to_a_folder_needs_no_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    v = Vault.create(vault, "m")
    v.add(Entry(label="github", password="pw"))
    v.save()
    usb = tmp_path / "usb"
    usb.mkdir()

    monkeypatch.setattr("getpass.getpass", _must_not_ask)
    main(["--vault", str(vault), "backup", str(usb)])
    (copy,) = usb.iterdir()
    assert copy.name.startswith("v-backup-")
    assert [e.label for e in Vault.open(copy, "m").list_all()] == ["github"]
    assert "current master password" in capsys.readouterr().err


def test_backup_wont_overwrite_without_force(tmp_path: Path):
    vault = tmp_path / "v.json"
    Vault.create(vault, "m")
    target = tmp_path / "copy.json"
    target.write_text("older backup")
    with pytest.raises(SystemExit, match="--force"):
        main(["--vault", str(vault), "backup", str(target)])
    assert target.read_text() == "older backup"

    main(["--vault", str(vault), "backup", str(target), "--force"])
    assert target.read_bytes() == vault.read_bytes()


def test_backup_of_a_missing_vault_is_a_clean_error(tmp_path: Path):
    with pytest.raises(SystemExit, match="can't be backed up"):
        main(["--vault", str(tmp_path / "nope.json"), "backup", str(tmp_path)])


def test_backup_with_no_destination_lists_the_automatic_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    Vault.create(vault, "m")
    main(["--vault", str(vault), "backup"])
    assert "No automatic backups yet" in capsys.readouterr().err

    v = Vault.open(vault, "m")
    v.add(Entry(label="github", password="pw"))
    v.save()                                     # first save today: keeps one
    main(["--vault", str(vault), "backup"])
    out, err = capsys.readouterr()
    assert out.count("v-20") == 1                # v-YYYY-MM-DD.json
    assert "copy it over the vault file" in err


def test_change_master_explains_what_happened_to_the_backups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    vault = tmp_path / "v.json"
    Vault.create(vault, "m")
    monkeypatch.setattr("getpass.getpass", _stub_getpass("m", "new-m-pass", "new-m-pass"))
    main(["--vault", str(vault), "change-master"])
    err = capsys.readouterr().err
    assert "automatic backups were replaced" in err
    assert "`pg backup`" in err                  # copies made by hand: your job
