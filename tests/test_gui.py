"""
Tests for the main window's password suggestion (pwgen.gui.App).

These build the real window with a real Tk root, so they need a display.
Where there's none (e.g. the Linux CI runner) they're skipped; the Windows
CI runner has one and runs them.
"""

import tkinter as tk
from collections.abc import Iterator
from pathlib import Path

import pytest

from pwgen import gui
from pwgen.storage import Vault


@pytest.fixture(scope="module")
def tk_root() -> Iterator[tk.Tk]:
    # One Tk root for the whole file: creating and destroying a root per
    # test made later roots fail now and then on Windows ("Can't find a
    # usable tk.tcl").
    try:
        r = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"no display for Tk: {e}")
    r.withdraw()
    yield r
    r.destroy()


@pytest.fixture
def root(tk_root: tk.Tk) -> Iterator[tk.Tk]:
    """The shared root, emptied after each test (widgets, timers, bindings)."""
    yield tk_root
    for child in tk_root.winfo_children():
        child.destroy()
    for timer in tk_root.tk.splitlist(tk_root.tk.call("after", "info")):
        tk_root.after_cancel(timer)
    for event in ("<KeyPress>", "<ButtonPress>", "<Motion>"):
        tk_root.unbind_all(event)
    tk_root.withdraw()


@pytest.fixture(autouse=True)
def dialogs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """
    Record message boxes instead of showing them.

    A real one would wait for a click that never comes and hang the test
    run; recorded, a test can check which ones appeared.
    """
    shown: list[str] = []
    for name in ("showerror", "showwarning", "showinfo"):
        monkeypatch.setattr(gui.messagebox, name, lambda title, *_a, **_k: shown.append(title))
    return shown


@pytest.fixture
def app(root: tk.Tk, tmp_path: Path) -> gui.App:
    path = tmp_path / "vault.json"
    return gui.App(root, Vault.create(path, "master-pw"), path)


def _save(app: gui.App, label: str) -> None:
    app.label_var.set(label)
    app._on_save_entry()


def test_window_opens_with_a_suggestion(app: gui.App):
    pw = app.password_var.get()
    assert len(pw) == 20                        # the default length
    assert "bits" in app.strength_var.get()


def test_each_save_gets_a_new_password(app: gui.App, dialogs: list[str]):
    first = app.password_var.get()
    _save(app, "netflix")
    second = app.password_var.get()
    _save(app, "spotify")

    saved = {e.label: e.password for e in app.vault.list_all()}
    assert saved == {"netflix": first, "spotify": second}
    assert first != second                      # never reused by accident
    assert app.password_var.get() not in (first, second)
    assert "Saved spotify" in app.status_var.get()
    assert dialogs == []


def test_typed_password_is_saved_as_typed(app: gui.App):
    app.password_var.set("my own password")
    _save(app, "bank")
    assert app.vault.list_all()[0].password == "my own password"
    assert app.password_var.get() != "my own password"


def test_failed_save_keeps_the_password(app: gui.App, dialogs: list[str]):
    _save(app, "netflix")
    pw = app.password_var.get()
    _save(app, "NETFLIX")                       # duplicate label: refused
    assert dialogs == ["Label already used"]
    assert app.password_var.get() == pw         # kept, so nothing is lost


def test_switching_type_suggests_that_type(app: gui.App):
    app.mode_var.set("passphrase")
    app._on_mode_change()
    assert len(app.password_var.get().split("-")) >= gui.DEFAULT_WORDS
    app.mode_var.set("characters")
    app._on_mode_change()
    assert len(app.password_var.get()) == 20


def test_invalid_settings_empty_the_box_quietly(app: gui.App, dialogs: list[str]):
    app.length_var.set(2)                       # below the minimum
    app._suggest_password()                     # no error dialog
    assert app.password_var.get() == ""
    assert app.strength_var.get() == "(generate a password)"
    assert dialogs == []


def test_import_lists_accounts_with_a_changed_password(
    app: gui.App, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    header = "name,url,username,password,note\n"
    old, new = tmp_path / "old.csv", tmp_path / "new.csv"
    old.write_text(header + "netflix.com,https://netflix.com/,me,n1,\n", encoding="utf-8")
    new.write_text(header + "netflix.com,https://netflix.com/,me,n2,\n", encoding="utf-8")

    asked: list[str] = []
    warned: list[str] = []
    monkeypatch.setattr(gui.messagebox, "askyesno",
                        lambda _title, msg: asked.append(msg) or True)
    monkeypatch.setattr(gui.messagebox, "showwarning",
                        lambda _title, msg: warned.append(msg))
    for path in (old, new):
        monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda p=path, **_k: str(p))
        app._on_import()

    assert "different password" not in asked[0]
    assert "1 have a different password" in asked[1]
    assert "different password" not in warned[0]
    assert "netflix.com-2 and netflix.com (user: me)" in warned[1]
    assert {e.label: e.password for e in app.vault.list_all()} == {
        "netflix.com": "n1", "netflix.com-2": "n2",
    }


def _shown(app: gui.App) -> list[str]:
    """Labels in the list, top to bottom."""
    return [app.tree.set(row, "label") for row in app.tree.get_children()]


def _headings(app: gui.App) -> list[str]:
    return [app.tree.heading(c, "text") for c in app.tree["columns"]]


def test_list_is_sorted_by_label_and_headings_toggle(app: gui.App):
    for label in ("netflix", "Amazon", "banco"):
        _save(app, label)
    assert _shown(app) == ["Amazon", "banco", "netflix"]       # A to Z, ignoring case
    assert _headings(app) == ["Label ▲", "Username", "Length", "Created"]

    app._on_sort("label")                                     # same column: reverse
    assert _shown(app) == ["netflix", "banco", "Amazon"]
    assert _headings(app)[0] == "Label ▼"

    app._on_sort("created")                                   # new column: ascending
    assert _shown(app) == ["netflix", "Amazon", "banco"]      # in the order saved
    assert _headings(app) == ["Label", "Username", "Length", "Created ▲"]


def test_sort_is_kept_while_searching_and_after_saving(app: gui.App):
    for label in ("b-mail", "a-mail", "c-other"):
        _save(app, label)
    app._on_sort("label")                                     # Z to A
    app.search_var.set("mail")
    assert _shown(app) == ["b-mail", "a-mail"]
    app.search_var.set("")
    _save(app, "d-new")
    assert _shown(app) == ["d-new", "c-other", "b-mail", "a-mail"]


def test_sorted_rows_still_open_the_right_entry(app: gui.App):
    # Rows are tied to the entry's position in the vault, not on screen.
    for label in ("zeta", "alpha"):
        _save(app, label)
    top = app.tree.get_children()[0]
    app.tree.selection_set(top)
    selected = app._selected_entry()
    assert selected is not None and selected.label == "alpha"


def test_unlocking_brings_a_fresh_suggestion(
    app: gui.App, monkeypatch: pytest.MonkeyPatch
):
    before = app.password_var.get()
    vault = app.vault
    monkeypatch.setattr(gui, "_ask_and_open", lambda *_args: vault)
    app.lock()
    assert not app.locked
    assert app.password_var.get() not in ("", before)
