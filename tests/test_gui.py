"""
Tests for the main window's password suggestion (pwgen.gui.App).

These build the real window with a real Tk root, so they need a display.
Where there's none (e.g. the Linux CI runner) they're skipped; the Windows
CI runner has one and runs them.
"""

import tkinter as tk
from collections.abc import Iterator
from pathlib import Path
from tkinter import ttk

import pytest

from pwgen import gui, storage
from pwgen.importers import parse_browser_csv
from pwgen.storage import Entry, Vault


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
    assert _headings(app) == ["Label ▲", "Site", "Username", "Length", "Created"]

    app._on_sort("label")                                     # same column: reverse
    assert _shown(app) == ["netflix", "banco", "Amazon"]
    assert _headings(app)[0] == "Label ▼"

    app._on_sort("created")                                   # new column: ascending
    assert _shown(app) == ["netflix", "Amazon", "banco"]      # in the order saved
    assert _headings(app) == ["Label", "Site", "Username", "Length", "Created ▲"]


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


def test_site_column_shows_the_site_and_sorts_by_it(app: gui.App):
    for label, notes in [("Work mail", "URL: https://mail.google.com/u/0"),
                         ("wifi", "router"),
                         ("Amazon", "URL: https://www.amazon.com/ap/signin")]:
        app.vault.add(Entry(label=label, password="p", notes=notes))
    app._refresh_entries()
    sites = {app.tree.set(r, "label"): app.tree.set(r, "site")
             for r in app.tree.get_children()}
    assert sites == {"Work mail": "google.com", "wifi": "", "Amazon": "amazon.com"}

    app._on_sort("site")
    assert _shown(app) == ["Amazon", "Work mail", "wifi"]     # no site: last


def test_created_column_is_short_and_local():
    assert gui._short_date("not a date") == "not a date"
    shown = gui._short_date("2026-01-02T03:04:05.123456+00:00")
    assert len(shown) == len("2026-01-02 03:04")
    assert shown.startswith("2026-01-0")      # local time: may be the 1st or 2nd


# --- copy buttons ---------------------------------------------------------------

class FakeClipboard:
    """
    An in-memory clipboard standing in for both the Windows one
    (pwgen.clipboard) and Tk's, so these tests never touch the real
    clipboard: they can't wipe what the user copied, and what the user
    copies meanwhile can't break them. pwgen.clipboard itself is tested
    on the real one in test_clipboard.py.
    """

    def __init__(self) -> None:
        self.text: str | None = None
        self.private = False        # copied with the Win+V opt-out
        self.windows = True         # False: pwgen.clipboard isn't available
        self.busy = False           # True: another app holds the Windows clipboard

    # pwgen.clipboard
    def available(self) -> bool:
        return self.windows

    def copy_private(self, text: str) -> bool:
        if not self.windows or self.busy:
            return False
        self.text, self.private = text, True
        return True

    def clear(self) -> bool:
        if not self.windows:
            return False
        self.text, self.private = None, False
        return True

    def read_text(self) -> str | None:
        return self.text if self.windows else None

    # Tk (tk.Misc methods, so `self` is the widget)
    def tk_clear(self, _widget: tk.Misc, **_kw: object) -> None:
        self.text, self.private = None, False

    def tk_append(self, _widget: tk.Misc, text: str, **_kw: object) -> None:
        self.text = (self.text or "") + text

    def tk_get(self, _widget: tk.Misc, **_kw: object) -> str:
        if self.text is None:
            raise tk.TclError("CLIPBOARD selection doesn't exist")
        return self.text


@pytest.fixture(autouse=True)
def fake_clipboard(monkeypatch: pytest.MonkeyPatch) -> FakeClipboard:
    fake = FakeClipboard()
    for name in ("available", "copy_private", "clear", "read_text"):
        monkeypatch.setattr(gui.clipboard, name, getattr(fake, name))
    monkeypatch.setattr(tk.Misc, "clipboard_clear",
                        lambda w, **kw: fake.tk_clear(w, **kw))
    monkeypatch.setattr(tk.Misc, "clipboard_append",
                        lambda w, text, **kw: fake.tk_append(w, text, **kw))
    monkeypatch.setattr(tk.Misc, "clipboard_get",
                        lambda w, **kw: fake.tk_get(w, **kw))
    return fake


def _buttons(win: tk.Misc, text: str) -> list[ttk.Button]:
    """Every button with this text in a window, top to bottom."""
    found = []
    for child in win.winfo_children():
        if isinstance(child, ttk.Button) and child.cget("text") == text:
            found.append(child)
        found += _buttons(child, text)
    return found


def test_show_password_window_copies_username_and_password(
    app: gui.App, fake_clipboard: FakeClipboard,
):
    app.vault.add(Entry(label="github", username="me@mail.com", password="gh-pw"))
    dialog = gui.RevealDialog(app, app.vault.list_all()[0])
    copy_user, copy_password = _buttons(dialog.win, "Copy")

    copy_user.invoke()
    assert fake_clipboard.text == "me@mail.com"
    assert not fake_clipboard.private                   # a username isn't secret
    assert app.status_var.get() == "Username copied."

    copy_password.invoke()
    assert fake_clipboard.text == "gh-pw"
    assert fake_clipboard.private                       # kept out of Win+V
    assert "clears in" in app.status_var.get()
    assert app._clipboard_timer is not None             # will be wiped


def test_edit_window_copies_what_is_in_the_boxes(
    app: gui.App, fake_clipboard: FakeClipboard,
):
    app.vault.add(Entry(label="github", username="me", password="old"))
    dialog = gui.EditDialog(app, 0, app.vault.list_all()[0])
    dialog.username_var.set("new-me")
    dialog.password_var.set("new-pw")
    copy_user, copy_password = _buttons(dialog.win, "Copy")

    copy_user.invoke()
    assert fake_clipboard.text == "new-me"
    copy_password.invoke()
    assert fake_clipboard.text == "new-pw"
    dialog.win.destroy()


def test_password_is_wiped_after_the_delay(app: gui.App, fake_clipboard: FakeClipboard):
    app.copy_password("secret")
    app._clear_clipboard()                   # the 30 s timer firing
    assert fake_clipboard.text is None
    assert app.status_var.get() == "Clipboard cleared."


def test_username_copied_after_a_password_is_not_wiped(
    app: gui.App, fake_clipboard: FakeClipboard,
):
    app.copy_password("secret")
    app.copy_username("me")
    app._clear_clipboard()
    assert fake_clipboard.text == "me"


def test_something_copied_elsewhere_is_not_wiped(
    app: gui.App, fake_clipboard: FakeClipboard,
):
    app.copy_password("secret")
    fake_clipboard.text = "copied in another app"
    app._clear_clipboard()
    assert fake_clipboard.text == "copied in another app"


def test_without_the_windows_api_tk_is_used(app: gui.App, fake_clipboard: FakeClipboard):
    fake_clipboard.windows = False           # e.g. Linux or macOS
    app.copy_password("secret")
    assert (fake_clipboard.text, fake_clipboard.private) == ("secret", False)
    app._clear_clipboard()
    assert fake_clipboard.text is None


def test_busy_windows_clipboard_is_not_bypassed(
    app: gui.App, fake_clipboard: FakeClipboard, monkeypatch: pytest.MonkeyPatch,
):
    # A plain Tk copy would land in the Win+V history: say so, copy nothing.
    warnings: list[str] = []
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda title, msg: warnings.append(title))
    fake_clipboard.text = "what was there"
    fake_clipboard.busy = True
    app.copy_password("secret")
    assert warnings == ["Not copied"]
    assert fake_clipboard.text == "what was there"
    assert app._clipboard_timer is None              # nothing of ours to wipe
    assert "clears in" not in app.status_var.get()


def test_a_busy_clipboard_keeps_the_earlier_countdown(
    app: gui.App, fake_clipboard: FakeClipboard, monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a: None)
    app.copy_password("first")
    fake_clipboard.busy = True
    app.copy_password("second")
    fake_clipboard.busy = False
    app._clear_clipboard()                           # the first copy's timer
    assert fake_clipboard.text is None


def test_copying_an_empty_username_says_so(app: gui.App, fake_clipboard: FakeClipboard):
    app.copy_username("")
    assert app.status_var.get() == "No username to copy."
    assert fake_clipboard.text is None


def test_unlocking_brings_a_fresh_suggestion(
    app: gui.App, monkeypatch: pytest.MonkeyPatch
):
    before = app.password_var.get()
    vault = app.vault
    monkeypatch.setattr(gui, "_ask_and_open", lambda *_args: vault)
    app.lock()
    assert not app.locked
    assert app.password_var.get() not in ("", before)


# --- saving when another program changed the vault (e.g. `pg` in a terminal) ---

def _change_elsewhere(app: gui.App, label: str = "from-cli") -> None:
    """Add an entry the way a second program would: its own Vault object."""
    other = Vault.open(app.vault_path, "master-pw")
    other.add(Entry(label=label, password="x"))
    other.save()


def _on_disk(app: gui.App, master: str = "master-pw") -> list[str]:
    return sorted(e.label for e in Vault.open(app.vault_path, master).list_all())


def test_save_after_a_change_elsewhere_reloads_and_keeps_the_form(
    app: gui.App, dialogs: list[str],
):
    _change_elsewhere(app)
    pw = app.password_var.get()
    _save(app, "from-gui")

    assert dialogs == ["Vault changed elsewhere"]
    assert _shown(app) == ["from-cli"]          # the other program's entry, loaded
    assert app.label_var.get() == "from-gui"    # the form is kept...
    assert app.password_var.get() == pw         # ...password included
    app._on_save_entry()                        # so Save simply works now
    assert _on_disk(app) == ["from-cli", "from-gui"]


def test_save_after_master_changed_elsewhere_asks_to_unlock(
    app: gui.App, dialogs: list[str], monkeypatch: pytest.MonkeyPatch,
):
    Vault.open(app.vault_path, "master-pw").change_master_password("new-master")
    monkeypatch.setattr(
        gui, "_ask_and_open", lambda *_a: Vault.open(app.vault_path, "new-master"),
    )
    pw = app.password_var.get()
    _save(app, "netflix")

    assert dialogs == ["Master password changed"]
    assert not app.locked                       # unlocked again with the new one
    assert app.password_var.get() == pw         # kept across the lock
    app._on_save_entry()
    assert _on_disk(app, "new-master") == ["netflix"]


def test_disk_error_on_save_is_shown_and_nothing_changes(
    app: gui.App, dialogs: list[str], monkeypatch: pytest.MonkeyPatch,
):
    def boom(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(storage.os, "replace", boom)
    _save(app, "netflix")

    assert dialogs == ["Could not save"]
    assert app.vault.list_all() == []           # memory agrees with the file
    assert app.label_var.get() == "netflix"     # nothing typed is lost


def test_remove_after_a_change_elsewhere_removes_nothing(
    app: gui.App, dialogs: list[str], monkeypatch: pytest.MonkeyPatch,
):
    _save(app, "a")
    _change_elsewhere(app, "b")
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    app.tree.selection_set("0")
    app._on_remove()

    assert dialogs == ["Vault changed elsewhere"]
    assert sorted(_shown(app)) == ["a", "b"]
    assert _on_disk(app) == ["a", "b"]


def test_edit_after_a_change_elsewhere_closes_the_dialog(
    app: gui.App, dialogs: list[str],
):
    _save(app, "a")
    _change_elsewhere(app, "b")
    dialog = gui.EditDialog(app, 0, app.vault.list_all()[0])
    dialog.password_var.set("new-pw")
    dialog._on_save()

    assert not dialog.win.winfo_exists()        # its row number may be stale now
    assert dialogs == ["Vault changed elsewhere"]
    assert all(e.password != "new-pw" for e in Vault.open(app.vault_path, "master-pw")
               .list_all())


# --- weak master passwords ----------------------------------------------------------

def _answers(monkeypatch: pytest.MonkeyPatch, *typed: str | None) -> None:
    """Make simpledialog.askstring return these, in order (None = Cancel)."""
    queue = list(typed)
    monkeypatch.setattr(gui.simpledialog, "askstring", lambda *_a, **_k: queue.pop(0))


def test_new_vault_warns_about_a_weak_master_and_asks_again(
    root: tk.Tk, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    questions: list[str] = []

    def askyesno(title: str, message: str, **_k: object) -> bool:
        questions.append(message)
        return title == "Create vault"          # yes to create, no to the weak one
    monkeypatch.setattr(gui.messagebox, "askyesno", askyesno)
    strong = "cradle-unwound-geology-stoic-reptile-clammy"
    _answers(monkeypatch, "Password1!", "Password1!", strong, strong)

    path = tmp_path / "vault.json"
    vault = gui._unlock_or_create(root, path)

    assert "common password with small changes" in questions[1]
    assert vault.check_master_password(strong)  # the second, strong one was used


def test_new_vault_keeps_a_weak_master_if_the_user_insists(
    root: tk.Tk, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    _answers(monkeypatch, "Password1!", "Password1!")
    vault = gui._unlock_or_create(root, tmp_path / "vault.json")
    assert vault.check_master_password("Password1!")


def test_new_vault_mismatch_asks_again_instead_of_quitting(
    root: tk.Tk, tmp_path: Path, dialogs: list[str], monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    strong = "four random words together"
    _answers(monkeypatch, strong, "typo", strong, strong)
    vault = gui._unlock_or_create(root, tmp_path / "vault.json")
    assert dialogs == ["Mismatch"]
    assert vault.check_master_password(strong)


def test_new_vault_cancel_quits(
    root: tk.Tk, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    _answers(monkeypatch, None)
    with pytest.raises(SystemExit):
        gui._unlock_or_create(root, tmp_path / "vault.json")
    assert not (tmp_path / "vault.json").exists()


def test_change_master_says_why_the_new_one_is_weak(
    app: gui.App, monkeypatch: pytest.MonkeyPatch,
):
    questions: list[str] = []
    monkeypatch.setattr(gui.messagebox, "askyesno",
                        lambda _t, message, **_k: questions.append(message) or False)
    _answers(monkeypatch, "master-pw", "Qwertyuiopasdf", "Qwertyuiopasdf")
    app._on_change_master()

    assert "keyboard or alphabet sequence" in questions[0]
    assert app.vault.check_master_password("master-pw")    # "No": nothing changed


# --- plaintext export -----------------------------------------------------------

def test_export_writes_a_csv_that_reads_back(
    app: gui.App, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    with app.vault.changes():
        app.vault.add(Entry(label="github.com", username="me", password="p,w",
                            notes="URL: https://github.com/\nwork account\nsince 2020"))
    out = tmp_path / "export.csv"
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_k: str(out))
    app._on_export()

    text = out.read_bytes().decode("utf-8")
    assert "\r" not in text                     # newline="": no doubled \r on Windows
    assert len(text.splitlines()) == 3          # header + one entry, its note quoted
    logins = parse_browser_csv(text)
    assert [(x.name, x.url, x.password, x.note) for x in logins] == [
        ("github.com", "https://github.com/", "p,w", "work account\nsince 2020"),
    ]


def test_export_to_an_unwritable_path_says_so(
    app: gui.App, dialogs: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *_a, **_k: True)
    # A folder, not a file: open() fails.
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_k: str(tmp_path))
    app._on_export()
    assert dialogs == ["Export failed"]


# --- backups ----------------------------------------------------------------------

def test_back_up_to_writes_a_copy_that_opens(
    app: gui.App, dialogs: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    with app.vault.changes():
        app.vault.add(Entry(label="github", password="pw"))
    out = tmp_path / "usb" / "my-backup.json"
    out.parent.mkdir()
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_k: str(out))
    app._on_backup()

    assert dialogs == ["Backed up"]
    assert [e.label for e in Vault.open(out, "master-pw").list_all()] == ["github"]


def test_back_up_cancelled_does_nothing(
    app: gui.App, dialogs: list[str], monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **_k: "")
    app._on_backup()
    assert dialogs == []


def test_back_up_to_an_unwritable_path_says_so(
    app: gui.App, dialogs: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    # A folder that isn't there: the copy can't be written.
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename",
                        lambda **_k: str(tmp_path / "missing" / "b.json"))
    app._on_backup()
    assert dialogs == ["Backup failed"]


def test_automatic_backups_window_lists_them(
    app: gui.App, monkeypatch: pytest.MonkeyPatch,
):
    messages: list[str] = []
    monkeypatch.setattr(gui.messagebox, "showinfo",
                        lambda _t, message, **_k: messages.append(message))
    app._on_show_backups()
    assert "No automatic backups yet" in messages[-1]

    with app.vault.changes():
        app.vault.add(Entry(label="github", password="pw"))   # first save today
    app._on_show_backups()
    assert "vault-20" in messages[-1]


def test_change_master_mentions_the_backups(
    app: gui.App, monkeypatch: pytest.MonkeyPatch,
):
    messages: list[str] = []
    monkeypatch.setattr(gui.messagebox, "showinfo",
                        lambda _t, message, **_k: messages.append(message))
    strong = "cradle-unwound-geology-stoic-reptile-clammy"
    _answers(monkeypatch, "master-pw", strong, strong)
    app._on_change_master()

    assert app.vault.check_master_password(strong)
    assert "automatic backups were replaced" in messages[-1]
