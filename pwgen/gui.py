"""
Tkinter GUI for the password manager.

Run with:  python pg.py gui

The GUI is a thin wrapper around the same backend the CLI uses
(generator, storage, strength). It contains zero password logic of
its own — that's the point of the layering.

Auto-lock: after AUTO_LOCK_MINUTES without keyboard/mouse activity
(or Vault > Lock now, Ctrl+L) the window hides, the decrypted vault is
dropped from memory and the master password is asked for again.

Key derivation (Argon2id, ~70 ms) runs on the main thread with a wait
cursor. A worker thread wouldn't help: cryptography holds the GIL while
deriving, so the window would freeze just the same (see busy_cursor).
"""

import tkinter as tk
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime
from functools import partial
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from pwgen import backup, clipboard
from pwgen.generator import (
    DEFAULT_WORDS,
    MAX_WORDS,
    MIN_LENGTH,
    MIN_WORDS,
    Charset,
    generate,
    generate_passphrase,
)
from pwgen.importers import (
    BrowserCsvError,
    describe_conflicts,
    parse_browser_csv,
    plan_import,
    to_browser_csv,
)
from pwgen.keepass import export_kdbx
from pwgen.session import (
    AUTO_LOCK_MINUTES,
    DEFAULT_SORT,
    IdleTimer,
    filter_entries,
    site_of,
    sort_entries,
)
from pwgen.storage import (
    CorruptedVault,
    DuplicateLabel,
    Entry,
    NothingToChange,
    Vault,
    VaultChanged,
    WrongMasterPassword,
)
from pwgen.strength import (
    classify,
    entropy_for_generated,
    entropy_for_passphrase,
    weakness,
)

# Same charset names as the CLI, for consistency.
CHARSET_NAMES = {
    "alpha":    Charset.ALPHA_ONLY,
    "alphanum": Charset.LETTERS_DIGITS,
    "full":     Charset.FULL,
}

# Passphrase separators offered in the GUI: label shown -> actual string.
SEPARATORS = {
    "- (dash)": "-",
    "space": " ",
    ". (dot)": ".",
    "_ (underscore)": "_",
    "none": "",
}

# Copied passwords are wiped from the clipboard after this many seconds.
CLIPBOARD_CLEAR_SECONDS = 30

# How often (ms) to check whether the idle timeout has passed.
IDLE_CHECK_MS = 5_000


# ---------------------------------------------------------------------------
# busy cursor
# ---------------------------------------------------------------------------

def _short_date(iso: str) -> str:
    """
    An entry's date as local "YYYY-MM-DD HH:MM", for the list. Stored
    dates are full ISO 8601 in UTC; unreadable ones are shown as stored.
    """
    try:
        moment = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    if moment.tzinfo is None:          # no zone written: the app always uses UTC
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone().strftime("%Y-%m-%d %H:%M")


@contextmanager
def busy_cursor(root: tk.Misc) -> Iterator[None]:
    """
    Show the "wait" cursor while the slow key derivation runs.

    Why not a background thread: cryptography's KDFs keep Python's GIL
    while they run, so a worker thread would freeze the window just the
    same (measured: the main thread got no turns during the work). With
    Argon2id at ~70 ms the pause is barely noticeable; the cursor just
    tells the user the click registered.
    """
    widgets = [root, *root.winfo_children()]
    for w in widgets:
        try:
            w["cursor"] = "watch"
        except tk.TclError:          # e.g. menus don't take a cursor
            pass
    root.update_idletasks()          # paint the cursor BEFORE blocking
    try:
        yield
    finally:
        for w in widgets:
            try:
                if w.winfo_exists():
                    w["cursor"] = ""
            except tk.TclError:
                pass


# ---------------------------------------------------------------------------
# unlock flow — runs before the main window appears
# ---------------------------------------------------------------------------

def _unlock_or_create(root: tk.Tk, vault_path: Path) -> Vault:
    """
    Prompt the user to unlock an existing vault, or create a new one if
    none exists. Returns the unlocked Vault, or exits if the user cancels.

    Uses `simpledialog.askstring(show="*")` — Tkinter's built-in masked
    input. No need for getpass here because dialogs aren't echoed anywhere.
    """
    if not vault_path.exists():
        if not messagebox.askyesno(
            "Create vault",
            f"No vault found at {vault_path}.\nCreate a new one?",
        ):
            raise SystemExit
        master = _choose_new_master()
        vault_path.parent.mkdir(parents=True, exist_ok=True)
        with busy_cursor(root):
            return Vault.create(vault_path, master)

    vault = _ask_and_open(
        root, vault_path, "Unlock vault", f"Master password for {vault_path.name}:",
    )
    if vault is None:
        raise SystemExit
    return vault


def _choose_new_master() -> str:
    """
    Ask for the new vault's master password, twice, until the two match
    and it doesn't look weak (or the user keeps it anyway). Exits if the
    user cancels.

    A mismatch or a "No" to the weak-password question asks again
    instead of quitting: closing the app for a typo was unfriendly.
    """
    while True:
        pw1 = simpledialog.askstring(
            "New master password",
            "Choose a master password.\n"
            "If you lose it, the vault cannot be recovered.",
            show="*",
        )
        if not pw1:                             # Cancel or empty
            raise SystemExit
        pw2 = simpledialog.askstring("Confirm", "Type it again:", show="*")
        if pw2 is None:
            raise SystemExit
        if pw1 != pw2:
            messagebox.showerror("Mismatch", "Passwords don't match. Try again.")
            continue
        if _accept_if_weak(
            pw1,
            "It protects every password you'll save. A passphrase of 6 random "
            "words is much harder to crack and easy to remember.",
        ):
            return pw1


def _accept_if_weak(password: str, why_it_matters: str) -> bool:
    """
    True if `password` doesn't look weak, or the user chose to keep it.

    Shows strength.weakness()'s reason, so the user learns what's wrong
    ("it's a common password with small changes...") instead of a bare
    "looks weak". It asks rather than refuses: the check is a heuristic.
    """
    reason = weakness(password)
    if reason is None:
        return True
    return bool(messagebox.askyesno(
        "Weak password",
        f"This password looks weak: {reason}.\n\n{why_it_matters}\n\nUse it anyway?",
        icon="warning",
    ))


def _ask_and_open(root: tk.Tk, vault_path: Path, title: str, prompt: str) -> Vault | None:
    """
    Ask for the master password (up to 3 tries) and open the vault.

    Returns None if the user cancels, gets it wrong 3 times, or the file
    is corrupted (an error has been shown in the last two cases). Used at
    startup and when unlocking again after an auto-lock.
    """
    for _attempt in range(3):
        pw = simpledialog.askstring(title, prompt, show="*")
        if pw is None:                  # user clicked Cancel
            return None
        try:
            with busy_cursor(root):
                vault = Vault.open(vault_path, pw)
        except WrongMasterPassword:
            messagebox.showerror("Wrong password", "Try again.")
            continue
        except CorruptedVault as e:
            messagebox.showerror("Corrupted vault", str(e))
            return None
        # Older vault (e.g. PBKDF2)? Re-encrypt with Argon2id now, while we
        # have the password. Not fatal if it fails: the vault opens as is.
        if vault.needs_kdf_upgrade:
            try:
                with busy_cursor(root):
                    vault.upgrade_kdf(pw)
            except (OSError, VaultChanged) as e:
                messagebox.showwarning(
                    "Upgrade failed",
                    f"Could not upgrade the vault's encryption:\n{e}\n\n"
                    "The vault is unchanged and opens normally.",
                )
        return vault

    messagebox.showerror("Locked out", "Too many wrong attempts.")
    return None


# ---------------------------------------------------------------------------
# main window
# ---------------------------------------------------------------------------

class App:
    """
    The app holds the unlocked vault and renders the main window.

    Each user action (button click) is a method like `_on_generate`,
    `_on_save_entry`. Tkinter calls them via `command=...` callbacks.
    """

    def __init__(
        self,
        root: tk.Tk,
        vault: Vault,
        vault_path: Path,
        lock_after_seconds: float = AUTO_LOCK_MINUTES * 60,
    ):
        self.root = root
        # None while locked: the decrypted entries and the key are dropped,
        # not just hidden. See the `vault` property and lock().
        self._vault: Vault | None = vault
        self.vault_path = vault_path

        # State variables — mirror the widgets they're bound to.
        self.mode_var = tk.StringVar(value="characters")    # or "passphrase"
        self.length_var = tk.IntVar(value=20)
        self.charset_var = tk.StringVar(value="full")
        self.words_var = tk.IntVar(value=DEFAULT_WORDS)
        self.separator_var = tk.StringVar(value=next(iter(SEPARATORS)))
        self.capitalize_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar()
        self.strength_var = tk.StringVar(value="(generate a password)")
        self.label_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.notes_var = tk.StringVar()
        self.status_var = tk.StringVar()
        self.search_var = tk.StringVar()
        # Order of the list: click a column heading to change it.
        self.sort_key = DEFAULT_SORT
        self.sort_descending = False

        # Secondary windows (edit dialog, password reveal) to close on lock.
        self._dialogs: list[tk.Toplevel] = []
        self._closed = False        # set once the main window is destroyed

        # Auto-lock: any key press, click or mouse move counts as activity.
        self.idle = IdleTimer(lock_after_seconds)
        for event in ("<KeyPress>", "<ButtonPress>", "<Motion>"):
            self.root.bind_all(event, lambda _e: self.idle.touch(), add="+")

        # Clipboard auto-clear state (see _copy_to_clipboard).
        self._clipboard_timer: str | None = None    # id returned by root.after()
        self._clipboard_secret: str | None = None   # what we put there

        self._build_ui()
        self._refresh_entries()
        self._suggest_password()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(IDLE_CHECK_MS, self._check_idle)

    @property
    def vault(self) -> Vault:
        """The unlocked vault. Every action goes through here."""
        if self._vault is None:
            # Can't happen through the UI (the window is hidden while
            # locked); fail loudly if some code path forgets that.
            raise RuntimeError("vault is locked")
        return self._vault

    @property
    def locked(self) -> bool:
        return self._vault is None

    # --- layout ---

    def _build_ui(self) -> None:
        self.root.title(f"Password Manager — {self.vault_path}")
        self.root.geometry("700x600")

        # --- menu bar ---
        # Vault-wide actions live here rather than as buttons: they're rare
        # and shouldn't sit next to everyday ones like "Copy".
        menubar = tk.Menu(self.root)
        vault_menu = tk.Menu(menubar, tearoff=False)
        vault_menu.add_command(
            label="Lock now", accelerator="Ctrl+L", command=self.lock,
        )
        vault_menu.add_separator()
        vault_menu.add_command(
            label="Change master password…", command=self._on_change_master,
        )
        vault_menu.add_separator()
        vault_menu.add_command(
            label="Export to KeePass (.kdbx)…", command=self._on_export_keepass,
        )
        vault_menu.add_separator()
        vault_menu.add_command(label="Back up to…", command=self._on_backup)
        vault_menu.add_command(
            label="Automatic backups…", command=self._on_show_backups,
        )
        menubar.add_cascade(label="Vault", menu=vault_menu)
        self.root.config(menu=menubar)
        self.root.bind("<Control-l>", lambda _e: self.lock())
        self.root.bind("<Control-f>", lambda _e: self._focus_search())

        # Use ttk for native-looking widgets.
        # We use grid inside each LabelFrame, pack between LabelFrames.
        # That mix-by-container is fine; mixing within one container is not.

        # --- generate section ---
        gen = ttk.LabelFrame(self.root, text="Generate", padding=8)
        gen.pack(fill="x", padx=8, pady=4)

        # Row 0: what kind of password.
        ttk.Label(gen, text="Type:").grid(row=0, column=0, sticky="w")
        modes = ttk.Frame(gen)
        modes.grid(row=0, column=1, columnspan=3, sticky="w")
        for text, value in (("Characters", "characters"), ("Passphrase (words)", "passphrase")):
            ttk.Radiobutton(
                modes, text=text, value=value, variable=self.mode_var,
                command=self._on_mode_change,
            ).pack(side="left", padx=(4, 12))
        ttk.Button(gen, text="Generate", command=self._on_generate).grid(
            row=0, column=4, padx=(12, 0),
        )

        # Row 1: options for the chosen type. Both frames share the same grid
        # cell; _show_mode_options() shows one and hides the other.
        self.char_opts = ttk.Frame(gen)
        ttk.Label(self.char_opts, text="Length:").pack(side="left")
        ttk.Spinbox(
            self.char_opts, from_=MIN_LENGTH, to=128, textvariable=self.length_var, width=5,
        ).pack(side="left", padx=4)
        ttk.Label(self.char_opts, text="Charset:").pack(side="left", padx=(12, 0))
        ttk.Combobox(
            self.char_opts, values=list(CHARSET_NAMES), textvariable=self.charset_var,
            state="readonly", width=10,
        ).pack(side="left", padx=4)

        self.phrase_opts = ttk.Frame(gen)
        ttk.Label(self.phrase_opts, text="Words:").pack(side="left")
        ttk.Spinbox(
            self.phrase_opts, from_=MIN_WORDS, to=MAX_WORDS,
            textvariable=self.words_var, width=5,
        ).pack(side="left", padx=4)
        ttk.Label(self.phrase_opts, text="Separator:").pack(side="left", padx=(12, 0))
        ttk.Combobox(
            self.phrase_opts, values=list(SEPARATORS), textvariable=self.separator_var,
            state="readonly", width=14,
        ).pack(side="left", padx=4)
        ttk.Checkbutton(
            self.phrase_opts, text="Capitalize", variable=self.capitalize_var,
        ).pack(side="left", padx=(12, 0))

        for frame in (self.char_opts, self.phrase_opts):
            frame.grid(row=1, column=0, columnspan=5, sticky="w", pady=(6, 0))
        self._show_mode_options()

        ttk.Label(gen, text="Password:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        ttk.Entry(
            gen, textvariable=self.password_var, width=50, font=("Courier", 10),
        ).grid(row=2, column=1, columnspan=3, sticky="we", pady=(8, 0))
        ttk.Button(gen, text="Copy", command=self._on_copy).grid(
            row=2, column=4, padx=(12, 0), pady=(8, 0),
        )

        ttk.Label(gen, textvariable=self.strength_var, foreground="gray").grid(
            row=3, column=0, columnspan=5, sticky="w", pady=(4, 0),
        )

        # --- save-entry section ---
        save = ttk.LabelFrame(self.root, text="Save to vault", padding=8)
        save.pack(fill="x", padx=8, pady=4)

        for i, (text, var) in enumerate([
            ("Label:",    self.label_var),
            ("Username:", self.username_var),
            ("Notes:",    self.notes_var),
        ]):
            ttk.Label(save, text=text).grid(row=i, column=0, sticky="w", pady=2)
            ttk.Entry(save, textvariable=var, width=50).grid(
                row=i, column=1, sticky="we", padx=4, pady=2,
            )
        save.columnconfigure(1, weight=1)
        ttk.Button(save, text="Save", command=self._on_save_entry).grid(
            row=3, column=1, sticky="e", pady=(4, 0),
        )

        # --- entries list ---
        listf = ttk.LabelFrame(self.root, text="Stored entries", padding=8)
        listf.pack(fill="both", expand=True, padx=8, pady=4)

        searchf = ttk.Frame(listf)
        searchf.pack(fill="x", pady=(0, 6))
        ttk.Label(searchf, text="Search:").pack(side="left")
        self.search_entry = ttk.Entry(searchf, textvariable=self.search_var)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=4)
        ttk.Button(
            searchf, text="Clear", command=lambda: self.search_var.set(""),
        ).pack(side="left")
        # Filter as you type; Escape clears the box.
        self.search_var.trace_add("write", lambda *_: self._refresh_entries())
        self.search_entry.bind("<Escape>", lambda _e: self.search_var.set(""))

        # Treeview = a multi-column list with selection.
        # "site": the site from the entry's "URL: ..." notes line (e.g.
        # google.com), so all accounts of one site can be sorted together.
        cols = ("label", "site", "username", "length", "created")
        self.tree = ttk.Treeview(listf, columns=cols, show="headings", height=10)
        for c, w in zip(cols, (150, 130, 150, 60, 130), strict=True):
            # Clicking a heading sorts by that column; again reverses it.
            self.tree.heading(c, command=partial(self._on_sort, c))
            self.tree.column(c, width=w, anchor="w")
        self._update_headings()
        self.tree.pack(fill="both", expand=True)

        btns = ttk.Frame(listf)
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="Show password", command=self._on_show).pack(side="left")
        ttk.Button(btns, text="Edit…",         command=self._on_edit).pack(side="left", padx=4)
        ttk.Button(btns, text="Remove",        command=self._on_remove).pack(side="left")
        # Double-clicking a row is the shortcut for Edit.
        self.tree.bind("<Double-1>", self._on_edit)
        ttk.Button(btns, text="Export…",       command=self._on_export).pack(side="right")
        ttk.Button(btns, text="Import…",       command=self._on_import).pack(
            side="right", padx=4,
        )

        # --- status bar ---
        ttk.Label(self.root, textvariable=self.status_var, foreground="gray").pack(
            fill="x", padx=8, pady=(0, 4),
        )

    # --- actions (callbacks fired by buttons) ---

    def _on_mode_change(self) -> None:
        """The type radio buttons: show its options and suggest one of that type."""
        self._show_mode_options()
        self._suggest_password()

    def _show_mode_options(self) -> None:
        """Show the options for the selected type (characters / passphrase)."""
        if self.mode_var.get() == "passphrase":
            self.char_opts.grid_remove()
            self.phrase_opts.grid()
        else:
            self.phrase_opts.grid_remove()
            self.char_opts.grid()

    def _suggest_password(self) -> None:
        """
        Fill the password box with a fresh suggestion, without error dialogs.

        Called when the window opens, after each Save, after unlocking and
        when the type changes, so the box always holds a new password: two
        entries saved one after the other never share one by accident.
        If the settings are invalid (e.g. text in a spinbox) the box is
        emptied instead; the Generate button then explains what's wrong.
        """
        try:
            pw, bits = self.generate_password()
        except (ValueError, tk.TclError):
            self.password_var.set("")
            self.strength_var.set("(generate a password)")
            return
        self.password_var.set(pw)
        self.strength_var.set(f"{bits:.1f} bits — {classify(bits).value}")

    def generate_password(self) -> tuple[str, float]:
        """
        Generate a password with the current Generate-section settings.

        Returns (password, entropy bits). Used by the main window AND the
        edit dialog, so both always follow the same settings.

        Raises:
            ValueError: settings out of range (e.g. 3 words).
            tk.TclError: a spinbox holds text that isn't a number.
        """
        if self.mode_var.get() == "passphrase":
            words = int(self.words_var.get())
            password = generate_passphrase(
                words,
                SEPARATORS[self.separator_var.get()],
                self.capitalize_var.get(),
            )
            return password, entropy_for_passphrase(words)
        charset = CHARSET_NAMES[self.charset_var.get()]
        length = int(self.length_var.get())
        return generate(length, charset), entropy_for_generated(length, charset)

    def _on_generate(self) -> None:
        """The Generate button: like _suggest_password, but explains bad settings."""
        try:
            pw, bits = self.generate_password()
        except (ValueError, tk.TclError) as e:
            messagebox.showerror("Invalid input", str(e))
            return
        self.password_var.set(pw)
        self.strength_var.set(f"{bits:.1f} bits — {classify(bits).value}")

    def _on_copy(self) -> None:
        pw = self.password_var.get()
        if not pw:
            return
        self._copy_to_clipboard(pw)

    def _on_save_entry(self) -> None:
        label = self.label_var.get().strip()
        password = self.password_var.get()
        if not label:
            messagebox.showerror("Missing label", "Enter a label first.")
            return
        if not password:
            messagebox.showerror("Missing password", "Generate a password first.")
            return
        try:
            with self.vault.changes():
                self.vault.add(Entry(
                    label=label,
                    username=self.username_var.get(),
                    password=password,
                    notes=self.notes_var.get(),
                ))
        except DuplicateLabel as e:
            messagebox.showerror(
                "Label already used",
                f"{e}.\n\nPick another label, or edit the existing entry.",
            )
            return
        except (OSError, VaultChanged) as e:
            # The form keeps what was typed (and the password, which the
            # user may already have set on the site), so Save can be retried.
            self._save_failed(e, keep_password=True)
            return
        # Clear the input fields so the next entry starts blank.
        self.label_var.set("")
        self.username_var.set("")
        self.notes_var.set("")
        self._suggest_password()        # never reuse it for the next entry
        self._refresh_entries()
        self.status_var.set(f"Saved {label}. A new password is ready for the next one.")

    def _on_show(self) -> None:
        entry = self._selected_entry()
        if entry is None:
            return
        # Copy for convenience, and show it in a small window of our own.
        # (Not a messagebox: those are native dialogs we can't close, so a
        # revealed password would stay on screen after an auto-lock.)
        self._copy_to_clipboard(entry.password)
        RevealDialog(self, entry)

    def _on_edit(self, _event: object = None) -> None:
        """Open the edit dialog for the selected row (button or double-click)."""
        entry = self._selected_entry()
        if entry is None:
            return
        index = int(self.tree.selection()[0])
        EditDialog(self, index, entry)

    def _on_remove(self) -> None:
        entry = self._selected_entry()
        if entry is None:
            return
        if not messagebox.askyesno("Confirm", f"Remove '{entry.label}'?"):
            return
        # Remove by position, not by label: labels can repeat, and the
        # user selected ONE row. vault.remove(label) would delete them all.
        try:
            with self.vault.changes():
                self.vault.remove_at(int(self.tree.selection()[0]))
        except (OSError, VaultChanged) as e:
            self._save_failed(e)
            return
        self._refresh_entries()

    def _on_change_master(self) -> None:
        """Ask for the current password, then the new one twice, and re-encrypt."""
        current = simpledialog.askstring(
            "Change master password", "Current master password:",
            show="*", parent=self.root,
        )
        if current is None:                         # Cancel
            return
        # Someone at an unlocked, unattended computer mustn't be able to
        # lock the owner out — so prove you know the current password.
        with busy_cursor(self.root):
            current_ok = self.vault.check_master_password(current)
        if not current_ok:
            messagebox.showerror("Wrong password", "The current master password is wrong.")
            return

        new = simpledialog.askstring(
            "Change master password",
            "New master password.\nIf you lose it, the vault cannot be recovered.",
            show="*", parent=self.root,
        )
        if not new:                                 # Cancel or empty
            return
        again = simpledialog.askstring(
            "Change master password", "Type the new password again:",
            show="*", parent=self.root,
        )
        if again is None:
            return
        if new != again:
            messagebox.showerror("Mismatch", "The new passwords don't match. Nothing changed.")
            return
        if new == current:
            messagebox.showerror("Same password", "That's the current master password.")
            return
        if not _accept_if_weak(
            new,
            "A passphrase of random words is much harder to crack and easy to "
            "remember: choose \"Passphrase (words)\" in the Generate section.",
        ):
            return

        try:
            with busy_cursor(self.root):
                left = self.vault.change_master_password(new)
        except VaultChanged as e:
            self._save_failed(e)
            return
        except OSError as e:
            messagebox.showerror(
                "Could not save",
                f"{e}\n\nNothing changed: the old master password still works.",
            )
            return
        self.status_var.set("Master password changed.")
        if left:
            messagebox.showwarning(
                "Old backups left",
                "Master password changed, but these automatic backups couldn't be "
                "deleted and still open with the OLD password. Delete them "
                "yourself:\n\n" + "\n".join(str(p) for p in left),
            )
            return
        messagebox.showinfo(
            "Done",
            "Master password changed. The old one no longer opens this vault.\n\n"
            "The automatic backups were replaced by one made with the new "
            "password. Backups you made yourself (Back up to…) still open with "
            "the old one: make a new one.",
        )

    def _on_backup(self) -> None:
        """Copy the vault file somewhere else, e.g. another disk or a USB stick."""
        path = filedialog.asksaveasfilename(
            title="Back up the vault",
            defaultextension=self.vault_path.suffix,
            filetypes=[("Vault backup", f"*{self.vault_path.suffix}")],
            initialfile=f"{self.vault_path.stem}-backup-{date.today().isoformat()}"
                        f"{self.vault_path.suffix}",
        )
        if not path:
            return                  # cancelled
        try:
            # The save dialog already asked before replacing an existing file.
            copy = backup.copy_to(self.vault_path, Path(path), overwrite=True)
        except (CorruptedVault, OSError) as e:
            messagebox.showerror("Backup failed", f"Could not back up the vault:\n{e}")
            return
        self.status_var.set(f"Backed up to {copy.name}.")
        messagebox.showinfo(
            "Backed up",
            f"Saved a copy of the vault to:\n{copy}\n\n"
            "It opens with your current master password. Keep it on another "
            "disk or a USB stick: the automatic backups are on this one.",
        )

    def _on_show_backups(self) -> None:
        """Say where the automatic backups are and which days they cover."""
        found = backup.list_backups(self.vault_path)
        folder = backup.backups_dir(self.vault_path)
        if not found:
            messagebox.showinfo(
                "Automatic backups",
                f"No automatic backups yet.\n\nThe first save of each day keeps "
                f"one in:\n{folder}",
            )
            return
        names = "\n".join(p.name for p in found)
        messagebox.showinfo(
            "Automatic backups",
            f"In {folder} (newest first):\n\n{names}\n\n"
            "Each is the vault as it was before the first change of that day. "
            "To go back to one, close this window and copy it over:\n"
            f"{self.vault_path}",
        )

    def _on_export_keepass(self) -> None:
        """Write every entry to a KeePass file, e.g. for KeePassDX on Android."""
        path = filedialog.asksaveasfilename(
            title="Export to KeePass",
            defaultextension=".kdbx",
            filetypes=[("KeePass database", "*.kdbx")],
            initialfile="passwords.kdbx",
        )
        if not path:
            return
        password = simpledialog.askstring(
            "Export to KeePass",
            "Password for the KeePass file.\n"
            "You can reuse your master password. You'll need it to open the file.",
            show="*", parent=self.root,
        )
        if not password:                            # Cancel or empty
            return
        again = simpledialog.askstring(
            "Export to KeePass", "Type the password again:", show="*", parent=self.root,
        )
        if again is None:
            return
        if password != again:
            messagebox.showerror("Mismatch", "The passwords don't match. Nothing exported.")
            return
        if not _accept_if_weak(password, "The file holds a copy of every password you have."):
            return

        entries = self.vault.list_all()
        try:
            with busy_cursor(self.root):
                export_kdbx(Path(path), entries, password)
        except OSError as e:
            messagebox.showerror("Export failed", f"Couldn't write the file:\n{e}")
            return
        self.status_var.set(f"Exported {len(entries)} password(s) to KeePass.")
        messagebox.showinfo(
            "Exported",
            f"Exported {len(entries)} password(s) to:\n{path}\n\n"
            "Open it with KeePassDX (Android), KeePassXC or KeePass. It's "
            "encrypted, so it's fine to sync, but it won't update when this "
            "vault changes: export again after making changes.",
        )

    def _on_export(self) -> None:
        """
        Write every entry, unencrypted, to a CSV in the browsers' format
        (see importers.to_browser_csv), e.g. to move to another manager.
        """
        # Plaintext export is dangerous — make the user confirm.
        if not messagebox.askyesno(
            "Export plaintext?",
            "This writes ALL passwords UNENCRYPTED to a CSV file on disk. "
            "Anyone with read access to that file will see them.\n\n"
            "Continue?",
        ):
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile="passwords-export.csv",
        )
        if not path:
            return
        entries = self.vault.list_all()
        try:
            # newline="": the csv text already has its line endings; let
            # Windows add no "\r" of its own.
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(to_browser_csv(entries))
        except OSError as e:
            messagebox.showerror("Export failed", f"Couldn't write the file:\n{e}")
            return
        messagebox.showinfo(
            "Exported",
            f"Wrote {len(entries)} entries to:\n{path}\n\n"
            "Browsers and password managers can import this CSV. Delete it "
            "(and empty the Recycle Bin) when you're done with it.",
        )

    def _on_import(self) -> None:
        """Import the passwords CSV exported by a browser or a password manager."""
        path = filedialog.askopenfilename(
            title="Import passwords exported from a browser or password manager",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            logins = parse_browser_csv(Path(path).read_text(encoding="utf-8-sig"))
        except OSError as e:
            messagebox.showerror("Import failed", f"Can't read the file:\n{e.strerror}")
            return
        except UnicodeDecodeError:
            messagebox.showerror("Import failed", "The file isn't UTF-8 text.")
            return
        except BrowserCsvError as e:
            messagebox.showerror(
                "Import failed",
                f"{e}.\n\nExport the file from the browser's password settings "
                "(e.g. brave://password-manager/settings).",
            )
            return

        plan = plan_import(logins, self.vault.list_all())
        if not plan.entries:
            messagebox.showinfo(
                "Nothing to import",
                f"All {plan.duplicates} password(s) are already in the vault."
                if plan.duplicates else "The file contains no passwords.",
            )
            return

        skipped = (
            f"\n\n{plan.duplicates} already in the vault will be skipped."
            if plan.duplicates else ""
        )
        conflicting = (
            f"\n\n{len(plan.conflicts)} have a different password than an entry "
            "already saved for the same site and username. Both will be kept."
            if plan.conflicts else ""
        )
        if not messagebox.askyesno(
            "Import passwords?",
            f"Import {len(plan.entries)} password(s) from:\n{path}{skipped}{conflicting}",
        ):
            return
        try:
            self.vault.import_entries(plan.entries)  # all or nothing
        except (OSError, VaultChanged) as e:
            self._save_failed(e)
            return
        self._refresh_entries()
        check = ""
        if plan.conflicts:
            pairs = "\n".join(f"  • {line}" for line in describe_conflicts(plan.conflicts))
            check = (
                "\n\nThese accounts were already saved with a different password. "
                f"Check which one works on the site, then remove the other:\n{pairs}"
            )
        messagebox.showwarning(
            "Delete the exported file",
            f"Imported {len(plan.entries)} password(s).{check}\n\n"
            "Now delete this file (and empty the Recycle Bin). It contains "
            f"your passwords in plain text:\n{path}",
        )

    # --- helpers ---

    def _save_failed(self, error: Exception, *, keep_password: bool = False) -> None:
        """
        Tell the user a change wasn't saved, and get back in step with the file.

        The vault in memory is already as it was before the change
        (Vault.changes rolls it back), so it still matches the file it was
        loaded from. Two cases:

        - OSError (disk full, no permission...): the file is as before;
          just say so.
        - VaultChanged: another program (e.g. `pg` in a terminal) changed
          the file. Load its version, without asking for the password if
          the key is the same; if the master password was changed there,
          lock so the user unlocks with the new one. `keep_password`
          keeps the Generate box's password across that lock.

        Before this, save errors weren't caught at all: with pg-gui (no
        console) they vanished, and the user believed the change was saved.
        """
        if not isinstance(error, VaultChanged):
            messagebox.showerror(
                "Could not save", f"Couldn't write the vault:\n{error}\n\nNothing was changed.",
            )
            return
        try:
            reloaded = self.vault.reload()
        except CorruptedVault as e:
            messagebox.showerror(
                "Vault changed elsewhere",
                "Another program changed the vault file, and it can't be read now:\n"
                f"{e}\n\nNothing was saved.",
            )
            return
        if reloaded:
            self._refresh_entries()
            messagebox.showwarning(
                "Vault changed elsewhere",
                "Another program (for example `pg` in a terminal) changed the vault "
                "since this window loaded it.\n\nThe latest version is shown now. "
                "Your last change was NOT saved: please make it again.",
            )
            return
        messagebox.showwarning(
            "Master password changed",
            "The master password was changed by another program. Unlock with "
            "the new one.\n\nYour last change was NOT saved: please make it again.",
        )
        self.lock(
            reason="The master password was changed elsewhere.", keep_password=keep_password,
        )

    def copy_password(self, password: str) -> None:
        """Copy a password (the dialogs' Copy buttons); cleared after a while."""
        if password:
            self._copy_to_clipboard(password)

    def _copy_to_clipboard(self, text: str) -> None:
        """
        Copy `text` and schedule the clipboard to be wiped.

        Passwords left on the clipboard leak easily: clipboard-history
        tools, sync to other devices, or simply pasting into the wrong
        chat later. So we clear it after CLIPBOARD_CLEAR_SECONDS, and on
        Windows also keep it out of the Win+V history and cloud sync
        (see pwgen.clipboard).
        """
        if not clipboard.available():
            self.root.clipboard_clear()          # not Windows: Tk's clipboard
            self.root.clipboard_append(text)
        elif not clipboard.copy_private(text):
            # Another app is holding the clipboard. Tk's plain copy would
            # put the password in the Win+V history, so ask for a retry.
            messagebox.showwarning(
                "Not copied",
                "Another program is using the clipboard, so the password "
                "wasn't copied.\n\nTry again in a moment.",
            )
            return
        self._clipboard_secret = text

        # A new copy restarts the countdown instead of stacking timers.
        if self._clipboard_timer is not None:
            self.root.after_cancel(self._clipboard_timer)
        self._clipboard_timer = self.root.after(
            CLIPBOARD_CLEAR_SECONDS * 1000, self._clear_clipboard,
        )
        self.status_var.set(
            f"Copied — clipboard clears in {CLIPBOARD_CLEAR_SECONDS} s",
        )

    def copy_username(self, username: str) -> None:
        """
        Copy a username: plain copy, no auto-clear. It isn't secret, and
        a password copied before is no longer on the clipboard anyway
        (the pending clear then leaves the username alone).
        """
        if not username:
            self.status_var.set("No username to copy.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(username)
        self.status_var.set("Username copied.")

    def _clear_clipboard(self) -> None:
        """Wipe the clipboard, but only if it still holds OUR password."""
        self._clipboard_timer = None
        if clipboard.available():
            # Ask Windows: Tk's own view lags until it processes events.
            current = clipboard.read_text()
        else:
            try:
                current = self.root.clipboard_get()
            except tk.TclError:      # clipboard empty or non-text content
                current = None
        # If the user has since copied something else (a URL, some text),
        # leave it alone — wiping it would be surprising and annoying.
        if current is not None and current == self._clipboard_secret:
            if not clipboard.clear():
                self.root.clipboard_clear()
                # Tk only hands its clipboard to the OS lazily; update()
                # makes sure the now-empty clipboard is published right away.
                self.root.update()
            self.status_var.set("Clipboard cleared.")
        else:
            self.status_var.set("")
        self._clipboard_secret = None

    def _on_close(self) -> None:
        """Window closing: wipe a pending password from the clipboard first."""
        if self._clipboard_timer is not None:
            self.root.after_cancel(self._clipboard_timer)
            self._clear_clipboard()
        self._closed = True
        self.root.destroy()

    # --- locking ---

    def _check_idle(self) -> None:
        """Runs every IDLE_CHECK_MS: lock once the idle timeout has passed."""
        if self._closed:
            return
        if not self.locked and self.idle.expired() and not self._foreign_grab():
            self.lock(reason=f"Locked after {AUTO_LOCK_MINUTES} minutes of inactivity.")
        if not self._closed:                    # lock() may have quit the app
            self.root.after(IDLE_CHECK_MS, self._check_idle)

    def _foreign_grab(self) -> bool:
        """
        True while a modal prompt we don't manage is open (e.g. the
        change-master-password dialogs). Locking underneath it would leave
        that flow in a confusing state, so we wait until it closes.
        """
        grab = self.root.grab_current()
        return grab is not None and grab not in self._dialogs

    def lock(self, reason: str = "Vault locked.", *, keep_password: bool = False) -> None:
        """
        Hide everything, forget the decrypted vault, then ask to unlock.

        Nothing is lost: every change is saved to disk the moment it's
        made. Only an edit dialog that was open with unsaved changes is
        discarded.

        `keep_password=True` puts the Generate box's password back after
        unlocking instead of suggesting a new one (see _save_failed).
        """
        if self.locked:
            return
        kept = (self.password_var.get(), self.strength_var.get()) if keep_password else None
        for win in self._dialogs:
            if win.winfo_exists():
                win.destroy()
        self._dialogs.clear()
        if self._clipboard_timer is not None:
            self.root.after_cancel(self._clipboard_timer)
            self._clear_clipboard()
        self.password_var.set("")
        self.strength_var.set("(generate a password)")
        self.search_var.set("")
        self._vault = None                      # drop key + entries from memory
        self._refresh_entries()                 # empty the list
        self.root.withdraw()

        vault = _ask_and_open(
            self.root, self.vault_path, "Vault locked", f"{reason}\nMaster password:",
        )
        if vault is None:
            self._closed = True
            self.root.destroy()                 # cancelled / failed: quit
            return
        self._vault = vault
        self._refresh_entries()
        if kept and kept[0]:
            self.password_var.set(kept[0])
            self.strength_var.set(kept[1])
        else:
            self._suggest_password()
        self.status_var.set("Unlocked.")
        self.idle.touch()
        self.root.deiconify()

    def register_dialog(self, win: tk.Toplevel) -> None:
        """Track a secondary window so lock() can close it."""
        # Forget windows the user already closed, so the list doesn't grow.
        self._dialogs = [w for w in self._dialogs if w.winfo_exists()]
        self._dialogs.append(win)

    def _focus_search(self) -> None:
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")

    def _selected_entry(self) -> Entry | None:
        """Return the Entry object behind the currently-selected tree row, or None."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("Nothing selected", "Pick a row first.")
            return None
        # We stored the entry's index in the tree row's iid (item id).
        idx = int(selection[0])
        return self.vault.list_all()[idx]

    def _on_sort(self, column: str) -> None:
        """A column heading was clicked: sort by it, or reverse if it already is."""
        if column == self.sort_key:
            self.sort_descending = not self.sort_descending
        else:
            self.sort_key, self.sort_descending = column, False
        self._update_headings()
        self._refresh_entries()

    def _update_headings(self) -> None:
        """Show ▲ (A to Z, oldest first...) or ▼ next to the sorted column."""
        for column in self.tree["columns"]:
            text = column.capitalize()
            if column == self.sort_key:
                text += " ▼" if self.sort_descending else " ▲"
            self.tree.heading(column, text=text)

    def _refresh_entries(self) -> None:
        """Rebuild the tree from the vault's entries matching the search box."""
        # Clear all existing rows.
        for row in self.tree.get_children():
            self.tree.delete(row)
        if self.locked:
            return
        entries = self.vault.list_all()
        shown = sort_entries(
            filter_entries(entries, self.search_var.get()),
            self.sort_key, self.sort_descending,
        )
        # iid = position in the FULL list (not in the filtered view), so
        # selection -> index stays correct while a search is active.
        for idx, e in shown:
            self.tree.insert(
                "", "end", iid=str(idx),
                values=(e.label, site_of(e), e.username, e.length,
                        _short_date(e.created_at)),
            )
        if self.search_var.get().strip():
            self.status_var.set(f"Showing {len(shown)} of {len(entries)} entries.")
        elif self.status_var.get().startswith("Showing "):
            self.status_var.set("")             # search cleared


# ---------------------------------------------------------------------------
# edit dialog
# ---------------------------------------------------------------------------

class EditDialog:
    """
    Modal window to change one entry's label, username, password and notes.

    "Modal" = while it's open, the main window ignores clicks (grab_set),
    so the user can't e.g. remove the very entry being edited.
    """

    def __init__(self, app: App, index: int, entry: Entry):
        self.app = app
        self.index = index

        self.win = tk.Toplevel(app.root)
        app.register_dialog(self.win)      # closed automatically on lock
        self.win.title(f"Edit '{entry.label}'")
        self.win.transient(app.root)    # stays on top of the main window
        self.win.resizable(False, False)

        self.label_var = tk.StringVar(value=entry.label)
        self.username_var = tk.StringVar(value=entry.username)
        self.password_var = tk.StringVar(value=entry.password)
        self.notes_var = tk.StringVar(value=entry.notes)
        self.show_var = tk.BooleanVar(value=False)

        self._build()

        # Enter saves, Escape cancels — what users expect from a dialog.
        self.win.bind("<Return>", lambda _e: self._on_save())
        self.win.bind("<Escape>", lambda _e: self.win.destroy())
        self.win.grab_set()
        self.label_entry.focus_set()

    def _build(self) -> None:
        f = ttk.Frame(self.win, padding=12)
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="Label:").grid(row=0, column=0, sticky="w", pady=2)
        self.label_entry = ttk.Entry(f, textvariable=self.label_var, width=40)
        self.label_entry.grid(row=0, column=1, columnspan=2, sticky="we", pady=2)

        ttk.Label(f, text="Username:").grid(row=1, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=self.username_var, width=40).grid(
            row=1, column=1, columnspan=2, sticky="we", pady=2,
        )
        # Copy what's in the box now, edits included.
        ttk.Button(
            f, text="Copy", command=lambda: self.app.copy_username(self.username_var.get()),
        ).grid(row=1, column=3, padx=(4, 0), pady=2)

        # Password is masked by default — someone may be looking at the screen.
        ttk.Label(f, text="Password:").grid(row=2, column=0, sticky="w", pady=2)
        self.password_entry = ttk.Entry(
            f, textvariable=self.password_var, width=40, show="*", font=("Courier", 10),
        )
        self.password_entry.grid(row=2, column=1, columnspan=2, sticky="we", pady=2)
        ttk.Button(
            f, text="Copy", command=lambda: self.app.copy_password(self.password_var.get()),
        ).grid(row=2, column=3, padx=(4, 0), pady=2)
        ttk.Checkbutton(
            f, text="Show", variable=self.show_var, command=self._toggle_show,
        ).grid(row=3, column=1, sticky="w")
        ttk.Button(f, text="Generate new", command=self._on_generate).grid(
            row=3, column=2, sticky="e",
        )

        ttk.Label(f, text="Notes:").grid(row=4, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=self.notes_var, width=40).grid(
            row=4, column=1, columnspan=2, sticky="we", pady=2,
        )

        btns = ttk.Frame(f)
        btns.grid(row=5, column=0, columnspan=4, sticky="e", pady=(10, 0))
        ttk.Button(btns, text="Cancel", command=self.win.destroy).pack(side="right")
        ttk.Button(btns, text="Save", command=self._on_save).pack(side="right", padx=4)

    def _toggle_show(self) -> None:
        self.password_entry.configure(show="" if self.show_var.get() else "*")

    def _on_generate(self) -> None:
        """New password using the settings of the main window's Generate section."""
        try:
            self.password_var.set(self.app.generate_password()[0])
        except (ValueError, tk.TclError) as e:
            messagebox.showerror("Invalid input", str(e), parent=self.win)
            return
        # Reveal it: the user just asked for a new one and will want to see it.
        self.show_var.set(True)
        self._toggle_show()

    def _on_save(self) -> None:
        try:
            with self.app.vault.changes():
                self.app.vault.update_at(
                    self.index,
                    label=self.label_var.get(),
                    username=self.username_var.get(),
                    password=self.password_var.get(),
                    notes=self.notes_var.get(),
                )
        except NothingToChange:
            self.win.destroy()          # Save with no edits = just close
            return
        except (ValueError, DuplicateLabel) as e:   # empty field / label taken
            messagebox.showerror("Can't save", str(e), parent=self.win)
            return
        except OSError as e:
            # Keep the dialog open with the edits, so Save can be retried.
            messagebox.showerror(
                "Could not save", f"Couldn't write the vault:\n{e}", parent=self.win,
            )
            return
        except VaultChanged as e:
            # The vault is about to be reloaded, and `self.index` may then
            # point at another entry: close the dialog first.
            self.win.destroy()
            self.app._save_failed(e)
            return
        self.app._refresh_entries()
        # Keep the edited row selected so the user sees what changed —
        # unless the edit moved it out of the current search results.
        if self.app.tree.exists(str(self.index)):
            self.app.tree.selection_set(str(self.index))
        self.app.status_var.set("Entry updated.")
        self.win.destroy()


class RevealDialog:
    """Small window showing one password. Closed automatically on lock."""

    def __init__(self, app: App, entry: Entry):
        self.win = tk.Toplevel(app.root)
        app.register_dialog(self.win)
        self.win.title(f"Password for {entry.label}")
        self.win.transient(app.root)
        self.win.resizable(False, False)

        f = ttk.Frame(self.win, padding=12)
        f.pack(fill="both", expand=True)
        width = max(20, min(max(len(entry.password), len(entry.username)) + 2, 60))

        # Read-only Entries instead of Labels: the text can be selected.
        # Each has a Copy button; see App.copy_username / copy_password.
        self.username_var = tk.StringVar(value=entry.username)
        self.password_var = tk.StringVar(value=entry.password)
        rows = (
            ("Username:", self.username_var, "TkDefaultFont",
             lambda: app.copy_username(entry.username)),
            ("Password:", self.password_var, "Courier 11",
             lambda: app.copy_password(entry.password)),
        )
        for row, (text, var, font, copy) in enumerate(rows):
            ttk.Label(f, text=text).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(f, textvariable=var, state="readonly", font=font, width=width).grid(
                row=row, column=1, sticky="we", padx=4, pady=2,
            )
            ttk.Button(f, text="Copy", command=copy).grid(row=row, column=2, pady=2)
        f.columnconfigure(1, weight=1)

        ttk.Label(
            f, foreground="gray",
            text="The password is already copied. It's cleared from the clipboard "
                 f"in {CLIPBOARD_CLEAR_SECONDS} s.",
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Button(f, text="Close", command=self.win.destroy).grid(
            row=3, column=0, columnspan=3, sticky="e", pady=(8, 0),
        )

        self.win.bind("<Escape>", lambda _e: self.win.destroy())
        self.win.bind("<Return>", lambda _e: self.win.destroy())
        self.win.focus_set()


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def run(vault_path: Path) -> None:
    """Open the unlock flow, then launch the main window."""
    # Tk() must exist before any dialogs — even simpledialog needs a root.
    root = tk.Tk()
    root.withdraw()  # hide the empty window during the unlock dialogs

    vault = _unlock_or_create(root, vault_path)

    root.deiconify()
    App(root, vault, vault_path)
    root.mainloop()
