"""
Command-line interface.

All commands route through `main(argv)`. The dispatcher is `argparse`
with subcommands — same pattern as `git`, `docker`, `pip`.

Vault location defaults to a per-user file under the home directory.
That puts it where backup tools can find it but outside the repo.
"""

import argparse
import getpass
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from pwgen import backup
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
)
from pwgen.keepass import export_kdbx
from pwgen.session import DEFAULT_SORT, SORT_KEYS, site_of, sort_entries
from pwgen.storage import (
    CorruptedVault,
    Entry,
    Vault,
    VaultChanged,
    VaultError,
    WrongMasterPassword,
)
from pwgen.strength import (
    classify,
    entropy_for_generated,
    entropy_for_passphrase,
    weakness,
)

# The name this project is installed under (`[project] name` in pyproject.toml).
DIST_NAME = "simple-password-generator"

# Default vault location: ~/.pwgen/vault.json (cross-platform via Path.home).
DEFAULT_VAULT = Path.home() / ".pwgen" / "vault.json"

# Map user-friendly CLI names to the Charset enum.
# We don't expose the enum's internal names directly — that's a leaky abstraction.
CHARSET_NAMES = {
    "alpha":    Charset.ALPHA_ONLY,
    "alphanum": Charset.LETTERS_DIGITS,
    "full":     Charset.FULL,
}

# Defaults for generated passwords (add, gen, edit --generate).
DEFAULT_LENGTH = 20
DEFAULT_CHARSET = "full"
DEFAULT_SEPARATOR = "-"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _read_secret(prompt: str = "Master password: ", *, confirm: bool = False) -> str:
    """
    Read a secret (master password or entry password) without echoing.

    Secrets are NEVER taken as command-line arguments: those end up in
    shell history and are visible to other processes (`ps`, Task Manager).

    `confirm=True` prompts twice and refuses to continue on mismatch —
    used during `init` so a typo doesn't lock the user out forever.
    """
    pw = getpass.getpass(prompt)
    if not pw:
        raise SystemExit("error: empty password")
    if confirm:
        again = getpass.getpass("Confirm: ")
        if pw != again:
            raise SystemExit("error: passwords don't match")
    return pw


def _warn_if_weak_master(password: str) -> None:
    """
    Print a warning (not an error) if a master password looks weak.

    The master password is the ONE secret protecting everything else, and
    Argon2id only slows guessing down; it can't save a guessable password.
    We warn instead of refusing because weakness() is a heuristic (it
    can't recognise names or dates, and may flag a strong password built
    around a common word), so a hard block would be wrong both ways.
    """
    reason = weakness(password)
    if reason:
        print(
            f"warning: this master password looks weak: {reason}. A passphrase "
            "of random words is much harder to crack and easy to remember; "
            "try `pg gen --passphrase`.",
            file=sys.stderr,
        )


def _length(value: str) -> int:
    """
    argparse `type=` for --length. Rejects bad values at parse time, so the
    user gets a clean usage error instead of a traceback from generate().
    """
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if n < MIN_LENGTH:
        raise argparse.ArgumentTypeError(f"must be at least {MIN_LENGTH}, got {n}")
    return n


def _words(value: str) -> int:
    """argparse `type=` for --words: an int in [MIN_WORDS, MAX_WORDS]."""
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if not MIN_WORDS <= n <= MAX_WORDS:
        raise argparse.ArgumentTypeError(
            f"must be between {MIN_WORDS} and {MAX_WORDS}, got {n}"
        )
    return n


def _separator(value: str) -> str:
    """argparse `type=` for --separator: no letters (they'd blur word boundaries)."""
    if any(c.isalpha() for c in value):
        raise argparse.ArgumentTypeError(f"can't contain letters, got {value!r}")
    return value


def _add_generation_options(parser: argparse.ArgumentParser) -> None:
    """
    The flags that control generated passwords, shared by add, edit and gen.

    All default to None (not to the real defaults) so we can tell "not
    given" apart from "given with the default value" — needed to reject
    combinations like --length together with --words.
    """
    g = parser.add_argument_group("password generation")
    g.add_argument(
        "--length", type=_length,
        help=f"Number of characters (default: {DEFAULT_LENGTH})",
    )
    g.add_argument(
        "--charset", choices=list(CHARSET_NAMES),
        help=f"Characters to use (default: {DEFAULT_CHARSET})",
    )
    g.add_argument(
        "--passphrase", action="store_true",
        help="Random words instead of characters, e.g. cradle-unwound-geology-stoic",
    )
    g.add_argument(
        "--words", type=_words,
        help=f"Words in the passphrase (default: {DEFAULT_WORDS}); implies --passphrase",
    )
    g.add_argument(
        "--separator", type=_separator,
        help=f"Between words (default: '{DEFAULT_SEPARATOR}'); implies --passphrase",
    )
    g.add_argument(
        "--capitalize", action="store_true",
        help="Capitalize each word (for sites that demand uppercase); implies --passphrase",
    )


def _wants_passphrase(args: argparse.Namespace) -> bool:
    return bool(
        args.passphrase or args.words is not None
        or args.separator is not None or args.capitalize
    )


def _generation_options_given(args: argparse.Namespace) -> bool:
    return _wants_passphrase(args) or args.length is not None or args.charset is not None


def _check_generation_options(args: argparse.Namespace) -> None:
    """Reject contradictory flags. Call BEFORE unlocking the vault (it's slow)."""
    if _wants_passphrase(args) and (args.length is not None or args.charset is not None):
        raise SystemExit(
            "error: --length/--charset are for character passwords; "
            "for a passphrase use --words/--separator/--capitalize"
        )


def _generate_from_args(args: argparse.Namespace) -> tuple[str, float]:
    """Generate a password as the flags describe. Returns (password, entropy bits)."""
    if _wants_passphrase(args):
        words = args.words or DEFAULT_WORDS
        separator = DEFAULT_SEPARATOR if args.separator is None else args.separator
        password = generate_passphrase(words, separator, args.capitalize)
        return password, entropy_for_passphrase(words)
    length = args.length or DEFAULT_LENGTH
    charset = CHARSET_NAMES[args.charset or DEFAULT_CHARSET]
    return generate(length, charset), entropy_for_generated(length, charset)


def _open_vault(args: argparse.Namespace) -> Vault:
    """Open the vault at args.vault, prompting for the master password."""
    if not args.vault.exists():
        raise SystemExit(f"error: no vault at {args.vault} (run `init` first)")
    master = _read_secret()
    try:
        v = Vault.open(args.vault, master)
    except WrongMasterPassword:
        raise SystemExit("error: wrong master password") from None
    except CorruptedVault as e:
        raise SystemExit(f"error: vault corrupted ({e})") from None
    _upgrade_kdf_if_needed(v, master)
    return v


def _upgrade_kdf_if_needed(v: Vault, master: str) -> None:
    """
    Re-encrypt an older vault (e.g. PBKDF2) with the current KDF (Argon2id),
    or one whose key came from a master password that wasn't normalized.

    Unlocking is the only moment we hold the master password, so that's
    when we upgrade. A failure here (e.g. disk full) isn't fatal: the
    vault stays as it was and the command carries on.
    """
    if not v.needs_kdf_upgrade:
        return
    old = v.kdf
    normalizing = v.needs_normalization
    try:
        v.upgrade_kdf(master)
    except (OSError, VaultChanged) as e:
        print(f"warning: could not upgrade the vault's encryption: {e}", file=sys.stderr)
        return
    if old != v.kdf:
        print(f"Upgraded vault key derivation: {old.name} -> {v.kdf.name}.", file=sys.stderr)
    if normalizing:
        print("Re-encrypted the vault so accented letters in the master password "
              "work the same on every keyboard and system.", file=sys.stderr)


# ---------------------------------------------------------------------------
# subcommand handlers
# ---------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> None:
    """Create a new empty vault."""
    if args.vault.exists():
        raise SystemExit(f"error: vault already exists at {args.vault}")
    args.vault.parent.mkdir(parents=True, exist_ok=True)

    print(f"Creating a new vault at {args.vault}", file=sys.stderr)
    print("Pick a master password — if lost, the vault cannot be recovered.",
          file=sys.stderr)
    master = _read_secret(confirm=True)
    _warn_if_weak_master(master)
    Vault.create(args.vault, master)
    print("Vault created.", file=sys.stderr)


def cmd_change_master(args: argparse.Namespace) -> None:
    """
    Re-encrypt the vault under a new master password.

    Asks for the CURRENT password first (by unlocking the vault), so
    someone at an unlocked terminal can't change it without knowing it.
    """
    v = _open_vault(args)       # prompts for, and verifies, the current password
    new = _read_secret("New master password: ", confirm=True)
    if v.check_master_password(new):
        raise SystemExit("error: the new master password is the same as the current one")
    _warn_if_weak_master(new)
    left = v.change_master_password(new)
    print(
        "Master password changed. The old one no longer opens this vault.",
        file=sys.stderr,
    )
    print(_backups_after_master_change(left), file=sys.stderr)


def _backups_after_master_change(left: list[Path]) -> str:
    """What happened to the backups after a master password change."""
    if left:
        names = "\n  ".join(str(p) for p in left)
        return (
            "warning: these automatic backups couldn't be deleted and still open "
            f"with the OLD password; delete them yourself:\n  {names}"
        )
    return (
        "The automatic backups were replaced by one made with the new password. "
        "Backups you made yourself (`pg backup`) still open with the old one: "
        "replace them with a new `pg backup`."
    )


def cmd_add(args: argparse.Namespace) -> None:
    """Add an entry. Generates a password unless --password is given."""
    if not args.label.strip():
        raise SystemExit("error: label cannot be empty")
    if args.password and _generation_options_given(args):
        raise SystemExit(
            "error: --password types your own password; "
            "generation options (--length, --words, ...) don't apply"
        )
    _check_generation_options(args)
    v = _open_vault(args)
    # Check BEFORE prompting for (or generating) the password, so the user
    # doesn't type a new password twice only to be told the label is taken.
    if v.has_label(args.label):
        raise SystemExit(
            f"error: an entry labelled '{args.label.strip()}' already exists "
            f"(use `edit` to change it)"
        )
    if args.password:
        password = _read_secret(f"Password for '{args.label}': ", confirm=True)
    else:
        password, _bits = _generate_from_args(args)
    entry = Entry(
        label=args.label,
        username=args.username or "",
        password=password,
        notes=args.notes or "",
    )
    v.add(entry)
    v.save()
    # Print the password to stdout so it can be piped/copied.
    # Confirmation goes to stderr to keep stdout clean for scripting.
    print(f"Added '{args.label.strip()}'.", file=sys.stderr)
    print(password)


def cmd_list(args: argparse.Namespace) -> None:
    """List all entries (label/username/length only — NOT passwords)."""
    v = _open_vault(args)
    entries = v.list_all()
    if not entries:
        print("(vault is empty)", file=sys.stderr)
        return
    rows = sort_entries(enumerate(entries), args.sort, args.reverse)
    # Plain TSV makes this easy to pipe into other tools.
    for _, e in rows:
        print(f"{e.label}\t{e.username}\tlen={e.length}\t{e.created_at}\t{site_of(e)}")


# How many similar labels `pg get` suggests when nothing has the exact label.
MAX_SUGGESTIONS = 10


def cmd_get(args: argparse.Namespace) -> None:
    """
    Show the entry with the given label (case-insensitive, whole label).
    With --search, show every entry whose label contains the text.

    Exact by default because this prints passwords: `pg get a` used to
    show the password of every entry with an "a" in its label.
    """
    v = _open_vault(args)
    if args.search:
        matches = v.find(args.label)
        if not matches:
            raise SystemExit(f"no entries match '{args.label}'")
    else:
        entries = v.list_all()
        matches = [entries[i] for i in v.indexes_of(args.label)]
        if not matches:
            raise SystemExit(_no_such_label(args.label, v.find(args.label)))
    for e in matches:
        print(f"label   : {e.label}")
        print(f"username: {e.username}")
        print(f"password: {e.password}")
        if e.notes:
            print(f"notes   : {e.notes}")
        print(f"created : {e.created_at}")
        if e.updated_at:
            print(f"updated : {e.updated_at}")
        print()


def _no_such_label(label: str, similar: list[Entry]) -> str:
    """The error for `pg get` with no exact match, naming similar labels."""
    message = f"no entry is labelled '{label}'"
    if not similar:
        return message
    names = sorted((e.label for e in similar), key=str.casefold)
    shown = ", ".join(names[:MAX_SUGGESTIONS])
    if len(names) > MAX_SUGGESTIONS:
        shown += f" and {len(names) - MAX_SUGGESTIONS} more"
    return (
        f"{message}. Labels containing it: {shown}\n"
        f"Use the full label, or `pg get --search {label}` to show them all."
    )


def cmd_edit(args: argparse.Namespace) -> None:
    """
    Change fields of the entry with the given label (case-insensitive).

    Only the flags you pass are changed. The new password, if any, comes
    from a hidden prompt (--password) or is generated (--generate) — never
    from the command line.
    """
    # Check the flags BEFORE the slow master-password unlock, so mistakes
    # fail instantly.
    if _generation_options_given(args) and not args.generate:
        raise SystemExit(
            "error: generation options (--length, --words, ...) "
            "only apply together with --generate"
        )
    _check_generation_options(args)
    if not any([
        args.new_label is not None, args.username is not None,
        args.notes is not None, args.password, args.generate,
    ]):
        raise SystemExit(
            "error: nothing to change "
            "(use --new-label, --username, --notes, --password or --generate)"
        )

    v = _open_vault(args)
    indexes = v.indexes_of(args.label)
    if not indexes:
        raise SystemExit(f"error: no entry with label '{args.label}'")
    if len(indexes) > 1:
        # Only possible in vaults created before labels had to be unique.
        # Editing "one of them" at random would be worse than refusing.
        raise SystemExit(
            f"error: {len(indexes)} entries are labelled '{args.label}' "
            "(from before labels had to be unique); rename them in the GUI first"
        )

    new_password: str | None = None
    if args.password:
        new_password = _read_secret(f"New password for '{args.label}': ", confirm=True)
    elif args.generate:
        new_password, _bits = _generate_from_args(args)

    try:
        updated = v.update_at(
            indexes[0],
            label=args.new_label,
            username=args.username,
            password=new_password,
            notes=args.notes,
        )
    except ValueError as e:     # empty label, or values identical to current
        raise SystemExit(f"error: {e}") from None
    v.save()

    print(f"Updated '{updated.label}'.", file=sys.stderr)
    if args.generate:
        # Same convention as `add`: a generated password goes to stdout.
        print(new_password)


def cmd_remove(args: argparse.Namespace) -> None:
    """Remove the entry with the given label (case-insensitive)."""
    v = _open_vault(args)
    n = v.remove(args.label)
    if n == 0:
        raise SystemExit(f"no entries with label '{args.label}'")
    v.save()
    print(f"Removed {n} entry/entries.", file=sys.stderr)


def cmd_gen(args: argparse.Namespace) -> None:
    """Generate a password without saving (replacement for the original PG-1.py)."""
    _check_generation_options(args)
    pw, bits = _generate_from_args(args)
    print(pw)  # stdout: the data
    if args.show_strength:
        # stderr: the metadata
        print(f"# {bits:.1f} bits ({classify(bits).value})", file=sys.stderr)


def cmd_gui(args: argparse.Namespace) -> None:
    """Launch the Tkinter GUI. Imported lazily so headless CLI use doesn't pay the import cost."""
    from pwgen.gui import run
    run(args.vault)


def cmd_import_csv(args: argparse.Namespace) -> None:
    """
    Import passwords from the legacy SavedPws.csv format
    (one password per line, no metadata).

    Passwords already in the vault (from an earlier import, or under any
    other label) are skipped, so importing the same file twice adds
    nothing. Only the file's name goes in the notes, not its full path,
    which would reveal your folders (and often your user name).
    """
    # Read the file BEFORE asking for the master password, so a typo in the
    # path fails immediately instead of after a slow unlock.
    try:
        lines = args.csv.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise SystemExit(f"error: cannot read {args.csv}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise SystemExit(f"error: {args.csv} is not a UTF-8 text file") from None

    # dict.fromkeys: drop repeated lines, keep the file's order.
    passwords = list(dict.fromkeys(line.strip() for line in lines if line.strip()))
    v = _open_vault(args)
    stored = {e.password for e in v.list_all()}
    new = [p for p in passwords if p not in stored]
    # Labels must be unique, so continue numbering after any existing
    # imported-N (e.g. from another file imported before).
    n = 1
    for password in new:
        while v.has_label(f"imported-{n}"):
            n += 1
        v.add(Entry(
            label=f"imported-{n}",
            password=password,
            notes=f"imported from {args.csv.name}",
        ))
    if new:
        v.save()
    message = f"Imported {len(new)} password(s)."
    if len(new) < len(passwords):
        message += f" Skipped {len(passwords) - len(new)} already in the vault."
    print(message, file=sys.stderr)


def cmd_import_browser(args: argparse.Namespace) -> None:
    """
    Import the passwords CSV exported by a browser or a password manager
    (see pwgen.importers for the formats).
    """
    # Read and check the file BEFORE asking for the master password.
    # utf-8-sig: also accepts a file that starts with a byte order mark.
    try:
        text = args.csv.read_text(encoding="utf-8-sig")
    except OSError as e:
        raise SystemExit(f"error: cannot read {args.csv}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise SystemExit(f"error: {args.csv} is not a UTF-8 text file") from None
    try:
        logins = parse_browser_csv(text)
    except BrowserCsvError as e:
        raise SystemExit(f"error: {args.csv}: {e}") from None
    if not logins:
        raise SystemExit(f"error: no passwords found in {args.csv}")

    v = _open_vault(args)
    plan = plan_import(logins, v.list_all())
    if plan.entries:
        v.import_entries(plan.entries)   # all or nothing

    print(f"Imported {len(plan.entries)} password(s).", file=sys.stderr)
    if plan.duplicates:
        print(f"Skipped {plan.duplicates} already in the vault.", file=sys.stderr)
    if plan.conflicts:
        print(
            f"\n{len(plan.conflicts)} account(s) were already saved with a different "
            "password. Both were kept: check which one works on the site, then "
            "remove the other with `pg remove <label>`:",
            file=sys.stderr,
        )
        for line in describe_conflicts(plan.conflicts):
            print(f"  {line}", file=sys.stderr)
        print(file=sys.stderr)
    print(
        f"Now delete {args.csv} (and empty the Recycle Bin): "
        "it contains your passwords in plain text.",
        file=sys.stderr,
    )


def cmd_backup(args: argparse.Namespace) -> None:
    """
    Copy the vault to a folder or file (e.g. on another disk), or with no
    destination, list the automatic backups.

    No master password needed: the copy is the encrypted file itself.
    """
    if args.destination is None:
        _list_backups(args.vault)
        return
    try:
        copy = backup.copy_to(args.vault, args.destination, overwrite=args.force)
    except CorruptedVault as e:
        raise SystemExit(f"error: the vault can't be backed up ({e})") from None
    except FileExistsError as e:
        raise SystemExit(f"error: {e} (use --force to overwrite it)") from None
    except OSError as e:
        raise SystemExit(f"error: cannot write the backup: {e}") from None
    print(
        f"Backed up to {copy}. It opens with your current master password; "
        "after changing it, make a new backup.",
        file=sys.stderr,
    )


def _list_backups(vault: Path) -> None:
    """`pg backup` with no destination: where the automatic backups are."""
    found = backup.list_backups(vault)
    folder = backup.backups_dir(vault)
    if not found:
        print(f"No automatic backups yet. The first save of each day keeps one in {folder}.",
              file=sys.stderr)
        return
    print(f"Automatic backups in {folder} (newest first):")
    for path in found:
        print(f"  {path.name}")
    print(
        f"\nEach is the vault as it was before the first change of that day "
        f"(the last {backup.BACKUPS_TO_KEEP} days with changes are kept). To go "
        "back to one, close the app and copy it over the vault file.",
        file=sys.stderr,
    )


def cmd_export_keepass(args: argparse.Namespace) -> None:
    """
    Write every entry to a KeePass (.kdbx) file, e.g. to use them on a
    phone with KeePassDX.
    """
    # Checked before unlocking: overwriting a file by accident (maybe an
    # existing KeePass database) would lose whatever it held.
    if args.file.exists() and not args.force:
        raise SystemExit(f"error: {args.file} already exists (use --force to overwrite it)")

    v = _open_vault(args)
    password = _read_secret(
        "Password for the KeePass file (may be your master password): ", confirm=True,
    )
    reason = weakness(password)
    if reason:
        print(
            f"warning: this password looks weak: {reason}. It protects a copy "
            "of every password you have.",
            file=sys.stderr,
        )
    entries = v.list_all()
    export_kdbx(args.file, entries, password)
    print(
        f"Exported {len(entries)} password(s) to {args.file}. Open it with "
        "KeePassDX (Android), KeePassXC or KeePass. It's encrypted, so it's "
        "fine to sync, but it won't update when this vault changes.",
        file=sys.stderr,
    )


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def _version() -> str:
    """The installed version, read from the package metadata pip wrote.

    Running `python pg.py` from a clone without `pip install .` has no
    metadata, so there's no version to report.
    """
    try:
        return version(DIST_NAME)
    except PackageNotFoundError:
        return "(not installed; run `pip install .` to get a version)"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pg",
        description="Encrypted password manager",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    p.add_argument(
        "--vault",
        type=Path,
        default=DEFAULT_VAULT,
        help=f"Vault file path (default: {DEFAULT_VAULT})",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # init
    s = sub.add_parser("init", help="Create a new vault")
    s.set_defaults(func=cmd_init)

    # add
    s = sub.add_parser("add", help="Add a new entry (generates a password)")
    s.add_argument("label", help="A name for this entry, e.g. 'github'")
    s.add_argument("--username", help="Username for this account")
    s.add_argument(
        "--password",
        action="store_true",
        help="Type your own password (hidden prompt) instead of generating one",
    )
    s.add_argument("--notes")
    _add_generation_options(s)
    s.set_defaults(func=cmd_add)

    # edit
    s = sub.add_parser(
        "edit",
        help="Change an entry (label is case-insensitive); only the given fields change",
    )
    s.add_argument("label", help="Current label of the entry")
    s.add_argument("--new-label", help="Rename the entry")
    s.add_argument("--username", help="New username ('' to clear)")
    s.add_argument("--notes", help="New notes ('' to clear)")
    pw = s.add_mutually_exclusive_group()
    pw.add_argument(
        "--password",
        action="store_true",
        help="Type a new password (hidden prompt)",
    )
    pw.add_argument(
        "--generate",
        action="store_true",
        help="Replace the password with a newly generated one",
    )
    _add_generation_options(s)
    s.set_defaults(func=cmd_edit)

    # change-master
    s = sub.add_parser(
        "change-master",
        help="Change the master password (re-encrypts the vault)",
    )
    s.set_defaults(func=cmd_change_master)

    # list
    s = sub.add_parser("list", help="List entries (passwords NOT shown)")
    s.add_argument(
        "--sort", choices=SORT_KEYS, default=DEFAULT_SORT,
        help=f"Order of the list (default: {DEFAULT_SORT}, A to Z ignoring case; "
             "created: oldest first; site: the site in the entry's 'URL: ...' "
             "notes line, entries without one last)",
    )
    s.add_argument("--reverse", action="store_true", help="Reverse the order")
    s.set_defaults(func=cmd_list)

    # get
    s = sub.add_parser(
        "get", help="Show the entry with the given label (case-insensitive)",
    )
    s.add_argument("label", help="The whole label, or part of it with --search")
    s.add_argument(
        "--search", action="store_true",
        help="Show every entry whose label contains <label>",
    )
    s.set_defaults(func=cmd_get)

    # remove
    s = sub.add_parser("remove", help="Remove the entry with the given label (case-insensitive)")
    s.add_argument("label")
    s.set_defaults(func=cmd_remove)

    # gen
    s = sub.add_parser("gen", help="Generate a password without saving it")
    _add_generation_options(s)
    s.add_argument(
        "--show-strength",
        action="store_true",
        help="Also print entropy estimate to stderr",
    )
    s.set_defaults(func=cmd_gen)

    # import-csv
    s = sub.add_parser("import-csv", help="Import the legacy SavedPws.csv")
    s.add_argument("csv", type=Path)
    s.set_defaults(func=cmd_import_csv)

    # import-browser
    s = sub.add_parser(
        "import-browser",
        help="Import the passwords CSV exported by a browser (Brave, Chrome, Edge, "
             "Firefox, Safari...) or by LastPass, Bitwarden or KeePassXC",
    )
    s.add_argument("csv", type=Path, help="The exported CSV file")
    s.set_defaults(func=cmd_import_browser)

    # export-keepass
    s = sub.add_parser(
        "export-keepass",
        help="Export all entries to a KeePass (.kdbx) file, e.g. for KeePassDX on Android",
    )
    s.add_argument("file", type=Path, help="The .kdbx file to create")
    s.add_argument("--force", action="store_true", help="Overwrite the file if it exists")
    s.set_defaults(func=cmd_export_keepass)

    # backup
    s = sub.add_parser(
        "backup",
        help="Copy the vault to a folder or file (e.g. another disk); "
             "with no destination, list the automatic backups",
    )
    s.add_argument(
        "destination", type=Path, nargs="?",
        help="A folder (the copy is named vault-backup-<date>.json) or a file",
    )
    s.add_argument("--force", action="store_true", help="Overwrite the file if it exists")
    s.set_defaults(func=cmd_backup)

    # gui
    s = sub.add_parser("gui", help="Launch the Tkinter GUI")
    s.set_defaults(func=cmd_gui)

    return p


def main(argv: list[str] | None = None) -> None:
    """Entry point. argv=None means use sys.argv[1:]."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except VaultError as e:
        # Anything vault-related that a handler didn't already turn into a
        # friendly message (e.g. "vault file already exists").
        raise SystemExit(f"error: {e}") from None
    except OSError as e:
        # Disk full, permission denied, etc. while saving the vault.
        raise SystemExit(f"error: {e}") from None


def gui_main() -> None:
    """Entry point for the `pg-gui` command: straight into the GUI, no console."""
    from pwgen.gui import run

    run(DEFAULT_VAULT)
