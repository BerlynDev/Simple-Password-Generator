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
from pathlib import Path

from pwgen.generator import generate, Charset
from pwgen.storage import (
    Vault,
    Entry,
    WrongMasterPassword,
    CorruptedVault,
    VaultError,
)
from pwgen.strength import entropy_for_generated, classify


# Default vault location: ~/.pwgen/vault.json (cross-platform via Path.home).
DEFAULT_VAULT = Path.home() / ".pwgen" / "vault.json"

# Map user-friendly CLI names to the Charset enum.
# We don't expose the enum's internal names directly — that's a leaky abstraction.
CHARSET_NAMES = {
    "alpha":    Charset.ALPHA_ONLY,
    "alphanum": Charset.LETTERS_DIGITS,
    "full":     Charset.FULL,
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _read_master(prompt: str = "Master password: ", *, confirm: bool = False) -> str:
    """
    Read a master password from the terminal without echoing.

    `confirm=True` prompts twice and refuses to continue on mismatch —
    used during `init` so a typo doesn't lock the user out forever.
    """
    pw = getpass.getpass(prompt)
    if not pw:
        raise SystemExit("error: empty master password")
    if confirm:
        again = getpass.getpass("Confirm: ")
        if pw != again:
            raise SystemExit("error: passwords don't match")
    return pw


def _open_vault(args: argparse.Namespace) -> Vault:
    """Open the vault at args.vault, prompting for the master password."""
    if not args.vault.exists():
        raise SystemExit(f"error: no vault at {args.vault} (run `init` first)")
    master = _read_master()
    try:
        return Vault.open(args.vault, master)
    except WrongMasterPassword:
        raise SystemExit("error: wrong master password")
    except CorruptedVault as e:
        raise SystemExit(f"error: vault corrupted ({e})")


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
    master = _read_master(confirm=True)
    Vault.create(args.vault, master)
    print("Vault created.", file=sys.stderr)


def cmd_add(args: argparse.Namespace) -> None:
    """Add an entry. Generates a password unless --password is given."""
    v = _open_vault(args)
    if args.password:
        password = args.password
    else:
        password = generate(args.length, CHARSET_NAMES[args.charset])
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
    print(f"Added '{args.label}'.", file=sys.stderr)
    print(password)


def cmd_list(args: argparse.Namespace) -> None:
    """List all entries (label/username/length only — NOT passwords)."""
    v = _open_vault(args)
    entries = v.list_all()
    if not entries:
        print("(vault is empty)", file=sys.stderr)
        return
    # Plain TSV makes this easy to pipe into other tools.
    for e in entries:
        print(f"{e.label}\t{e.username}\tlen={e.length}\t{e.created_at}")


def cmd_get(args: argparse.Namespace) -> None:
    """Show entries matching `label` by substring (case-insensitive)."""
    v = _open_vault(args)
    matches = v.find(args.label)
    if not matches:
        raise SystemExit(f"no entries match '{args.label}'")
    for e in matches:
        print(f"label   : {e.label}")
        print(f"username: {e.username}")
        print(f"password: {e.password}")
        if e.notes:
            print(f"notes   : {e.notes}")
        print(f"created : {e.created_at}")
        print()


def cmd_remove(args: argparse.Namespace) -> None:
    """Remove all entries with an EXACT matching label."""
    v = _open_vault(args)
    n = v.remove(args.label)
    if n == 0:
        raise SystemExit(f"no entries with label '{args.label}'")
    v.save()
    print(f"Removed {n} entry/entries.", file=sys.stderr)


def cmd_gen(args: argparse.Namespace) -> None:
    """Generate a password without saving (replacement for the original PG-1.py)."""
    pw = generate(args.length, CHARSET_NAMES[args.charset])
    print(pw)  # stdout: the data
    if args.show_strength:
        bits = entropy_for_generated(args.length, CHARSET_NAMES[args.charset])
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
    """
    v = _open_vault(args)
    n = 0
    with open(args.csv, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            v.add(Entry(
                label=f"imported-{n+1}",
                password=line,
                notes=f"imported from {args.csv}",
            ))
            n += 1
    v.save()
    print(f"Imported {n} password(s).", file=sys.stderr)


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pg",
        description="Encrypted password manager",
    )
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
    s.add_argument("--length", type=int, default=20)
    s.add_argument("--charset", choices=list(CHARSET_NAMES), default="full")
    s.add_argument("--password", help="Use this password instead of generating one")
    s.add_argument("--notes")
    s.set_defaults(func=cmd_add)

    # list
    s = sub.add_parser("list", help="List entries (passwords NOT shown)")
    s.set_defaults(func=cmd_list)

    # get
    s = sub.add_parser("get", help="Show entries matching <label> (substring search)")
    s.add_argument("label")
    s.set_defaults(func=cmd_get)

    # remove
    s = sub.add_parser("remove", help="Remove entries with the given label (exact match)")
    s.add_argument("label")
    s.set_defaults(func=cmd_remove)

    # gen
    s = sub.add_parser("gen", help="Generate a password without saving it")
    s.add_argument("--length", type=int, default=20)
    s.add_argument("--charset", choices=list(CHARSET_NAMES), default="full")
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

    # gui
    s = sub.add_parser("gui", help="Launch the Tkinter GUI")
    s.set_defaults(func=cmd_gui)

    return p


def main(argv: list[str] | None = None) -> None:
    """Entry point. argv=None means use sys.argv[1:]."""
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
