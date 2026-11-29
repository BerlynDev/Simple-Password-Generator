# Password Manager

[![CI](https://github.com/BerlynDev/Simple-Password-Generator/actions/workflows/ci.yml/badge.svg)](https://github.com/BerlynDev/Simple-Password-Generator/actions/workflows/ci.yml)

A small, single-user password manager. Generates strong passwords and stores
them in a single encrypted file. CLI and GUI included.

Built with Python 3.13 + the `cryptography` library. No telemetry, no cloud,
no server — your vault is one file on your machine.

## Features

- **Cryptographically secure password generation** using Python's `secrets`
  module (not `random`).
- **Three character sets**: alphabetic only, alphanumeric, full ASCII with
  punctuation. Choose at generation time.
- **Entropy meter**: every generated password reports its strength in bits
  and a coarse label (weak / fair / strong / very_strong).
- **Encrypted vault** using Fernet (AES-128-CBC + HMAC-SHA256) with
  PBKDF2-HMAC-SHA256 key derivation at 600 000 iterations.
- **Atomic, durable writes**: data is `fsync`ed to disk before the vault
  file is replaced, so a crash or power cut mid-save can't corrupt it.
- **CLI** (`python pg.py …`) for scripting and quick lookups.
- **GUI** (`python pg.py gui`) using Tkinter (zero extra dependencies).
- **Clipboard auto-clear**: passwords copied from the GUI are wiped from
  the clipboard after 30 seconds (or when the window closes), unless
  you've copied something else since.
- **No secrets on the command line**: master and entry passwords are
  always read from a hidden prompt, never from arguments, so they don't
  end up in shell history.
- **Plaintext export** for migration to another tool, with an explicit
  warning before writing.

## Threat model — read this before trusting it

Being explicit is more important than being reassuring.

This protects against:
- A stolen laptop or disk image leaking your passwords.
- The vault file ending up in a backup, cloud sync folder, or git history.
- Another user on a shared machine reading the file directly.

This does **not** protect against:
- Malware or a keylogger running on your machine while the app is open.
  The master password is in memory, and is read from the keyboard like
  any other input.
- A weak master password. PBKDF2 makes brute-force costly but not
  impossible. Pick a long passphrase.
- Memory inspection while the vault is unlocked.
- A modified copy of this app itself. You have to trust the binary you run.
- Coercion or physical access while the vault is open.

If you need a hardened, audited password manager, use a real one
(1Password, Bitwarden, KeePassXC). This project exists to learn the
mechanics; it is not a competitor.

## Install

Requires Python 3.13 or newer.

```
python -m pip install -r requirements.txt
```

For development (running the test suite):

```
python -m pip install -r requirements-dev.txt
```

## Quickstart

Create a vault and add your first entry:

```
python pg.py init
python pg.py add github --username me --length 20
python pg.py list
python pg.py get github
python pg.py edit github --generate      # rotate the password
```

Or use the GUI for the same flow (double-click a row to edit it):

```
python pg.py gui
```

The vault lives at `~/.pwgen/vault.json` by default. Override with
`--vault /some/path.json` on any command.

## Commands

| Command           | What it does                                              |
| ----------------- | --------------------------------------------------------- |
| `init`            | Create a new vault. Prompts for the master password twice |
| `add <label>`     | Generate a password and store it under `<label>`. Add `--password` to type your own instead (hidden prompt) |
| `list`            | Show all entries (passwords are NOT printed)              |
| `get <text>`      | Show the password for every entry whose label contains `<text>` |
| `edit <label>`    | Change an entry. Only the flags you pass change: `--new-label`, `--username`, `--notes`, and either `--password` (hidden prompt) or `--generate` |
| `remove <label>`  | Delete the entry with that label                          |
| `gen`             | Generate a password, do not save                          |
| `import-csv <f>`  | Import the legacy `SavedPws.csv` format (one pw per line) |
| `gui`             | Launch the Tkinter window                                 |

Run `python pg.py <command> --help` for full flag reference.

**Labels are unique and case-insensitive.** `GitHub`, `github` and
` github ` all name the same entry, so `edit github` and `remove GITHUB`
both find it, and adding a second `github` is refused (use `edit`
instead). Vaults created before this rule may still contain duplicates;
they open normally, and you can rename the extras in the GUI.

## Vault file format

```json
{
  "version": 1,
  "kdf": "pbkdf2-sha256",
  "iterations": 600000,
  "salt": "<base64>",
  "ciphertext": "<base64 Fernet token>"
}
```

The `ciphertext` decrypts to JSON of the form `{"entries": [...]}` where
each entry has `label`, `username`, `password`, `notes`, `created_at` and
`updated_at` (empty until the entry is first edited; vaults written before
this field existed load fine).

The `version` and `kdf` fields are deliberate: they let a future release
add Argon2id support without breaking older vaults.

## Architecture

```
pwgen/
├── generator.py    Pure password generation. Uses `secrets`.
├── strength.py     Entropy estimation in bits.
├── storage.py      Encrypted vault (Fernet + PBKDF2).
├── cli.py          argparse subcommands.
└── gui.py          Tkinter window. Wraps the same backend.
tests/              pytest suite — 91 tests covering all of the above.
pg.py               Tiny entry point.
```

Each module is independent: the generator knows nothing about storage,
storage knows nothing about UI, the GUI knows nothing about argparse.
That's why the test suite is straightforward and adding features is local.

## Development

Run the test suite and the same checks CI runs:

```
python -m pytest -v
python -m ruff check .
python -m mypy
```

GitHub Actions (`.github/workflows/ci.yml`) runs all three on every push
and pull request, with tests on both Ubuntu and Windows. Tool settings
live in `pyproject.toml`.

Tests cover the generator, the strength meter, the encrypted vault
(round-trip, wrong password, tampering detection), and the CLI
(end-to-end with mocked password input). The GUI is intentionally
not tested at the widget level — the layers underneath are.

## License

See [LICENSE](LICENSE).
