# Password Manager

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
- **Atomic writes**: a crash mid-save can't corrupt the vault.
- **CLI** (`python pg.py …`) for scripting and quick lookups.
- **GUI** (`python pg.py gui`) using Tkinter (zero extra dependencies).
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
```

Or use the GUI for the same flow:

```
python pg.py gui
```

The vault lives at `~/.pwgen/vault.json` by default. Override with
`--vault /some/path.json` on any command.

## Commands

| Command           | What it does                                              |
| ----------------- | --------------------------------------------------------- |
| `init`            | Create a new vault. Prompts for the master password twice |
| `add <label>`     | Generate a password and store it under `<label>`          |
| `list`            | Show all entries (passwords are NOT printed)              |
| `get <label>`     | Show the password for entries matching `<label>`          |
| `remove <label>`  | Delete entries with an exact label match                  |
| `gen`             | Generate a password, do not save                          |
| `import-csv <f>`  | Import the legacy `SavedPws.csv` format (one pw per line) |
| `gui`             | Launch the Tkinter window                                 |

Run `python pg.py <command> --help` for full flag reference.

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
each entry has `label`, `username`, `password`, `notes`, `created_at`.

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
tests/              pytest suite — 39 tests covering all of the above.
pg.py               Tiny entry point.
```

Each module is independent: the generator knows nothing about storage,
storage knows nothing about UI, the GUI knows nothing about argparse.
That's why the test suite is straightforward and adding features is local.

## Development

Run the test suite:

```
python -m pytest tests/ -v
```

Tests cover the generator, the strength meter, the encrypted vault
(round-trip, wrong password, tampering detection), and the CLI
(end-to-end with mocked password input). The GUI is intentionally
not tested at the widget level — the layers underneath are.

## License

See [LICENSE](LICENSE).
