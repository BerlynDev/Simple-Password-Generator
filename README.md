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
- **Passphrases** (diceware-style): random words from the
  [EFF Large Wordlist](https://www.eff.org/dice), e.g.
  `cradle-unwound-geology-stoic-reptile-clammy`. Six words ≈ 77.5 bits —
  as strong as a 12-character random password, but easy to remember and
  type. Ideal for the master password.
- **Entropy meter**: every generated password reports its strength in bits
  and a coarse label (weak / fair / strong / very_strong).
- **Weak master password warning** that says why: one of the 10,000
  most common passwords, or one with small changes (`Password1!`,
  `P@ssw0rd`, `Barcelona2024!`), a single dictionary word, a passphrase
  of only 2 to 4 words (6 are recommended), a keyboard sequence, a
  repeat, or simply too short. It warns, and lets you keep
  it: a heuristic shouldn't lock you out of your own choice. Applies to
  `init`, `change-master`, the KeePass export password, and the same
  steps in the GUI.
- **Encrypted vault** using Fernet (AES-128-CBC + HMAC-SHA256), with the
  key derived from the master password by **Argon2id** (64 MiB, 3 passes,
  4 lanes — RFC 9106's recommended settings). Argon2id is memory-hard:
  every guess needs 64 MiB of RAM, which takes away most of the
  advantage GPUs have at cracking passwords. Unlocking takes ~70 ms.
- **Automatic upgrade** of older vaults: vaults created with
  PBKDF2-HMAC-SHA256 still open, and are re-encrypted with Argon2id
  (same master password) the first time they're unlocked.
- **Accents work on any keyboard**: the master password is normalized
  to Unicode NFC before the key is derived, so a password with "ñ" or
  "é" unlocks the vault whether the system typed those as one character
  or as a letter plus an accent mark. Vaults from before this still
  open, and are re-keyed the first time they're unlocked.
- **Change the master password** (`change-master`, or Vault menu in the
  GUI): asks for the current one first, re-encrypts with a fresh salt,
  and warns if the new one looks weak.
- **Atomic, durable writes**: data is `fsync`ed to disk before the vault
  file is replaced, so a crash or power cut mid-save can't corrupt it.
- **Automatic backups**: the first save of each day keeps the vault as it
  was before it in a `backups` folder next to the vault (the last 10 days
  with changes). `pg backup <folder>` or *Vault → Back up to…* copies it
  anywhere else, like another disk. See [Backups](#backups).
- **CLI** (`python pg.py …`) for scripting and quick lookups.
- **GUI** (`python pg.py gui`) using Tkinter (zero extra dependencies).
  The password box always holds a fresh suggestion: one is ready when the
  window opens, and a new one replaces it after every Save, so two entries
  added one after the other never share a password by accident.
- **Clipboard auto-clear**: passwords copied from the GUI are wiped from
  the clipboard after 30 seconds (or when the window closes), unless
  you've copied something else since. On Windows they're also marked so
  they stay out of the clipboard history (`Win+V`) and aren't synced to
  other devices, the same opt-out KeePass uses. If another program is
  holding the clipboard, the GUI says so and copies nothing, rather than
  making a plain copy that would land in `Win+V`.
- **Copy buttons**: the *Show password* and *Edit* windows have a Copy
  button next to the username and the password.
- **Auto-lock**: after 5 minutes without keyboard or mouse activity (or
  Vault → Lock now, `Ctrl+L`) the GUI hides, closes any open dialogs,
  clears the clipboard, drops the decrypted vault from memory and asks
  for the master password again. Every change is saved as it's made, so
  locking loses nothing.
- **Search** in the GUI (`Ctrl+F`): filters the list by label or
  username as you type. Passwords and notes are deliberately not
  searched.
- **Sorting**: the list is A to Z by label (ignoring case). Click a
  column heading to sort by it, click again to reverse; ▲/▼ shows the
  current order. `pg list --sort created --reverse` does the same in the
  CLI. Only the view changes: the vault file keeps its order.
- **Site column**: the site from an entry's `URL: ...` notes line, without
  subdomains (`accounts.google.com/signin/...` shows as `google.com`), so
  sorting by it groups all accounts of one site. Imported logins have that
  line; add it by hand to others. Entries without one sort last.
- **No secrets on the command line**: master and entry passwords are
  always read from a hidden prompt, never from arguments, so they don't
  end up in shell history.
- **Import from your browser**: reads the passwords file exported by
  Brave, Chrome, Edge, Firefox, Safari and others, or by LastPass,
  Bitwarden or KeePassXC (`import-browser`, or Import… in the
  GUI), skipping logins you already have and pointing out accounts
  saved with a different password.
- **Export to KeePass (.kdbx)**, to use your passwords on Android with
  KeePassDX (or with KeePassXC, KeePass, Strongbox…). The file is
  encrypted with its own password and Argon2id.
- **Plaintext export** (Export… in the GUI) for migration to another
  tool, with an explicit warning before writing. It's a CSV in the
  browsers' format (`name,url,username,password,note`), so browsers,
  password managers and this app's own import can read it.
- **Safe with the GUI and `pg` open at once**: if another program saved
  the vault since this one read it, saving is refused instead of
  overwriting its changes. The GUI then loads the latest version (or,
  if the master password was changed elsewhere, asks for the new one)
  and asks you to redo your last change. The check and the write happen
  under an OS file lock (`vault.json.lock`, next to the vault), so two
  saves at the same instant are taken in turn rather than one being lost.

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
- A weak master password. Argon2id makes brute-force costly but not
  impossible. Pick a long passphrase.
- Memory inspection while the vault is unlocked.
- A modified copy of this app itself. You have to trust the binary you run.
- Coercion or physical access while the vault is open.

If you need a hardened, audited password manager, use a real one
(1Password, Bitwarden, KeePassXC). This project exists to learn the
mechanics; it is not a competitor.

## Install

Requires Python 3.13 or newer. From the project folder:

```
python -m pip install .
```

That installs two commands you can run from **any** folder:

- `pg` — the CLI (`pg init`, `pg add github`, `pg --version`, …).
- `pg-gui` — opens the GUI directly, without a console window.

`python -m pwgen …` works too, if the `Scripts` folder pip installs into
isn't on your `PATH` (pip warns you when it isn't). To uninstall:
`python -m pip uninstall simple-password-generator` (your vault is not
touched).

Prefer not to install? `python -m pip install -r requirements.txt` and
run `python pg.py …` from the project folder instead, as below.

For development (running the test suite):

```
python -m pip install -r requirements-dev.txt
```

## Running it

### Step 1 — open a real shell, not the Python REPL

The commands below run in PowerShell or Command Prompt — **not** inside
the Python interactive shell. Quick check:

| Prompt you see | Where you are        | Will `python pg.py gui` work? |
| -------------- | -------------------- | ----------------------------- |
| `PS C:\…>`     | PowerShell           | yes                           |
| `C:\…>`        | Command Prompt       | yes                           |
| `>>>`          | Inside Python (REPL) | **no** — type `exit()` first  |

### Step 2 — change into the project folder

```powershell
cd path\to\Simple-Password-Generator
```

(Wherever you cloned this repo.) `pg.py` only works when run from the
folder it lives in, because it imports the `pwgen/` package next to it.
If you installed with `pip install .`, skip this step and write `pg`
wherever the examples say `python pg.py`.

### Step 3 — run it

CLI — create a vault and add your first entry:

```powershell
python pg.py init                                     # one-time setup
python pg.py add github --username me --length 20     # add an entry
python pg.py list                                     # list all entries
python pg.py get github                               # show the password
python pg.py edit github --generate                   # rotate the password
python pg.py gen --show-strength                      # generate without saving
python pg.py gen --passphrase                         # 6 random words
python pg.py add wifi --words 5 --separator " "       # passphrase entry
python pg.py --help                                   # see every command
```

GUI — the same flow in a window (double-click a row to edit it,
`Ctrl+F` to search, `Ctrl+L` to lock):

```powershell
python pg.py gui
```

If `python` isn't recognised, try `py` instead — Windows ships with the
`py` launcher, which works even when `python` isn't on `PATH`.

The vault lives at `~/.pwgen/vault.json` by default (on Windows,
`C:\Users\<you>\.pwgen\vault.json`). Override with
`--vault C:\some\path.json` on any command.

### Running from VS Code

Open the project folder in VS Code, then `View → Terminal` (or `` Ctrl+` ``)
to open the integrated terminal. That terminal is already at the project
root and behaves like PowerShell — run `python pg.py gui` directly. The
Tkinter window opens as a separate OS window; it can't be embedded in
VS Code's UI.

### Running the standalone executable

Download `PasswordManager.exe` from the
[latest release](https://github.com/BerlynDev/Simple-Password-Generator/releases/latest),
or build it yourself (see [Building a Windows .exe](#building-a-windows-exe))
and double-click `dist\PasswordManager.exe`. No Python install required, no
terminal — straight to the unlock dialog. It uses the same default vault
as `python pg.py gui`.

The release `.exe` isn't code-signed, so Windows SmartScreen may say it
"protected your PC": choose *More info → Run anyway*. Before that, check
that the download wasn't altered: the release notes give its SHA-256, and
`Get-FileHash PasswordManager.exe` in PowerShell must print the same.
What changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## Building a Windows .exe

Install the build tool (kept separate from `requirements-dev.txt` so CI
doesn't download it on every run):

```powershell
python -m pip install -r requirements-build.txt
```

Then build:

```powershell
python -m PyInstaller --onefile --windowed --name PasswordManager gui_launcher.py
```

The output is `dist\PasswordManager.exe` (~13 MB). `--windowed` means no
console window behind the GUI. The build artifacts (`build/`, `dist/`,
`PasswordManager.spec`) are gitignored, so the binary stays out of
version control.

For later rebuilds after code changes, reuse the generated spec file:

```powershell
python -m PyInstaller PasswordManager.spec
```

`gui_launcher.py` exists because PyInstaller bundles **one** script and
runs it with no arguments — it can't pass the `gui` subcommand to
`pg.py`. The launcher goes straight into the GUI; `pg.py` keeps its CLI.

## Commands

| Command           | What it does                                              |
| ----------------- | --------------------------------------------------------- |
| `init`            | Create a new vault. Prompts for the master password twice |
| `change-master`   | Change the master password. Asks for the current one, then the new one twice. The old password stops working, and the automatic backups are replaced by one made with the new password |
| `add <label>`     | Generate a password and store it under `<label>`. Add `--password` to type your own instead (hidden prompt) |
| `list`            | Show all entries (passwords are NOT printed), A to Z by label; the last column is the site. `--sort site\|username\|length\|created` and `--reverse` change the order |
| `get <label>`     | Show the password of the entry with that label (case-insensitive). With part of a label it names the matching labels instead; `--search` shows the password of every entry whose label contains the text |
| `edit <label>`    | Change an entry. Only the flags you pass change: `--new-label`, `--username`, `--notes`, and either `--password` (hidden prompt) or `--generate` |
| `remove <label>`  | Delete the entry with that label                          |
| `gen`             | Generate a password, do not save                          |
| `import-browser <f>` | Import the passwords CSV exported by a browser or password manager (see [Moving from a browser](#moving-from-a-browsers-password-manager)) |
| `backup [<dest>]` | Copy the vault to a folder or file, e.g. on another disk. No password needed: it's the encrypted file. With no destination, lists the automatic backups. `--force` overwrites |
| `export-keepass <f>` | Export every entry to a KeePass `.kdbx` file. Asks for a password for the file. `--force` overwrites an existing file (see [Using it on Android](#using-it-on-android)) |
| `import-csv <f>`  | Import the legacy `SavedPws.csv` format (one pw per line). Passwords already in the vault are skipped, so importing twice adds nothing |
| `gui`             | Launch the Tkinter window                                 |

`add`, `gen` and `edit --generate` share the generation options:
`--length` and `--charset` for character passwords, or `--passphrase`,
`--words N` (4–20, default 6), `--separator` and `--capitalize` for
passphrases. Any passphrase option switches to passphrase mode.

Run `python pg.py <command> --help` for full flag reference.

**Labels are unique and case-insensitive.** `GitHub`, `github` and
` github ` all name the same entry, so `edit github` and `remove GITHUB`
both find it, and adding a second `github` is refused (use `edit`
instead). Vaults created before this rule may still contain duplicates;
they open normally, and you can rename the extras in the GUI.

## Backups

Forgetting the master password can't be fixed, but losing the file can:
keep backups.

- **Automatic**: the first time the vault is saved on a given day, the
  file as it was before that save is copied to `backups/vault-YYYY-MM-DD.json`
  next to the vault (`~/.pwgen/backups/` by default). The newest 10 are
  kept, so you can go back to how the vault was at the start of any of
  the last 10 days you changed it. `pg backup` (or *Vault → Automatic
  backups…*) lists them.
- **By hand**: `pg backup D:\` or *Vault → Back up to…* writes
  `vault-backup-YYYY-MM-DD.json` wherever you choose. The automatic ones
  are on the same disk as the vault, so keep one of these on another disk
  or a USB stick.

Every backup is the encrypted vault file, byte for byte. It opens with
the master password the vault had when it was made. That's why
`change-master` deletes the automatic backups and makes one new one with
the new password: otherwise the old password, maybe the one that leaked,
would still open a copy of everything. Backups made by hand can't be
reached, so replace them yourself after changing the password.

To restore one, close the app and copy the backup over the vault file:

```
Copy-Item ~\.pwgen\backups\vault-2026-12-13.json ~\.pwgen\vault.json
```

To look inside a backup without restoring it: `pg --vault <backup file> list`.

## Moving from a browser's password manager

Browsers can export their saved passwords to a CSV file, which this app
imports. These formats are supported:

| From | Notes |
| --- | --- |
| Brave, Chrome, Edge, Opera, Vivaldi, Arc | Same (Chromium) format |
| Firefox | |
| Safari, Apple Passwords | The *Title* becomes the label |
| KeePassXC | The *Title* becomes the label; groups are ignored |
| LastPass | Notes come from the *extra* column |
| Bitwarden | Only logins (notes and cards are skipped); the first URL of each login is kept |

Any other CSV with columns named `url`, `username` and `password` (in any
order and case) works too. A file without them is refused before the
master password is asked for.

1. **Export from the browser.**
   - Brave: `brave://password-manager/settings` → *Export passwords*.
   - Chrome: `chrome://password-manager/settings` → *Export passwords*.
   - Edge: *Settings → Passwords* → ⋯ → *Export passwords*.
   - Firefox: `about:logins` → ⋯ menu → *Export* option.

   Menu names change between browser versions; look for "export" in
   the browser's password settings.
2. **Import it:** `pg import-browser "Brave Passwords.csv"`, or the
   **Import…** button in the GUI.
3. **Check** with `pg list` that everything is there.
4. **Delete the CSV file and empty the Recycle Bin.** It holds every
   password in plain text. The app reminds you.
5. Optionally, delete the passwords saved in the browser and turn off
   its offer to save passwords.

How the import works:

- Each login becomes an entry labelled with the site (`github.com`). A
  second account on the same site gets `github.com-2`, and so on, since
  labels are unique.
- The site's URL and any browser note go in the entry's notes.
- Logins already in the vault (same site, username and password) are
  skipped, so importing the same file twice adds nothing.
- A login whose site and username are already saved with a **different
  password** (typically one you changed between two exports) is
  imported too, as `netflix.com-2`: the app can't tell which password is
  current. At the end it lists those pairs, e.g.
  `netflix.com-2 and netflix.com (user: me)`. Check which one works on
  the site and remove the other with `pg remove <label>` or the GUI.
- The file is checked before the master password is asked for, and the
  import is all or nothing: if anything fails, the vault is unchanged.

## Using it on Android

This app runs on a computer. To have your passwords on an Android phone,
with autofill in apps and browsers, export them to KeePass format and
open the file with [KeePassDX](https://www.keepassdx.com/) (free, open
source):

1. `pg export-keepass passwords.kdbx`, or **Vault → Export to KeePass
   (.kdbx)…** in the GUI. Choose a password for the file; reusing your
   master password is fine.
2. Copy `passwords.kdbx` to the phone (USB, or a synced folder such as
   Syncthing or a cloud drive — the file is encrypted, so that's safe).
3. In KeePassDX, open the file with that password, then enable it as
   the autofill service when it offers.

The export is a snapshot: changes made here don't reach the phone until
you export again (with `--force` to replace the old file), and changes
made in KeePassDX don't come back to this vault.

What's in the file: each entry's label (as the title), username,
password and notes, with creation and modification times. URLs saved by
the browser import go into KeePass's URL field, which autofill uses.
The file is KDBX 4: AES-256 with an Argon2id key using the same settings
as the vault, HMAC-authenticated blocks, and passwords additionally
protected inside the decrypted XML, as the format specifies. The tests
open every export with [pykeepass](https://github.com/libkeepass/pykeepass),
an independent KeePass implementation.

## Vault file format

```json
{
  "version": 1,
  "kdf": "argon2id",
  "iterations": 3,
  "memory_kib": 65536,
  "lanes": 4,
  "salt": "<base64>",
  "ciphertext": "<base64 Fernet token>"
}
```

Vaults from older versions have `"kdf": "pbkdf2-sha256"` and only
`"iterations": 600000`; they're upgraded on their next unlock. The KDF
settings are read from the file but validated against sane bounds first,
so a tampered file can't make the app allocate absurd amounts of memory.

The `ciphertext` decrypts to JSON of the form `{"entries": [...]}` where
each entry has `label`, `username`, `password`, `notes`, `created_at` and
`updated_at` (empty until the entry is first edited; vaults written before
this field existed load fine).

The `version` and `kdf` fields are deliberate: they're what let this
release move to Argon2id without breaking older vaults, and they'll let
future releases change settings the same way.

## Architecture

```
pwgen/
├── generator.py    Pure password and passphrase generation. Uses `secrets`.
├── wordlist.py     The EFF Large Wordlist (7776 words), for passphrases.
├── strength.py     Entropy estimation in bits; why a chosen password is weak.
├── common_passwords.py  The ~10,000 most common passwords (SecLists).
├── storage.py      Encrypted vault (Fernet + Argon2id; reads legacy PBKDF2).
├── backup.py       Daily automatic backups and copies made by hand.
├── importers.py    Reads browser password exports (Brave, Chrome, Edge, Firefox...)
│                   and writes the plaintext CSV export in the same format.
├── keepass.py      Writes KeePass (.kdbx 4) files, e.g. for KeePassDX on Android.
├── cli.py          argparse subcommands.
├── session.py      GUI logic without Tk: search filter, sorting, site
│                   names, idle timer.
├── clipboard.py    Windows clipboard copy kept out of Win+V history.
├── gui.py          Tkinter window. Wraps the same backend.
└── __main__.py     Makes `python -m pwgen` run the CLI.
tests/              pytest suite covering all of the above.
pyproject.toml      Packaging (`pip install .`, the `pg` commands) and tool config.
pg.py               Tiny CLI entry point, for running from a clone.
gui_launcher.py     GUI-only entry point, used to build the .exe.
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
(round-trip, wrong password, tampering detection), the browser import,
the KeePass export (each file is read back with pykeepass, installed by
`requirements-dev.txt`), and the CLI (end-to-end with mocked password
input). The GUI's password suggestions are tested on a real Tk window
(skipped where there's no display, such as the Linux CI runner); the
rest of the GUI is tested through the layers underneath it.

### Keeping dependencies safe

All the encryption goes through `cryptography`, so its security matters
as much as this code's:

- **Dependabot** (`.github/dependabot.yml`) opens a pull request each week
  when `cryptography`, a development tool or a GitHub Action has a new
  version. CI checks it before you merge.
- **Dependency audit** (`.github/workflows/audit.yml`) runs
  [pip-audit](https://pypi.org/project/pip-audit/) on `requirements.txt`
  against the public vulnerability databases, when the dependencies
  change and every Monday (a flaw can be published while the code stays
  the same). A red run means: update `cryptography`. To run it yourself:

  ```
  pip install -r requirements-audit.txt
  python -m pip_audit --requirement requirements.txt
  ```

## License

See [LICENSE](LICENSE).

The passphrase wordlist in `pwgen/wordlist.py` is the
[EFF Large Wordlist](https://www.eff.org/dice) by Joseph Bonneau,
Electronic Frontier Foundation (2016), used under
[CC BY 3.0](https://creativecommons.org/licenses/by/3.0/us/). The dice
numbers were removed; the words are unchanged.

The common-password list in `pwgen/common_passwords.py` is
`10k-most-common.txt` from
[SecLists](https://github.com/danielmiessler/SecLists) by Daniel
Miessler and contributors, used under the MIT License. 16 entries with
characters other than a-z and 0-9 were dropped.
