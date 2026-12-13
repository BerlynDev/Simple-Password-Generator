# Changelog

All notable changes to this project. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.1.0] — 2026-12-13

The first published release. It includes everything since 1.0.0, which was
only ever installed from source.

### Added

- **Import from other password managers**: Brave, Chrome, Edge, Firefox,
  Safari, KeePassXC, LastPass and Bitwarden exports (`pg import-browser`).
  Accounts already stored are skipped, and accounts saved with a different
  password are pointed out (#11, #14, #15). `pg import-csv` (the old
  `SavedPws.csv`) skips passwords that are already stored (#21).
- **Export to KeePass (`.kdbx`)**, to use the vault on Android with apps
  such as KeePassDX (`pg export-keepass`, #12), and **real CSV export**
  (#18).
- **Automatic daily backups** in a `backups` folder next to the vault (the
  last 10 are kept), plus `pg backup` and *Vault → Back up to…* to copy the
  vault to another disk (#23).
- **Weak master password warning** that says why: a common password or a
  small variation of one, a single dictionary word, a keyboard sequence, a
  repeat, too short (#19), or a passphrase of only 2 to 4 words (#30).
- GUI: a Site column, Copy buttons, and sortable column headings;
  `pg list --sort` (#16, #17).
- Dependabot and a weekly `pip-audit` check of the dependencies (#22).

### Changed

- `pg get` shows the exact label only; `--search` lists close matches (#21).
- The GUI always suggests a fresh password and never reuses one after
  Save (#13).
- The master password is normalized (Unicode NFC), so the same password
  typed on different keyboards or systems unlocks the vault. Existing
  vaults are upgraded on the next unlock (#20).
- `cryptography` 51 or later is required (#29).

### Fixed

- Saving is refused if another program (the GUI or `pg`) changed the vault
  since it was loaded, instead of overwriting its changes (#18). The check
  and the write run under an OS file lock, so two saves at the same instant
  are taken in turn (#30).
- Copied passwords are kept out of the Windows clipboard history (Win+V)
  and cloud clipboard, including when a copy fails (#17, #20).

## [1.0.0]

Installable with `pip install .` (`pg` and `pg-gui` commands): an encrypted
vault (Fernet, keys derived with Argon2id), a CLI and a Tkinter GUI,
password and passphrase generation (EFF Large Wordlist), master password
changes, GUI search and auto-lock, and a standalone Windows `.exe` build.

[1.1.0]: https://github.com/BerlynDev/Simple-Password-Generator/releases/tag/v1.1.0
