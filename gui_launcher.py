"""
Standalone GUI entry point — used by PyInstaller to build PasswordManager.exe.

Why this file exists separately from pg.py:
PyInstaller bundles ONE script and runs it on launch. It can't pass
subcommands like `gui` to that script. So we ship a launcher that goes
straight into the GUI, while pg.py keeps its argparse interface for CLI
users.
"""

from pwgen.cli import DEFAULT_VAULT
from pwgen.gui import run

if __name__ == "__main__":
    run(DEFAULT_VAULT)
