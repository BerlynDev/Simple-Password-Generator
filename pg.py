#!/usr/bin/env python
"""
Entry point for the password manager.

Usage:
    python pg.py <command> [options]
    python pg.py --help

This file stays tiny on purpose. All real logic is in pwgen/cli.py
so it can be imported and tested.
"""

from pwgen.cli import main

if __name__ == "__main__":
    main()
