"""Paths and token loading.

Tokens are only ever read from the environment or an interactive prompt.
Nothing in this module writes a token anywhere (SECURITY.md, rule 3).
"""

from __future__ import annotations

import getpass
import os
from pathlib import Path

# Local working folder for the database, the HTTP cache and scan summaries.
# It is listed in .gitignore because it holds real access data.
DEFAULT_HOME = Path(os.environ.get("ACCESSGUIDE_HOME", ".accessguide"))


def default_db_path() -> Path:
    """Where the SQLite database lives unless --db is given."""
    return DEFAULT_HOME / "accessguide.db"


def default_cache_dir() -> Path:
    """Where ETag cached API responses live."""
    return DEFAULT_HOME / "cache"


def default_scan_dir() -> Path:
    """Where the per scan summary JSON files are written."""
    return DEFAULT_HOME / "scans"


def load_token(env_var: str = "GITHUB_TOKEN", prompt: bool = True) -> str:
    """Return the scan token from the environment, or ask for it.

    The prompt uses getpass so the token is not echoed to the terminal.
    Raises SystemExit with a plain message if no token is available.
    """
    token = os.environ.get(env_var, "").strip()
    if not token and prompt:
        token = getpass.getpass(f"{env_var} (read only, input hidden): ").strip()
    if not token:
        raise SystemExit(
            f"No token found. Set {env_var} to a read only fine grained token. "
            "See SECURITY.md for the exact permissions."
        )
    return token


def token_kind(token: str) -> str:
    """Name the kind of GitHub token from its prefix.

    Fine grained tokens start with github_pat_. Classic tokens start with ghp_.
    Classic tokens cannot be limited to read only for repos, so the CLI warns
    when one is used.
    """
    if token.startswith("github_pat_"):
        return "fine_grained"
    if token.startswith("ghp_"):
        return "classic"
    return "other"
