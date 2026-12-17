"""`accessguide` command.

Phase 1 commands:
  accessguide scan          scan the account that owns the token
  accessguide scans         list scans saved in the database
  accessguide summary ID    print the counts for one saved scan

Later phases add report, review and apply.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from sqlalchemy import select

from accessguide import __version__
from accessguide.config import default_cache_dir, default_db_path, default_scan_dir, load_token, token_kind
from accessguide.connectors.github.cache import ResponseCache
from accessguide.connectors.github.client import GitHubClient, GitHubError
from accessguide.connectors.github.scanner import AccountScanner, scan_summary
from accessguide.db import init_db, make_engine, session_factory
from accessguide.model.schema import Scan
from accessguide.redact import install_redaction


def _print_summary(summary: dict) -> None:
    """Print a scan summary as aligned plain text."""
    def section(title: str, data: dict) -> None:
        print(f"\n{title}")
        if not data:
            print("  (none)")
        for key, value in sorted(data.items(), key=lambda kv: (-kv[1], kv[0]) if isinstance(kv[1], int) else (0, kv[0])):
            print(f"  {key:<50} {value}")

    print(f"Scan {summary['scan_id']}: {summary['status']}, {summary['duration_seconds']} s")
    print(f"Repos: {summary['repos']} ({summary['repos_archived']} archived, {summary['repos_forked']} forks)")
    print(f"Pending invitations: {summary['pending_invitations']}")
    section("Identities by kind", summary["identities_by_kind"])
    section("Access edges by path", summary["edges_by_path"])
    section("Access edges by level", summary["edges_by_level"])
    section("Activity rows by kind", summary["activity_rows_by_kind"])
    section("Default branch protection", summary["default_branch_protection"])
    print("\nAPI cost")
    print(f"  requests sent                                      {summary['api_requests']}")
    print(f"  of which GraphQL                                   {summary['graphql_requests']}")
    print(f"  answered from cache (304)                          {summary['not_modified_304']}")
    print(f"  rate limit remaining                               {summary['rate_limit_remaining']}")
    section("Skipped endpoints (status)", summary["skipped_endpoints"])
    section("Permissions GitHub reported per endpoint", summary["accepted_permissions"])


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan the authenticated account and save it to the database."""
    token = load_token()
    if token_kind(token) == "classic":
        print("Warning: this is a classic token. Classic tokens with the repo scope can write. "
              "Use a read only fine grained token (SECURITY.md).", file=sys.stderr)

    engine = make_engine(args.db)
    init_db(engine)
    Session = session_factory(engine)
    cache = None if args.no_cache else ResponseCache(default_cache_dir())
    client = GitHubClient(token, cache=cache)
    del token  # the client holds it in memory; nothing else needs it

    progress = (lambda msg: print(msg, file=sys.stderr)) if not args.quiet else None
    with Session() as session:
        try:
            scan = AccountScanner(client, session, progress=progress, repo_limit=args.limit,
                                  include_forks=not args.skip_forks).run()
        except GitHubError as err:
            # Most often a bad or expired token on the very first call.
            print(f"Scan failed: {err}", file=sys.stderr)
            if err.status == 401:
                print("The token was rejected. Check that it is valid and not expired.", file=sys.stderr)
            return 1
        finally:
            client.close()
        summary = scan_summary(session, scan)

    _print_summary(summary)
    out_dir = Path(args.out) if args.out else default_scan_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"scan_{summary['scan_id']}_summary.json"
    out_file.write_text(json.dumps(summary, indent=2))
    print(f"\nSaved counts to {out_file} (contains no names).")
    return 0


def cmd_scans(args: argparse.Namespace) -> int:
    """List saved scans."""
    engine = make_engine(args.db)
    init_db(engine)
    with session_factory(engine)() as session:
        for scan in session.scalars(select(Scan).order_by(Scan.id)):
            print(f"{scan.id:>4}  {scan.started_at:%Y-%m-%d %H:%M}  {scan.source:<7} "
                  f"{scan.target_kind:<5} {scan.target_name:<30} {scan.status}")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    """Print counts for one saved scan."""
    engine = make_engine(args.db)
    init_db(engine)
    with session_factory(engine)() as session:
        scan = session.get(Scan, args.scan_id)
        if scan is None:
            print(f"No scan with id {args.scan_id}", file=sys.stderr)
            return 1
        _print_summary(scan_summary(session, scan))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="accessguide", description="Usage aware access reviews for GitHub.")
    parser.add_argument("--version", action="version", version=f"accessguide {__version__}")
    parser.add_argument("--db", default=str(default_db_path()), help="SQLite file or database URL")
    parser.add_argument("-v", "--verbose", action="store_true", help="log each request")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan the account that owns GITHUB_TOKEN")
    scan.add_argument("--no-cache", action="store_true", help="ignore the ETag cache")
    scan.add_argument("--limit", type=int, help="scan only the first N repos (for a quick test)")
    scan.add_argument("--skip-forks", action="store_true", help="leave out forked repos")
    scan.add_argument("--out", help="folder for the summary JSON (default .accessguide/scans)")
    scan.add_argument("-q", "--quiet", action="store_true", help="no per repo progress lines")
    scan.set_defaults(func=cmd_scan)

    scans = sub.add_parser("scans", help="list saved scans")
    scans.set_defaults(func=cmd_scans)

    summary = sub.add_parser("summary", help="print counts for a saved scan")
    summary.add_argument("scan_id", type=int)
    summary.set_defaults(func=cmd_summary)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    install_redaction()
    # httpx logs every request URL at INFO; keep it only in verbose mode.
    logging.getLogger("httpx").setLevel(logging.INFO if args.verbose else logging.WARNING)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
