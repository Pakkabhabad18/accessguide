"""`accessguide` command.

Commands:
  accessguide scan              scan the account that owns the token
  accessguide scan --org NAME   scan an organisation
  accessguide scans             list scans saved in the database
  accessguide summary ID        print the counts for one saved scan
  accessguide access ID         effective access per person per repo, with paths
  accessguide findings ID       run the finding rules on a saved scan
  accessguide e1 ID --spec F    evaluation E1 against a planted ground truth spec

Later phases add report, review and apply.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
import logging
import sys
from pathlib import Path

from sqlalchemy import select

from accessguide import __version__
from accessguide.config import default_cache_dir, default_db_path, default_scan_dir, load_token, token_kind
from accessguide.connectors.github.cache import ResponseCache
from accessguide.connectors.github.client import GitHubClient, GitHubError
from accessguide.connectors.github.org_scanner import OrgScanner
from accessguide.connectors.github.scanner import AccountScanner, scan_summary
from accessguide.findings import FINDING_TYPES, run_findings
from accessguide.findings.context import Thresholds
from accessguide.graph.access import describe_path, effective_access, identities_by_id, resources_by_id, resolve_paths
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
            options = dict(progress=progress, repo_limit=args.limit, include_forks=not args.skip_forks)
            if args.org:
                scan = OrgScanner(client, session, args.org, **options).run()
                # Work out team, nested team, base and owner paths right away.
                resolve_paths(session, scan)
            else:
                scan = AccountScanner(client, session, **options).run()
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


def _open_scan(args: argparse.Namespace):
    """Open the database and load one scan, or exit with a message."""
    engine = make_engine(args.db)
    init_db(engine)
    session = session_factory(engine)()
    scan = session.get(Scan, args.scan_id)
    if scan is None:
        print(f"No scan with id {args.scan_id}", file=sys.stderr)
        raise SystemExit(1)
    return session, scan


def cmd_access(args: argparse.Namespace) -> int:
    """Print effective access per identity per repo with every path."""
    session, scan = _open_scan(args)
    idents, res = identities_by_id(session, scan.id), resources_by_id(session, scan.id)
    lines = [ln for ln in effective_access(session, scan.id, resource_kinds=("repo",))
             if not args.repo or res[ln.resource_id].name.endswith(args.repo)]
    lines.sort(key=lambda ln: (res[ln.resource_id].name, idents[ln.identity_id].kind, idents[ln.identity_id].name))
    current = None
    for ln in lines:
        repo = res[ln.resource_id].name
        if repo != current:
            print(f"\n{repo}")
            current = repo
        who = idents[ln.identity_id]
        state = " (pending)" if ln.state == "pending" else ""
        paths = "; ".join(describe_path(p) for p in ln.paths)
        print(f"  {who.name:<40} {ln.level:<9}{state}  via {paths}")
    return 0


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


def cmd_findings(args: argparse.Namespace) -> int:
    """Run the 12 rules, save the findings and print them."""
    session, scan = _open_scan(args)
    t = Thresholds(dormant_days=args.dormant_days, stale_secret_days=args.secret_days,
                   stale_key_days=args.key_days)
    as_of = _parse_date(args.as_of)
    rows = run_findings(session, scan, t, as_of)
    idents, res = identities_by_id(session, scan.id), resources_by_id(session, scan.id)
    clock = (as_of or scan.started_at).date().isoformat()
    print(f"{len(rows)} findings on scan {scan.id} (clock {clock}{', shifted with --as-of' if as_of else ''})\n")
    for f in ([] if args.counts_only else rows):
        who = idents[f.identity_id].name if f.identity_id else "-"
        where = res[f.resource_id].name if f.resource_id else "-"
        print(f"  {f.severity:<7} {f.type:<28} {who:<35} {where}")
    counts = Counter(f.type for f in rows)
    print("\nBy type")
    for t_name in FINDING_TYPES:
        print(f"  {t_name:<28} {counts.get(t_name, 0)}")
    out_dir = Path(args.out) if args.out else default_scan_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"scan_{scan.id}_findings_summary.json"
    out_file.write_text(json.dumps({"scan_id": scan.id, "clock": clock, "clock_shifted": as_of is not None,
                                    "thresholds": t.__dict__, "by_type": {k: counts.get(k, 0) for k in FINDING_TYPES},
                                    "by_severity": dict(Counter(f.severity for f in rows))}, indent=2))
    print(f"\nSaved counts to {out_file} (contains no names).")
    return 0


def cmd_e1(args: argparse.Namespace) -> int:
    """Evaluate a test org scan against its planted ground truth."""
    from accessguide.evaluation.e1 import evaluate, load_spec, write_note
    session, scan = _open_scan(args)
    spec = load_spec(args.spec)
    result = evaluate(session, scan, spec, base_clock=_parse_date(args.clock))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(result, indent=2))
    write_note(result, out / "README.md", args.label)
    print(f"Planted found {result['planted_found']} of {result['planted_cases']}; "
          f"healthy flagged {result['healthy_flagged']} of {result['healthy_cases']}; "
          f"unplanned findings {len(result['unplanned_findings'])}. Written to {out}/")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="accessguide", description="Usage aware access reviews for GitHub.")
    parser.add_argument("--version", action="version", version=f"accessguide {__version__}")
    parser.add_argument("--db", default=str(default_db_path()), help="SQLite file or database URL")
    parser.add_argument("-v", "--verbose", action="store_true", help="log each request")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan your account, or an org with --org")
    scan.add_argument("--org", help="scan this organisation instead of your own account")
    scan.add_argument("--no-cache", action="store_true", help="ignore the ETag cache")
    scan.add_argument("--limit", type=int, help="scan only the first N repos (for a quick test)")
    scan.add_argument("--skip-forks", action="store_true", help="leave out forked repos")
    scan.add_argument("--out", help="folder for the summary JSON (default .accessguide/scans)")
    scan.add_argument("-q", "--quiet", action="store_true", help="no per repo progress lines")
    scan.set_defaults(func=cmd_scan)

    scans = sub.add_parser("scans", help="list saved scans")
    scans.set_defaults(func=cmd_scans)

    access = sub.add_parser("access", help="effective access per person per repo, with paths")
    access.add_argument("scan_id", type=int)
    access.add_argument("--repo", help="only repos whose name ends with this")
    access.set_defaults(func=cmd_access)

    findings = sub.add_parser("findings", help="run the finding rules on a saved scan")
    findings.add_argument("scan_id", type=int)
    findings.add_argument("--as-of", help="evaluate as if today were this date (YYYY-MM-DD)")
    findings.add_argument("--dormant-days", type=int, default=Thresholds.dormant_days)
    findings.add_argument("--secret-days", type=int, default=Thresholds.stale_secret_days)
    findings.add_argument("--key-days", type=int, default=Thresholds.stale_key_days)
    findings.add_argument("--out", help="folder for the counts JSON (default .accessguide/scans)")
    findings.add_argument("--counts-only", action="store_true",
                          help="print counts only, no names (for shared logs such as CI)")
    findings.set_defaults(func=cmd_findings)

    e1 = sub.add_parser("e1", help="evaluation E1: planted cases found, healthy cases flagged")
    e1.add_argument("scan_id", type=int)
    e1.add_argument("--spec", required=True, help="ground truth spec JSON, e.g. eval/test_org/spec.json")
    e1.add_argument("--clock", help="scan clock to use instead of the scan time (YYYY-MM-DD)")
    e1.add_argument("--out", default="results/e1_test_org", help="folder for result.json and README.md")
    e1.add_argument("--label", default="E1: test org planted cases")
    e1.set_defaults(func=cmd_e1)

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
