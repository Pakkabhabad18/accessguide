"""E1: does AccessGuide find every planted problem, and leave healthy cases alone?

Input is a spec file (JSON) that lists the planted cases and the healthy
cases of a test org, written before the scan is run:

{
  "org": "accessguide-lab",
  "accounts": {"t1": "real-login-1", ...},        # placeholders -> logins
  "planted": [
    {"id": "1", "type": "DORMANT_ADMIN", "identity": "t1",
     "resource": "accessguide-lab/lab-api", "clock_offset_days": 0}, ...
  ],
  "healthy": [
    {"id": "H1", "identity": "owner", "resource": "accessguide-lab/lab-api"},
    {"id": "H2", "identity": null, "resource": "accessguide-lab/lab-docs"}
  ]
}

identity is a placeholder from "accounts", a literal name (an app slug, a
deploy key's "title (repo)", a secret's "NAME (scope)"), or null for
findings about a resource itself, such as branch protection.

Output (results file):
* per planted case: found or missed, and the finding id that matched
* recall per finding type and overall
* healthy cases flagged (false flags) and the false flag rate
* findings that match no planted case ("unplanned"): not counted as
  errors automatically, because a real org can have real problems the spec
  did not plant; each one is listed so it can be explained by hand.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from accessguide.findings import FINDING_TYPES, detect_all, run_findings
from accessguide.findings.context import Thresholds
from accessguide.graph.access import identities_by_id, resources_by_id
from accessguide.model.schema import Scan


def load_spec(path: str | Path) -> dict:
    """Read a spec and replace account placeholders with real logins."""
    spec = json.loads(Path(path).read_text())
    accounts = spec.get("accounts", {})

    def real(name):
        return accounts.get(name, name) if name is not None else None

    for case in spec.get("planted", []) + spec.get("healthy", []):
        case["identity_name"] = real(case.get("identity"))
    return spec


def evaluate(session: Session, scan: Scan, spec: dict, thresholds: Thresholds | None = None,
             base_clock: datetime | None = None) -> dict:
    """Run the findings at each clock the spec needs and compare with the spec.

    Each planted case has "clock_offset_days" (default 0): the number of
    days after the scan at which it should be found. A key planted today is
    only "old" a year later, while "active repo" needs today's clock, so a
    single clock cannot test every case. Healthy cases and unplanned
    findings are judged at the scan clock (offset 0).
    """
    t = thresholds or Thresholds()
    start = base_clock or scan.started_at
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    idents, res = identities_by_id(session, scan.id), resources_by_id(session, scan.id)

    def at(offset: int) -> list[dict]:
        drafts = detect_all(session, scan, t, start + timedelta(days=offset))
        return [{"key": i, "type": d.type, "severity": d.severity,
                 "identity": idents[d.identity_id].name if d.identity_id else None,
                 "resource": res[d.resource_id].name if d.resource_id else None}
                for i, d in enumerate(drafts)]

    offsets = sorted({int(c.get("clock_offset_days", 0)) for c in spec["planted"]} | {0})
    found_at = {o: at(o) for o in offsets}

    def match(findings, type_, identity, resource):
        return [f for f in findings if f["type"] == type_ and f["identity"] == identity and f["resource"] == resource]

    cases = []
    matched_now = set()
    for case in spec["planted"]:
        offset = int(case.get("clock_offset_days", 0))
        hits = match(found_at[offset], case["type"], case["identity_name"], case["resource"])
        if offset == 0:
            matched_now |= {f["key"] for f in hits}
        cases.append({"id": case["id"], "type": case["type"], "identity": case.get("identity"),
                      "resource": case["resource"], "clock_offset_days": offset, "found": bool(hits)})

    healthy = []
    for case in spec.get("healthy", []):
        flags = [f for f in found_at[0] if f["resource"] == case["resource"] and f["identity"] == case["identity_name"]]
        matched_now |= {f["key"] for f in flags}
        healthy.append({"id": case["id"], "identity": case.get("identity"), "resource": case["resource"],
                        "flagged": bool(flags), "flagged_types": sorted({f["type"] for f in flags})})

    by_type: dict[str, dict] = defaultdict(lambda: {"planted": 0, "found": 0})
    for c in cases:
        by_type[c["type"]]["planted"] += 1
        by_type[c["type"]]["found"] += int(c["found"])
    for v in by_type.values():
        v["recall"] = round(v["found"] / v["planted"], 3)

    planted_n, found_n = len(cases), sum(c["found"] for c in cases)
    healthy_n, flagged_n = len(healthy), sum(h["flagged"] for h in healthy)
    unplanned = [f for f in found_at[0] if f["key"] not in matched_now]

    # Keep the scan clock findings in the database for the report and review.
    run_findings(session, scan, t, start)

    return {
        "scan_id": scan.id,
        "org": spec.get("org"),
        "scan_clock": start.date().isoformat(),
        "clock_offsets_used": offsets,
        "thresholds": t.__dict__,
        "planted_cases": planted_n,
        "planted_found": found_n,
        "recall": round(found_n / planted_n, 3) if planted_n else None,
        "recall_by_type": {k: by_type[k] for k in FINDING_TYPES if k in by_type},
        "healthy_cases": healthy_n,
        "healthy_flagged": flagged_n,
        "false_flag_rate": round(flagged_n / healthy_n, 3) if healthy_n else None,
        "cases": cases,
        "healthy": healthy,
        "unplanned_findings": [{k: f[k] for k in ("type", "severity", "identity", "resource")} for f in unplanned],
        "findings_at_scan_clock": len(found_at[0]),
    }


def write_note(result: dict, path: Path, label: str) -> None:
    """Short Markdown note next to the JSON: what was run and what it means."""
    missed = [c for c in result["cases"] if not c["found"]]
    flagged = [h for h in result["healthy"] if h["flagged"]]
    lines = [
        f"# {label}",
        "",
        f"Scan {result['scan_id']} of `{result['org']}`. Scan clock {result['scan_clock']}; "
        f"cases checked at {', '.join(f'+{o} days' for o in result['clock_offsets_used'])} from it "
        "(age based cases cannot be backdated, so the clock is moved forward instead).",
        "",
        "| Measure | Value |",
        "|---|---|",
        f"| Planted cases found | {result['planted_found']} of {result['planted_cases']} (recall {result['recall']}) |",
        f"| Healthy cases flagged | {result['healthy_flagged']} of {result['healthy_cases']} |",
        f"| Findings not matching a planted case | {len(result['unplanned_findings'])} |",
        "",
        "| Finding type | Planted | Found |",
        "|---|---|---|",
    ]
    for t, v in result["recall_by_type"].items():
        lines.append(f"| {t} | {v['planted']} | {v['found']} |")
    lines += ["", "## What this means", ""]
    if not missed and not flagged:
        lines.append("Every planted problem was found and no healthy case was flagged, on this org, with these thresholds.")
    if missed:
        lines.append("Missed cases: " + ", ".join(f"{c['id']} ({c['type']})" for c in missed) + ". Each needs an explanation below.")
    if flagged:
        lines.append("Healthy cases flagged: " + ", ".join(f"{h['id']} ({', '.join(h['flagged_types'])})" for h in flagged) + ".")
    if result["unplanned_findings"]:
        lines.append("Unplanned findings are listed in the JSON. They are checked by hand: a real problem in the org, or a false flag.")
    lines.append("")
    lines.append("This tests that the rules find what they are written to find on a small org built for the purpose. It does not measure how owners judge the recommendations; that is E3.")
    path.write_text("\n".join(lines) + "\n")
