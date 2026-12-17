"""Finding rules. One module per finding type, each with TYPE and detect(ctx).

run_findings() loads the scan, runs every rule and saves the results.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.orm import Session

from accessguide.findings import (
    base_permission_too_high,
    broad_app_install,
    dormant_admin,
    dormant_write,
    indirect_only_access,
    outside_collaborator_stale,
    over_privileged,
    peer_outlier,
    stale_deploy_key,
    stale_invitation,
    stale_secret,
    unprotected_default_branch,
)
from accessguide.findings.context import FindingDraft, Thresholds, load_context
from accessguide.model.schema import Finding, Scan

RULES = [
    dormant_write, dormant_admin, over_privileged, outside_collaborator_stale, indirect_only_access,
    peer_outlier, stale_deploy_key, broad_app_install, stale_secret, unprotected_default_branch,
    stale_invitation, base_permission_too_high,
]
FINDING_TYPES = [r.TYPE for r in RULES]
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def detect_all(session: Session, scan: Scan, thresholds: Thresholds | None = None,
               as_of: datetime | None = None) -> list[FindingDraft]:
    """Run every rule and return the drafts, most severe first."""
    ctx = load_context(session, scan, thresholds, as_of)
    drafts: list[FindingDraft] = []
    for rule in RULES:
        drafts.extend(rule.detect(ctx))
    drafts.sort(key=lambda d: (SEVERITY_ORDER[d.severity], d.type))
    return drafts


def run_findings(session: Session, scan: Scan, thresholds: Thresholds | None = None,
                 as_of: datetime | None = None) -> list[Finding]:
    """Detect and save findings for a scan, replacing any earlier run."""
    drafts = detect_all(session, scan, thresholds, as_of)
    session.execute(delete(Finding).where(Finding.scan_id == scan.id))
    rows = []
    for d in drafts:
        evidence = {**d.evidence, "clock": (as_of or scan.as_of or scan.started_at).date().isoformat(),
                    "clock_shifted": as_of is not None}
        rows.append(Finding(scan_id=scan.id, type=d.type, severity=d.severity, identity_id=d.identity_id,
                            resource_id=d.resource_id, evidence=evidence, suggested=d.suggested))
    session.add_all(rows)
    session.commit()
    return rows
