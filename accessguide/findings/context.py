"""Everything a finding rule needs, loaded once per scan.

The clock is the scan's own time (or --as-of), not the wall clock, so
running findings again on an old scan gives the same answer. --as-of is
how planted cases that cannot be backdated (a key created today cannot be
two years old) are evaluated: shift the clock forward instead.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from accessguide.graph.access import AccessLine, effective_access, identities_by_id, resources_by_id
from accessguide.model.schema import Activity, Identity, PermissionEdge, Resource, Scan

# Activity kinds that need write access. Issues and comments only need
# read (or triage) on most repos, so they show someone is around, but not
# that they use write access.
WRITE_KINDS = {"commit", "pull_request", "review"}


@dataclass
class Thresholds:
    """Defaults are starting points, stated in the PRD, and checked in E1/E3."""

    dormant_days: int = 90          # DORMANT_WRITE, DORMANT_ADMIN, OUTSIDE_COLLABORATOR_STALE, INDIRECT_ONLY_ACCESS
    stale_key_days: int = 90        # STALE_DEPLOY_KEY: last use (or creation, if never used) older than this
    stale_secret_days: int = 365    # STALE_SECRET
    stale_invite_days: int = 7      # STALE_INVITATION
    active_repo_days: int = 90      # UNPROTECTED_DEFAULT_BRANCH only for repos pushed within this
    min_peer_group: int = 3         # PEER_OUTLIER: team members with access, including the person
    peer_share: float = 0.5         # PEER_OUTLIER: flag if fewer than this share of peers have the same level or higher


@dataclass
class FindingDraft:
    """A finding before it is saved."""

    type: str
    severity: str                   # low, medium, high
    identity_id: int | None
    resource_id: int | None
    evidence: dict
    suggested: str                  # remove, downgrade, ask, fix_setting


@dataclass
class FindingContext:
    scan: Scan
    now: datetime
    t: Thresholds
    identities: dict[int, Identity]
    resources: dict[int, Resource]
    lines: list[AccessLine]                       # active lines on repos and the org
    pending: list[AccessLine]                     # pending invitations
    activity: dict[tuple[int, int], dict[str, datetime | None]] = field(default_factory=dict)
    teams_of: dict[int, set[int]] = field(default_factory=dict)       # identity -> team resource ids
    team_members: dict[int, set[int]] = field(default_factory=dict)   # team -> identity ids

    # Small helpers used by many rules.

    @property
    def org(self) -> Resource | None:
        return next((r for r in self.resources.values() if r.kind == "org"), None)

    def days_since(self, when: datetime | None) -> int | None:
        """Whole days from `when` to the scan clock; None if unknown."""
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return (self.now - when).days

    def last(self, identity_id: int, resource_id: int, kinds: set[str] | None = None) -> datetime | None:
        """Latest activity of the given kinds on one resource (all kinds if None)."""
        per = self.activity.get((identity_id, resource_id), {})
        times = [t for k, t in per.items() if t is not None and (kinds is None or k in kinds)]
        return max(times) if times else None

    def last_anywhere(self, identity_id: int, kinds: set[str] | None = None) -> datetime | None:
        """Latest activity of the identity on any repo in the scan."""
        times = []
        for (ident, _res), per in self.activity.items():
            if ident == identity_id:
                times += [t for k, t in per.items() if t is not None and (kinds is None or k in kinds)]
        return max(times) if times else None

    def activity_checked(self, identity_id: int, resource_id: int) -> bool:
        """True if the scan looked for this identity's activity on this repo.
        If it did not (endpoint skipped), dormancy rules stay silent rather
        than calling someone dormant without evidence."""
        return (identity_id, resource_id) in self.activity

    def iso(self, when: datetime | None) -> str | None:
        return when.date().isoformat() if when else None


def load_context(session: Session, scan: Scan, thresholds: Thresholds | None = None,
                 as_of: datetime | None = None) -> FindingContext:
    """Build the context for one scan from the database."""
    sid = scan.id
    now = as_of or scan.as_of or scan.started_at
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    all_lines = effective_access(session, sid)
    lines = [ln for ln in all_lines if ln.state == "active"]
    pending = [ln for ln in all_lines if ln.state == "pending"]

    activity: dict[tuple[int, int], dict[str, datetime | None]] = defaultdict(dict)
    for a in session.scalars(select(Activity).where(Activity.scan_id == sid)):
        when = a.last_at
        if when is not None and when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        activity[(a.identity_id, a.resource_id)][a.kind] = when

    teams_of: dict[int, set[int]] = defaultdict(set)
    team_members: dict[int, set[int]] = defaultdict(set)
    for e in session.scalars(select(PermissionEdge).where(PermissionEdge.scan_id == sid,
                                                         PermissionEdge.path_type == "team_member")):
        teams_of[e.identity_id].add(e.resource_id)
        team_members[e.resource_id].add(e.identity_id)

    return FindingContext(scan=scan, now=now, t=thresholds or Thresholds(),
                          identities=identities_by_id(session, sid), resources=resources_by_id(session, sid),
                          lines=lines, pending=pending, activity=dict(activity),
                          teams_of=dict(teams_of), team_members=dict(team_members))
