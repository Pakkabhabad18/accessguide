"""Unified schema: the tables every connector writes to.

Design choices (see docs/decision_log.md, D7 and D8):

* Every row belongs to a Scan. A scan is a full snapshot, so two scans of
  the same org can be compared line by line for the before and after report.
* Nothing here is GitHub specific. `source` says where a row came from
  ("github", later "aws"), and `kind` says what it is ("user", "deploy_key",
  "repo", "iam_role" and so on). Source specific details go in `attrs` (JSON).
* A PermissionEdge is one path from one identity to one resource. A person
  with access through a direct invite and a team has two edges. Effective
  access (Phase 2) is the highest level across all edges, with every edge
  kept as evidence of how the access was granted.

Phase 1 fills Scan, Identity, Resource, PermissionEdge and Activity.
Finding, Recommendation, Decision and Action are defined now so the schema
is complete, and are filled in Phases 2 to 5.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Timezone aware current time in UTC."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """SQLAlchemy base class for all tables."""


class Scan(Base):
    """One run of a connector against one target (an account or an org)."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(20))            # "github" or "aws"
    target_kind: Mapped[str] = mapped_column(String(20))       # "user" or "org"
    target_name: Mapped[str] = mapped_column(String(200))      # login or org name
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Clock used for age based rules. None means "now". Used in Phase 2 so
    # planted cases that cannot be backdated can still be evaluated.
    as_of: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="running")
    # Cost of the scan (evaluation E7).
    api_requests: Mapped[int] = mapped_column(Integer, default=0)
    not_modified: Mapped[int] = mapped_column(Integer, default=0)
    rate_limit_remaining: Mapped[int | None] = mapped_column(Integer)
    # Endpoints that failed for lack of permission or another reason.
    # A list of {"endpoint", "status", "message", "accepted_permissions"}.
    skipped: Mapped[list] = mapped_column(JSON, default=list)
    notes: Mapped[dict] = mapped_column(JSON, default=dict)


class Identity(Base):
    """Anything that can hold access: a person, a deploy key, an app, a secret,
    and later an AWS user, role or access key."""

    __tablename__ = "identities"
    __table_args__ = (UniqueConstraint("scan_id", "source", "kind", "external_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    source: Mapped[str] = mapped_column(String(20))
    # "user", "deploy_key", "github_app", "actions_secret" (later "iam_user" ...)
    kind: Mapped[str] = mapped_column(String(30))
    # Stable id from the source system (GitHub numeric id, key id, ...).
    external_id: Mapped[str] = mapped_column(String(200))
    name: Mapped[str] = mapped_column(String(300))
    # Human or non human. Kept as a column so reports can split them easily.
    is_human: Mapped[bool] = mapped_column(default=True)
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)

    edges: Mapped[list["PermissionEdge"]] = relationship(back_populates="identity")


class Resource(Base):
    """Something access is granted to: an account, an org, a repo
    (later an AWS account, a service or a resource ARN)."""

    __tablename__ = "resources"
    __table_args__ = (UniqueConstraint("scan_id", "source", "kind", "external_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    source: Mapped[str] = mapped_column(String(20))
    kind: Mapped[str] = mapped_column(String(30))          # "account", "org", "repo"
    external_id: Mapped[str] = mapped_column(String(200))
    name: Mapped[str] = mapped_column(String(300))         # e.g. "owner/repo"
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("resources.id"))
    # Settings that matter for findings: visibility, default branch,
    # branch protection, webhooks (host only), archived, pushed_at ...
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)

    edges: Mapped[list["PermissionEdge"]] = relationship(back_populates="resource")


class PermissionEdge(Base):
    """One path that gives one identity a level of access to one resource."""

    __tablename__ = "permission_edges"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    identity_id: Mapped[int] = mapped_column(ForeignKey("identities.id"), index=True)
    resource_id: Mapped[int] = mapped_column(ForeignKey("resources.id"), index=True)
    level: Mapped[str] = mapped_column(String(30))         # shared scale, see permissions.py
    level_rank: Mapped[int] = mapped_column(Integer)
    # How the access was granted:
    #   owner          the account that owns a personal repo
    #   direct         added as a collaborator on the repo
    #   indirect       has access but not as a direct collaborator; Phase 2
    #                  splits this into team, nested_team and base
    #   invitation     invited but not yet accepted (state = "pending")
    #   deploy_key     an SSH key attached to the repo
    #   repo_secret    an Actions secret stored on the repo
    # Organisation paths (Phase 2):
    #   org_owner      org owners have admin on every repo
    #   base           the org's base permission, for every member
    #   team           a team the person is an immediate member of has access
    #   nested_team    a parent (or grandparent ...) of the person's team has access
    #   unexplained    GitHub reports a level that no stored path accounts for
    #   org_member, team_member   membership edges to the org or a team
    #   app_install    a GitHub App installed on the org
    #   org_secret     an Actions secret stored on the org
    #   approved_pat   a fine grained token approved for the org
    path_type: Mapped[str] = mapped_column(String(30))
    path_detail: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(20), default="active")   # or "pending"
    granted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_api: Mapped[str] = mapped_column(String(200))   # endpoint the edge came from

    identity: Mapped[Identity] = relationship(back_populates="edges")
    resource: Mapped[Resource] = relationship(back_populates="edges")


class Activity(Base):
    """Most recent activity of one identity on one resource, by kind.

    GitHub only exposes write type activity (commits, PRs, reviews, issues,
    comments). Reads are invisible, so an identity with only read access and
    no activity is not evidence of anything on its own.
    """

    __tablename__ = "activities"
    __table_args__ = (UniqueConstraint("scan_id", "identity_id", "resource_id", "kind"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    identity_id: Mapped[int] = mapped_column(ForeignKey("identities.id"), index=True)
    resource_id: Mapped[int] = mapped_column(ForeignKey("resources.id"), index=True)
    kind: Mapped[str] = mapped_column(String(30))   # "commit", "pull_request", "review", "issue", "comment"
    # None means the history was checked and nothing by this identity was found.
    last_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    count_seen: Mapped[int | None] = mapped_column(Integer)
    # What part of the history was looked at, e.g. "latest 100 PRs by update time".
    window: Mapped[str] = mapped_column(String(200), default="")
    source_api: Mapped[str] = mapped_column(String(200))


class Finding(Base):
    """A typed risk finding (Phase 2), e.g. DORMANT_ADMIN, with evidence."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    type: Mapped[str] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(20))
    identity_id: Mapped[int | None] = mapped_column(ForeignKey("identities.id"))
    resource_id: Mapped[int | None] = mapped_column(ForeignKey("resources.id"))
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    suggested: Mapped[str] = mapped_column(String(30), default="")


class Recommendation(Base):
    """keep / recommend downgrade / recommend removal / ask owner (Phase 3)."""

    __tablename__ = "recommendations"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    identity_id: Mapped[int] = mapped_column(ForeignKey("identities.id"))
    resource_id: Mapped[int] = mapped_column(ForeignKey("resources.id"))
    action: Mapped[str] = mapped_column(String(30))
    confidence: Mapped[float] = mapped_column(Float)
    reason: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(30), default="rules")   # rules, peer, learned
    question: Mapped[str | None] = mapped_column(Text)                 # for "ask owner"


class Decision(Base):
    """An owner's approve or reject on a recommendation (Phase 4). These are the labels."""

    __tablename__ = "decisions"

    id: Mapped[int] = mapped_column(primary_key=True)
    recommendation_id: Mapped[int] = mapped_column(ForeignKey("recommendations.id"))
    decision: Mapped[str] = mapped_column(String(20))        # "approve" or "reject"
    reason_code: Mapped[str] = mapped_column(String(50), default="")
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Action(Base):
    """One change made through the API, dry run or applied (Phase 5). Append only."""

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(primary_key=True)
    decision_id: Mapped[int | None] = mapped_column(ForeignKey("decisions.id"))
    dry_run: Mapped[bool] = mapped_column(default=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))
    body: Mapped[dict] = mapped_column(JSON, default=dict)
    before: Mapped[dict] = mapped_column(JSON, default=dict)
    after: Mapped[dict] = mapped_column(JSON, default=dict)
    status_code: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
