"""Helpers shared by the finding rules."""

from __future__ import annotations

from accessguide.findings.context import FindingContext
from accessguide.graph.access import AccessLine, describe_path
from accessguide.model.permissions import rank

# Paths that make a line the account's or org's own, not something to review away.
OWNER_PATHS = {"owner", "org_owner"}


def person_repo_lines(ctx: FindingContext) -> list[AccessLine]:
    """Active lines of user accounts on repos, without owner lines and
    without archived repos (archived repos are read only for everyone)."""
    out = []
    for line in ctx.lines:
        ident = ctx.identities[line.identity_id]
        res = ctx.resources[line.resource_id]
        if ident.kind != "user" or res.kind != "repo":
            continue
        if line.path_types & OWNER_PATHS or res.attrs.get("archived"):
            continue
        out.append(line)
    return out


def path_evidence(line: AccessLine) -> list[dict]:
    """How the access was granted, for the evidence block."""
    return [{"type": p.type, "level": p.level, "text": describe_path(p),
             "granted_at": p.granted_at.date().isoformat() if p.granted_at else None} for p in line.paths]


def at_least(level: str, minimum: str) -> bool:
    return rank(level) >= rank(minimum)
