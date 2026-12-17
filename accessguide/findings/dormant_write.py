"""DORMANT_WRITE: write or maintain access with no write activity in N days.

Someone who has written before but not in N days is a removal candidate.
Someone who has never written is handled by OVER_PRIVILEGED instead
(a downgrade, since they may still read). Admins are DORMANT_ADMIN.
"""

from accessguide.findings.common import person_repo_lines, path_evidence
from accessguide.findings.context import WRITE_KINDS, FindingContext, FindingDraft

TYPE = "DORMANT_WRITE"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in person_repo_lines(ctx):
        if line.level not in ("write", "maintain"):
            continue
        if not ctx.activity_checked(line.identity_id, line.resource_id):
            continue
        last_write = ctx.last(line.identity_id, line.resource_id, WRITE_KINDS)
        if last_write is None:
            continue  # never wrote: OVER_PRIVILEGED
        days = ctx.days_since(last_write)
        if days < ctx.t.dormant_days:
            continue
        out.append(FindingDraft(TYPE, "medium", line.identity_id, line.resource_id, {
            "level": line.level,
            "last_write_activity": ctx.iso(last_write),
            "days_since_write": days,
            "last_any_activity": ctx.iso(ctx.last(line.identity_id, line.resource_id)),
            "threshold_days": ctx.t.dormant_days,
            "paths": path_evidence(line),
            "source_api": "GET /repos/{o}/{r}/commits?author=, GraphQL pull requests and reviews",
        }, "remove"))
    return out
