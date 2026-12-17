"""OUTSIDE_COLLABORATOR_STALE: an outside collaborator (not an org member)
with no activity of any kind in N days. Outside collaborators are not
removed when someone leaves the org, which is why they linger."""

from accessguide.findings.common import person_repo_lines, path_evidence, at_least
from accessguide.findings.context import FindingContext, FindingDraft

TYPE = "OUTSIDE_COLLABORATOR_STALE"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in person_repo_lines(ctx):
        ident = ctx.identities[line.identity_id]
        if not ident.attrs.get("outside_collaborator") or not ctx.activity_checked(line.identity_id, line.resource_id):
            continue
        last = ctx.last(line.identity_id, line.resource_id)
        days = ctx.days_since(last)
        if last is not None and days < ctx.t.dormant_days:
            continue
        out.append(FindingDraft(TYPE, "high" if at_least(line.level, "write") else "medium",
                                line.identity_id, line.resource_id, {
            "level": line.level, "last_activity": ctx.iso(last), "days_since_activity": days,
            "never_active": last is None, "threshold_days": ctx.t.dormant_days,
            "paths": path_evidence(line),
            "source_api": "GET /orgs/{org}/outside_collaborators, repo activity",
        }, "remove"))
    return out
