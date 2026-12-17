"""DORMANT_ADMIN: admin with no activity of any kind in N days.

Two places an admin can sit:
* repo admin (direct, team or base)  -> finding on the repo
* org owner                           -> finding on the org, judged by
  activity on any repo in the org
Admins get a higher severity than writers because they can change
settings, add people and delete the repo.
"""

from accessguide.findings.common import person_repo_lines, path_evidence
from accessguide.findings.context import FindingContext, FindingDraft

TYPE = "DORMANT_ADMIN"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in person_repo_lines(ctx):
        if line.level != "admin" or not ctx.activity_checked(line.identity_id, line.resource_id):
            continue
        last = ctx.last(line.identity_id, line.resource_id)
        days = ctx.days_since(last)
        if last is not None and days < ctx.t.dormant_days:
            continue
        out.append(FindingDraft(TYPE, "high", line.identity_id, line.resource_id, {
            "level": "admin",
            "last_activity": ctx.iso(last),
            "days_since_activity": days,
            "never_active": last is None,
            "threshold_days": ctx.t.dormant_days,
            "paths": path_evidence(line),
            "source_api": "GET /repos/{o}/{r}/commits?author=, GraphQL PRs, reviews, issues, comments",
        }, "remove"))

    org = ctx.org
    if org is not None:
        repos_checked = {res for (_i, res) in ctx.activity}
        for line in ctx.lines:
            if line.resource_id != org.id or "org_owner" not in line.path_types:
                continue
            if ctx.identities[line.identity_id].kind != "user" or not repos_checked:
                continue
            last = ctx.last_anywhere(line.identity_id)
            days = ctx.days_since(last)
            if last is not None and days < ctx.t.dormant_days:
                continue
            out.append(FindingDraft(TYPE, "high", line.identity_id, org.id, {
                "level": "org owner",
                "last_activity_any_repo": ctx.iso(last),
                "days_since_activity": days,
                "never_active": last is None,
                "repos_checked": len(repos_checked),
                "threshold_days": ctx.t.dormant_days,
                "note": "owner actions such as settings changes are not visible without the audit log",
                "source_api": "GET /orgs/{org}/members?role=admin, activity across all repos",
            }, "downgrade"))
    return out
