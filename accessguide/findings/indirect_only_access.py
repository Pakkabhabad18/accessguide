"""INDIRECT_ONLY_ACCESS: access only through a team or nested team, and no
activity on the repo in N days. Usually means the person joined a team for
other work and the team's repo list grew around them. The fix is often to
change the team, not the person, so the suggestion is "ask"."""

from accessguide.findings.common import person_repo_lines, path_evidence
from accessguide.findings.context import FindingContext, FindingDraft
from accessguide.model.permissions import rank

TYPE = "INDIRECT_ONLY_ACCESS"
TEAM_PATHS = {"team", "nested_team"}


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in person_repo_lines(ctx):
        # Paths that actually carry the line's level, ignoring weaker ones
        # such as a read base permission under a team's write.
        carrying = {p.type for p in line.paths if rank(p.level) >= rank(line.level)}
        if not carrying or not carrying <= TEAM_PATHS:
            continue
        if not ctx.activity_checked(line.identity_id, line.resource_id):
            continue
        last = ctx.last(line.identity_id, line.resource_id)
        days = ctx.days_since(last)
        if last is not None and days < ctx.t.dormant_days:
            continue
        out.append(FindingDraft(TYPE, "medium", line.identity_id, line.resource_id, {
            "level": line.level, "last_activity": ctx.iso(last), "days_since_activity": days,
            "never_active": last is None, "nested": "nested_team" in carrying,
            "threshold_days": ctx.t.dormant_days, "paths": path_evidence(line),
            "source_api": "GET /orgs/{org}/teams/{slug}/members, /teams/{slug}/repos, repo activity",
        }, "ask"))
    return out
