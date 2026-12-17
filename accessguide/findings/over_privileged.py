"""OVER_PRIVILEGED: more access than the activity shows is needed.

* admin who is active, but only with write type work -> downgrade to write.
  Admin actions (settings, adding people) are not visible without the
  audit log, so this is "ask" rather than "remove", and the evidence says so.
* write or maintain with no write activity ever -> downgrade to read
  (or triage if they work on issues).
"""

from accessguide.findings.common import person_repo_lines, path_evidence
from accessguide.findings.context import WRITE_KINDS, FindingContext, FindingDraft

TYPE = "OVER_PRIVILEGED"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in person_repo_lines(ctx):
        if not ctx.activity_checked(line.identity_id, line.resource_id):
            continue
        last_write = ctx.last(line.identity_id, line.resource_id, WRITE_KINDS)
        last_any = ctx.last(line.identity_id, line.resource_id)

        if line.level == "admin" and last_write is not None and ctx.days_since(last_write) < ctx.t.dormant_days:
            out.append(FindingDraft(TYPE, "low", line.identity_id, line.resource_id, {
                "level": "admin", "suggested_level": "write",
                "last_write_activity": ctx.iso(last_write),
                "note": "admin only actions are not visible without the audit log; confirm with the owner",
                "paths": path_evidence(line),
                "source_api": "activity on the repo",
            }, "ask"))
        elif line.level in ("write", "maintain") and last_write is None:
            suggested = "triage" if last_any is not None else "read"
            out.append(FindingDraft(TYPE, "medium", line.identity_id, line.resource_id, {
                "level": line.level, "suggested_level": suggested,
                "write_activity_ever_seen": False,
                "last_any_activity": ctx.iso(last_any),
                "paths": path_evidence(line),
                "source_api": "GET /repos/{o}/{r}/commits?author=, GraphQL pull requests and reviews",
            }, "downgrade"))
    return out
