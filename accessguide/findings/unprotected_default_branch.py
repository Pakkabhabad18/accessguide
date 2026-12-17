"""UNPROTECTED_DEFAULT_BRANCH: an active repo whose default branch has no
branch protection and no ruleset. "Active" means pushed within
active_repo_days. Repos where GitHub would not say (403) are left out,
since unknown is not the same as unprotected."""

from accessguide.connectors.github.mapper import parse_time
from accessguide.findings.context import FindingContext, FindingDraft

TYPE = "UNPROTECTED_DEFAULT_BRANCH"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for res in ctx.resources.values():
        if res.kind != "repo" or res.attrs.get("archived"):
            continue
        prot = res.attrs.get("protection") or {}
        rules = prot.get("rulesets") or {}
        if prot.get("status") != "not_protected" or rules.get("count", 0) > 0:
            continue
        pushed = parse_time(res.attrs.get("pushed_at"))
        days = ctx.days_since(pushed)
        if days is None or days > ctx.t.active_repo_days:
            continue
        out.append(FindingDraft(TYPE, "medium", None, res.id, {
            "default_branch": res.attrs.get("default_branch"), "last_push": ctx.iso(pushed),
            "days_since_push": days, "rulesets": rules.get("count", 0),
            "source_api": "GET /repos/{o}/{r}/branches/{b}/protection, GET /repos/{o}/{r}/rules/branches/{b}",
        }, "fix_setting"))
    return out
