"""BASE_PERMISSION_TOO_HIGH: the org gives every member write or admin on
every repo. One stale member account then has write everywhere."""

from accessguide.findings.context import FindingContext, FindingDraft
from accessguide.model.permissions import rank

TYPE = "BASE_PERMISSION_TOO_HIGH"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    org = ctx.org
    if org is None:
        return []
    base = org.attrs.get("base_permission", "none")
    if rank(base) < rank("write"):
        return []
    repos = sum(1 for r in ctx.resources.values() if r.kind == "repo")
    return [FindingDraft(TYPE, "high", None, org.id, {
        "base_permission": base, "repos_affected": repos,
        "source_api": "GET /orgs/{org} (default_repository_permission)",
    }, "fix_setting")]
