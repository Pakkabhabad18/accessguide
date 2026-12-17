"""BROAD_APP_INSTALL: a GitHub App with write or admin permission on all
repos of the org, including repos created later."""

from accessguide.findings.context import FindingContext, FindingDraft
from accessguide.model.permissions import rank

TYPE = "BROAD_APP_INSTALL"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in ctx.lines:
        ident = ctx.identities[line.identity_id]
        if ident.kind != "github_app" or ident.attrs.get("repository_selection") != "all":
            continue
        if rank(line.level) < rank("write") or ident.attrs.get("suspended_at"):
            continue
        perms = ident.attrs.get("permissions", {})
        strong = {k: v for k, v in perms.items() if v in ("write", "admin")}
        out.append(FindingDraft(TYPE, "high" if line.level == "admin" else "medium", ident.id, line.resource_id, {
            "app": ident.name, "repository_selection": "all", "write_permissions": strong,
            "installed_at": ident.attrs.get("created_at"),
            "source_api": "GET /orgs/{org}/installations",
        }, "ask"))
    return out
