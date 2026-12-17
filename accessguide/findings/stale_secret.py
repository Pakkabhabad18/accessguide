"""STALE_SECRET: an Actions secret (repo or org) not updated in M days.
Only names and dates are read; the secret's value is never requested."""

from accessguide.connectors.github.mapper import parse_time
from accessguide.findings.context import FindingContext, FindingDraft

TYPE = "STALE_SECRET"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in ctx.lines:
        ident = ctx.identities[line.identity_id]
        if ident.kind != "actions_secret":
            continue
        updated = parse_time(ident.attrs.get("updated_at") or ident.attrs.get("created_at"))
        days = ctx.days_since(updated)
        if days is None or days < ctx.t.stale_secret_days:
            continue
        out.append(FindingDraft(TYPE, "medium", ident.id, line.resource_id, {
            "secret": ident.name, "updated_at": ctx.iso(updated), "days_since_update": days,
            "threshold_days": ctx.t.stale_secret_days, "scope": ident.attrs.get("scope", "repo"),
            "source_api": "GET /repos/{o}/{r}/actions/secrets or /orgs/{org}/actions/secrets (names and dates only)",
        }, "fix_setting"))
    return out
