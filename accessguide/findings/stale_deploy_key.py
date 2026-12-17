"""STALE_DEPLOY_KEY: a deploy key with write access that is old or unused.

Uses last_used when GitHub returns it. When it does not, the key's age
since creation is used instead, and the evidence says the last use was
not reported. Read only keys are not flagged here.
"""

from accessguide.findings.context import FindingContext, FindingDraft
from accessguide.connectors.github.mapper import parse_time

TYPE = "STALE_DEPLOY_KEY"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in ctx.lines:
        ident = ctx.identities[line.identity_id]
        if ident.kind != "deploy_key" or ident.attrs.get("read_only", True):
            continue
        created = parse_time(ident.attrs.get("created_at"))
        last_used = parse_time(ident.attrs.get("last_used"))
        reference = last_used or created
        days = ctx.days_since(reference)
        if days is None or days < ctx.t.stale_key_days:
            continue
        out.append(FindingDraft(TYPE, "high", ident.id, line.resource_id, {
            "level": "write", "created_at": ctx.iso(created), "last_used": ctx.iso(last_used),
            "last_use_reported": last_used is not None,
            "days_since_" + ("use" if last_used else "creation"): days,
            "threshold_days": ctx.t.stale_key_days,
            "source_api": "GET /repos/{o}/{r}/keys",
        }, "remove"))
    return out
