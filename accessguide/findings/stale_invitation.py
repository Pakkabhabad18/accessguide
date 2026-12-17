"""STALE_INVITATION: a repo or org invitation pending for more than 7 days.
An open invitation can still be accepted by whoever controls that account
or email, long after the reason for it is gone."""

from accessguide.findings.context import FindingContext, FindingDraft

TYPE = "STALE_INVITATION"


def detect(ctx: FindingContext) -> list[FindingDraft]:
    out = []
    for line in ctx.pending:
        invite = next((p for p in line.paths if p.type == "invitation"), None)
        if invite is None:
            continue
        days = ctx.days_since(invite.granted_at)
        if days is None or days <= ctx.t.stale_invite_days:
            continue
        out.append(FindingDraft(TYPE, "low", line.identity_id, line.resource_id, {
            "level": line.level, "invited_at": ctx.iso(invite.granted_at), "days_pending": days,
            "inviter": invite.detail.get("inviter"), "threshold_days": ctx.t.stale_invite_days,
            "source_api": "GET /repos/{o}/{r}/invitations or GET /orgs/{org}/invitations",
        }, "remove"))
    return out
