"""PEER_OUTLIER: a higher level on a repo than most people on the same team.

For each team and each repo: take the team's members who have access to
the repo. Members of child teams count as members of the parent, the same
way GitHub counts them. If the group is at least min_peer_group people and
fewer than peer_share of the others have this person's level or higher,
the person is an outlier. Small teams are skipped, because "1 of 2 peers"
says little.
"""

from accessguide.findings.common import person_repo_lines, path_evidence
from accessguide.findings.context import FindingContext, FindingDraft
from accessguide.model.permissions import rank

TYPE = "PEER_OUTLIER"


def full_members(ctx: FindingContext) -> dict[int, set[int]]:
    """Team id -> members of the team and of every team nested below it."""
    teams = {r.id: r for r in ctx.resources.values() if r.kind == "team"}
    by_slug = {t.attrs.get("slug"): tid for tid, t in teams.items()}
    children: dict[int, list[int]] = {tid: [] for tid in teams}
    for tid, t in teams.items():
        parent = by_slug.get(t.attrs.get("parent_slug"))
        if parent is not None:
            children[parent].append(tid)

    def collect(tid: int, seen: set[int]) -> set[int]:
        if tid in seen:
            return set()
        seen.add(tid)
        people = set(ctx.team_members.get(tid, set()))
        for child in children[tid]:
            people |= collect(child, seen)
        return people

    return {tid: collect(tid, set()) for tid in teams}


def detect(ctx: FindingContext) -> list[FindingDraft]:
    level_of = {(ln.identity_id, ln.resource_id): ln.level for ln in ctx.lines}
    lines = {(ln.identity_id, ln.resource_id): ln for ln in person_repo_lines(ctx)}
    out, seen = [], set()
    for team_id, members in full_members(ctx).items():
        team = ctx.resources[team_id]
        repo_ids = {res for (_i, res) in level_of if ctx.resources[res].kind == "repo"}
        for repo_id in repo_ids:
            group = [m for m in members if (m, repo_id) in level_of]
            if len(group) < ctx.t.min_peer_group:
                continue
            for person in group:
                line = lines.get((person, repo_id))
                if line is None or (person, repo_id) in seen:
                    continue
                peers = [m for m in group if m != person]
                same_or_higher = sum(1 for m in peers if rank(level_of[(m, repo_id)]) >= rank(line.level))
                share = same_or_higher / len(peers)
                if share >= ctx.t.peer_share or rank(line.level) <= rank("read"):
                    continue
                seen.add((person, repo_id))
                out.append(FindingDraft(TYPE, "medium" if line.level == "admin" else "low", person, repo_id, {
                    "level": line.level, "team": team.attrs.get("slug"),
                    "peers": len(peers), "peers_with_same_or_higher": same_or_higher,
                    "peer_share": round(share, 2), "threshold_share": ctx.t.peer_share,
                    "peer_levels": sorted(level_of[(m, repo_id)] for m in peers),
                    "paths": path_evidence(line),
                    "source_api": "team membership and effective access",
                }, "downgrade"))
    return out
