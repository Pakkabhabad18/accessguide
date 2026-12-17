"""Effective access and access paths.

Two steps:

1. resolve_paths(session, scan) runs once after an org scan. For every
   person with access to an org repo, it works out which of these explain
   that access, and stores each one as its own PermissionEdge:
     org_owner    the person is an org owner (admin on every repo)
     base         the org base permission (every member gets it)
     team         an immediate team of the person has the repo
     nested_team  a parent, grandparent ... of that team has the repo
   GitHub's collaborators API reports the person's effective level. If the
   strongest explained path is lower than that level, an "unexplained"
   edge is added at the reported level, so nothing is silently dropped.
   The "indirect" edge from the scan is then replaced by the resolved ones.

2. effective_access(session, scan_id) returns one AccessLine per identity
   per repo: the highest level across its active edges, and every edge
   as a path. This is what findings and reviews work on.

explain_paths() holds the rule itself and is a pure function, so it is
tested directly with small inputs.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from accessguide.model.permissions import highest, rank
from accessguide.model.schema import Identity, PermissionEdge, Resource, Scan

# Edges that describe a route to a repo. Membership edges (org_member,
# team_member) are context, not access, and are not lines in a review.
REPO_PATHS = {"owner", "direct", "indirect", "org_owner", "base", "team", "nested_team", "unexplained",
              "deploy_key", "repo_secret", "invitation"}


@dataclass
class PathInfo:
    """One way an identity reaches a resource."""

    type: str
    level: str
    detail: dict = field(default_factory=dict)
    granted_at: object = None


@dataclass
class AccessLine:
    """One identity's access to one resource: the unit an owner reviews."""

    identity_id: int
    resource_id: int
    level: str
    paths: list[PathInfo]
    state: str = "active"

    @property
    def path_types(self) -> set[str]:
        return {p.type for p in self.paths}


def team_chain(team: str, parent_of: dict[str, str | None]) -> list[str]:
    """The team and its ancestors, nearest first: [backend, platform, eng].
    Stops on a loop, which GitHub does not allow but bad data could hold."""
    chain, seen = [], set()
    current: str | None = team
    while current and current not in seen:
        chain.append(current)
        seen.add(current)
        current = parent_of.get(current)
    return chain


def explain_paths(repo: str, *, immediate_teams: set[str], parent_of: dict[str, str | None],
                  team_repos: dict[str, dict[str, str]], is_owner: bool, is_member: bool,
                  base_level: str) -> list[PathInfo]:
    """All org level paths that give one person access to one repo.

    immediate_teams: teams the person is an immediate member of
    parent_of:       team slug -> parent slug (or None)
    team_repos:      team slug -> {repo full name: level}
    """
    paths: list[PathInfo] = []
    if is_owner:
        paths.append(PathInfo("org_owner", "admin", {"reason": "org owners are admin on every repo"}))
    if is_member and rank(base_level) >= rank("read"):
        paths.append(PathInfo("base", base_level, {"reason": "org base permission"}))
    for team in sorted(immediate_teams):
        chain = team_chain(team, parent_of)
        for depth, ancestor in enumerate(chain):
            level = team_repos.get(ancestor, {}).get(repo)
            if level is None:
                continue
            if depth == 0:
                paths.append(PathInfo("team", level, {"team": team}))
            else:
                # Keep the whole chain so the reason can say
                # "member of backend, which is inside platform, which has write".
                paths.append(PathInfo("nested_team", level,
                                      {"team": team, "granted_by": ancestor, "chain": chain[: depth + 1]}))
    return paths


def resolve_paths(session: Session, scan: Scan) -> dict:
    """Replace "indirect" edges of an org scan with explained paths.
    Returns counts of what was added, for the scan notes."""
    sid = scan.id
    org = session.scalars(select(Resource).where(Resource.scan_id == sid, Resource.kind == "org")).first()
    if org is None:
        return {"resolved": 0, "note": "not an org scan"}
    base_level = org.attrs.get("base_permission", "none")

    teams = session.scalars(select(Resource).where(Resource.scan_id == sid, Resource.kind == "team")).all()
    slug_of = {t.id: t.attrs["slug"] for t in teams}
    parent_of = {t.attrs["slug"]: t.attrs.get("parent_slug") for t in teams}
    team_repos = {t.attrs["slug"]: t.attrs.get("repos", {}) for t in teams}

    # Who is an owner, a member, and which teams each person is immediately in.
    owners, members = set(), set()
    teams_of: dict[int, set[str]] = defaultdict(set)
    for e in session.scalars(select(PermissionEdge).where(PermissionEdge.scan_id == sid,
                                                         PermissionEdge.state == "active")):
        if e.path_type == "org_owner":
            owners.add(e.identity_id)
        elif e.path_type == "org_member":
            members.add(e.identity_id)
        elif e.path_type == "team_member":
            teams_of[e.identity_id].add(slug_of[e.resource_id])
    members |= owners

    repos = {r.id: r for r in session.scalars(select(Resource).where(Resource.scan_id == sid, Resource.kind == "repo"))}
    counts: dict[str, int] = defaultdict(int)

    # Group the collaborator edges (direct and indirect) per person per repo.
    grouped: dict[tuple[int, int], list[PermissionEdge]] = defaultdict(list)
    for e in session.scalars(select(PermissionEdge).where(
            PermissionEdge.scan_id == sid, PermissionEdge.path_type.in_(["direct", "indirect"]),
            PermissionEdge.state == "active")):
        if e.resource_id in repos:
            grouped[(e.identity_id, e.resource_id)].append(e)

    for (identity_id, repo_id), edges in grouped.items():
        repo = repos[repo_id]
        reported = highest([e.level for e in edges])
        found = explain_paths(repo.name, immediate_teams=teams_of.get(identity_id, set()), parent_of=parent_of,
                              team_repos=team_repos, is_owner=identity_id in owners,
                              is_member=identity_id in members, base_level=base_level)
        is_direct = any(e.path_type == "direct" for e in edges)
        for p in found:
            session.add(PermissionEdge(scan_id=sid, identity_id=identity_id, resource_id=repo_id, level=p.level,
                                       level_rank=rank(p.level), path_type=p.type,
                                       path_detail={**p.detail, "reported_level": reported},
                                       state="active", source_api="resolved from org, team and member data"))
            counts[p.type] += 1

        explained = highest([p.level for p in found])
        if is_direct:
            # The collaborators API gives the effective level, not the level of
            # the direct grant itself. When other paths exist, say so.
            for e in edges:
                if e.path_type == "direct" and found:
                    e.path_detail = {**e.path_detail, "note": "level shown is the effective level; "
                                     "the direct grant itself may be lower"}
        elif rank(explained) < rank(reported):
            session.add(PermissionEdge(scan_id=sid, identity_id=identity_id, resource_id=repo_id, level=reported,
                                       level_rank=rank(reported), path_type="unexplained",
                                       path_detail={"reported_level": reported, "explained_level": explained},
                                       state="active", source_api="GET /repos/{o}/{r}/collaborators"))
            counts["unexplained"] += 1

        for e in edges:
            if e.path_type == "indirect":
                session.delete(e)
                counts["indirect_replaced"] += 1

    scan.notes = {**(scan.notes or {}), "path_resolution": dict(counts)}
    session.commit()
    return dict(counts)


def effective_access(session: Session, scan_id: int, resource_kinds: tuple[str, ...] = ("repo", "org"),
                     include_pending: bool = True) -> list[AccessLine]:
    """One line per identity per resource with its highest level and all paths."""
    kinds = {r.id for r in session.scalars(select(Resource).where(Resource.scan_id == scan_id,
                                                                  Resource.kind.in_(resource_kinds)))}
    lines: dict[tuple[int, int, str], AccessLine] = {}
    for e in session.scalars(select(PermissionEdge).where(PermissionEdge.scan_id == scan_id)):
        if e.resource_id not in kinds or e.path_type in ("org_member", "team_member"):
            continue
        if e.state == "pending" and not include_pending:
            continue
        key = (e.identity_id, e.resource_id, e.state)
        line = lines.get(key)
        path = PathInfo(e.path_type, e.level, e.path_detail or {}, e.granted_at)
        if line is None:
            lines[key] = AccessLine(e.identity_id, e.resource_id, e.level, [path], e.state)
        else:
            line.paths.append(path)
            line.level = highest([line.level, e.level])
    return list(lines.values())


def describe_path(p: PathInfo) -> str:
    """Plain words for one path, used in reports and reasons."""
    if p.type == "owner":
        return "owns the account"
    if p.type == "org_owner":
        return "org owner"
    if p.type == "base":
        return f"org base permission ({p.level})"
    if p.type == "direct":
        return "added directly as a collaborator"
    if p.type == "team":
        return f"team {p.detail.get('team')} has {p.level}"
    if p.type == "nested_team":
        chain = " inside ".join(p.detail.get("chain", []))
        return f"team {chain}; {p.detail.get('granted_by')} has {p.level}"
    if p.type == "invitation":
        return "pending invitation"
    if p.type == "unexplained":
        return f"GitHub reports {p.level}, no stored path explains it"
    return p.type.replace("_", " ")


def identities_by_id(session: Session, scan_id: int) -> dict[int, Identity]:
    return {i.id: i for i in session.scalars(select(Identity).where(Identity.scan_id == scan_id))}


def resources_by_id(session: Session, scan_id: int) -> dict[int, Resource]:
    return {r.id: r for r in session.scalars(select(Resource).where(Resource.scan_id == scan_id))}
