"""Build a NetworkX graph from one scan, for path queries and the graph view.

Nodes:  identity:<id>, team:<id>, repo:<id>, org:<id>
Edges:  identity -> team   (team_member)
        team -> team       (child -> parent, "inside")
        team -> repo       (team has a level on the repo)
        identity -> repo / org  (every other path, with its level)

The graph is rebuilt from the database each time. Small orgs have a few
thousand edges, which NetworkX handles in memory without trouble.
"""

from __future__ import annotations

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from accessguide.model.permissions import rank
from accessguide.model.schema import Identity, PermissionEdge, Resource


def node_id(kind: str, row_id: int) -> str:
    return f"{kind}:{row_id}"


def build_graph(session: Session, scan_id: int) -> nx.MultiDiGraph:
    """Graph of one scan. Team edges are drawn as their own hops so a
    nested team path is a real path in the graph."""
    g = nx.MultiDiGraph()
    resources = {r.id: r for r in session.scalars(select(Resource).where(Resource.scan_id == scan_id))}
    repo_by_name = {r.name: r for r in resources.values() if r.kind == "repo"}

    for ident in session.scalars(select(Identity).where(Identity.scan_id == scan_id)):
        g.add_node(node_id("identity", ident.id), label=ident.name, kind=ident.kind, human=ident.is_human)
    for res in resources.values():
        g.add_node(node_id(res.kind, res.id), label=res.name, kind=res.kind)

    for res in resources.values():
        if res.kind != "team":
            continue
        parent = res.attrs.get("parent_slug")
        if parent:
            for other in resources.values():
                if other.kind == "team" and other.attrs.get("slug") == parent:
                    g.add_edge(node_id("team", res.id), node_id("team", other.id), type="inside", level="member")
        for repo_name, level in res.attrs.get("repos", {}).items():
            repo = repo_by_name.get(repo_name)
            if repo:
                g.add_edge(node_id("team", res.id), node_id("repo", repo.id), type="team_grant", level=level)

    for e in session.scalars(select(PermissionEdge).where(PermissionEdge.scan_id == scan_id)):
        target = resources[e.resource_id]
        # team and nested_team edges are already represented by the hops above
        if e.path_type in ("team", "nested_team"):
            continue
        g.add_edge(node_id("identity", e.identity_id), node_id(target.kind, target.id),
                   type=e.path_type, level=e.level, state=e.state)
    return g


def paths_to(g: nx.MultiDiGraph, identity_node: str, repo_node: str, cutoff: int = 6) -> list[list[str]]:
    """Every simple route from an identity to a repo, as node labels.
    A person in backend (inside platform) with platform -> repo gives
    [person, backend, platform, repo]."""
    routes = []
    for path in nx.all_simple_paths(g, identity_node, repo_node, cutoff=cutoff):
        routes.append([g.nodes[n].get("label", n) for n in path])
    return routes


def who_can_reach(g: nx.MultiDiGraph, repo_node: str, min_level: str = "write") -> set[str]:
    """Identity nodes with at least min_level on a repo, through any route.
    Used later by "Ask the graph" questions."""
    found = set()
    for src, _dst, data in g.in_edges(repo_node, data=True):
        if rank(data.get("level", "none")) < rank(min_level) or data.get("state") == "pending":
            continue
        if src.startswith("identity:"):
            found.add(src)
        else:
            # A team: everyone who can walk into this team (members of it or of a child team).
            for ancestor in nx.ancestors(g, src):
                if ancestor.startswith("identity:"):
                    found.add(ancestor)
    return found
