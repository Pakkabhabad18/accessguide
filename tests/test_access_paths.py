"""Effective access and access path resolution (US2 in the PRD)."""

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from accessguide.connectors.github.client import GitHubClient
from accessguide.connectors.github.org_scanner import OrgScanner
from accessguide.db import init_db, make_engine, session_factory
from accessguide.graph.access import (
    PathInfo,
    effective_access,
    explain_paths,
    identities_by_id,
    resolve_paths,
    resources_by_id,
    team_chain,
)
from accessguide.graph.build import build_graph, node_id, paths_to, who_can_reach
from accessguide.model.schema import Identity, Resource
from tests.fake_org import FakeOrg

TOKEN = "github_pat_" + "D" * 40


# Pure rule tests

PARENTS = {"eng": None, "platform": "eng", "backend": "platform", "frontend": "eng"}


def test_team_chain_three_levels():
    assert team_chain("backend", PARENTS) == ["backend", "platform", "eng"]
    assert team_chain("eng", PARENTS) == ["eng"]


def test_team_chain_stops_on_loop():
    assert team_chain("a", {"a": "b", "b": "a"}) == ["a", "b"]


def test_nested_team_three_levels_deep():
    # Only the grandparent team "eng" has the repo; a backend member gets it
    # through backend -> platform -> eng.
    paths = explain_paths("o/repo", immediate_teams={"backend"}, parent_of=PARENTS,
                          team_repos={"eng": {"o/repo": "write"}}, is_owner=False, is_member=True, base_level="none")
    assert len(paths) == 1
    p = paths[0]
    assert p.type == "nested_team" and p.level == "write"
    assert p.detail["chain"] == ["backend", "platform", "eng"] and p.detail["granted_by"] == "eng"


def test_all_paths_kept_and_highest_wins():
    paths = explain_paths("o/repo", immediate_teams={"backend"}, parent_of=PARENTS,
                          team_repos={"backend": {"o/repo": "triage"}, "platform": {"o/repo": "maintain"}},
                          is_owner=False, is_member=True, base_level="read")
    types = sorted((p.type, p.level) for p in paths)
    assert types == [("base", "read"), ("nested_team", "maintain"), ("team", "triage")]


def test_owner_and_no_base():
    paths = explain_paths("o/repo", immediate_teams=set(), parent_of={}, team_repos={},
                          is_owner=True, is_member=True, base_level="none")
    assert [(p.type, p.level) for p in paths] == [("org_owner", "admin")]


# Full org scan against the fake org

@pytest.fixture()
def org_scan():
    engine = make_engine(":memory:")
    init_db(engine)
    session = session_factory(engine)()
    client = GitHubClient(TOKEN, transport=FakeOrg().transport())
    scan = OrgScanner(client, session, "acme").run()
    counts = resolve_paths(session, scan)
    return session, scan, counts


def lines_by_name(session, scan):
    idents, res = identities_by_id(session, scan.id), resources_by_id(session, scan.id)
    return {(idents[ln.identity_id].name, res[ln.resource_id].name): ln
            for ln in effective_access(session, scan.id)}


def test_immediate_team_membership(org_scan):
    session, scan, _ = org_scan
    lines = lines_by_name(session, scan)
    dana = lines[("dana", "acme/api")]
    # dana is listed on platform by GitHub only because backend is a child team.
    nested = [p for p in dana.paths if p.type == "nested_team"]
    assert nested and nested[0].detail["chain"] == ["backend", "platform"]
    assert not [p for p in dana.paths if p.type == "team"]


def test_effective_level_and_every_path(org_scan):
    session, scan, _ = org_scan
    lines = lines_by_name(session, scan)
    frank = lines[("frank", "acme/api")]
    assert frank.level == "admin"
    assert {p.type for p in frank.paths} == {"direct", "team", "base"}
    erin = lines[("erin", "acme/api")]
    assert erin.level == "write" and {p.type for p in erin.paths} == {"team", "base"}
    assert lines[("olga", "acme/docs")].path_types == {"org_owner", "base"}


def test_unexplained_access_is_kept_not_dropped(org_scan):
    session, scan, counts = org_scan
    zed = lines_by_name(session, scan)[("zed", "acme/docs")]
    assert zed.level == "write" and zed.path_types == {"unexplained"}
    assert counts["unexplained"] == 1


def test_no_indirect_edges_left(org_scan):
    session, scan, counts = org_scan
    for ln in effective_access(session, scan.id):
        assert "indirect" not in ln.path_types
    assert counts["indirect_replaced"] > 0


def test_org_non_human_identities(org_scan):
    session, scan, _ = org_scan
    kinds = {i.kind for i in session.scalars(select(Identity).where(Identity.scan_id == scan.id))}
    assert {"github_app", "actions_secret", "deploy_key", "user"} <= kinds
    skipped = [s for s in scan.skipped if s["endpoint"] == "GET /orgs/{org}/personal-access-tokens"]
    assert skipped and skipped[0]["accepted_permissions"] == "organization_personal_access_tokens=read"


def test_graph_paths_follow_team_nesting(org_scan):
    session, scan, _ = org_scan
    g = build_graph(session, scan.id)
    dana = session.scalars(select(Identity).where(Identity.scan_id == scan.id, Identity.name == "dana")).one()
    api = session.scalars(select(Resource).where(Resource.scan_id == scan.id, Resource.name == "acme/api")).one()
    routes = paths_to(g, node_id("identity", dana.id), node_id("repo", api.id))
    assert ["dana", "acme/backend", "acme/platform", "acme/api"] in routes
    writers = {g.nodes[n]["label"] for n in who_can_reach(g, node_id("repo", api.id), "write")}
    assert {"dana", "erin", "gina", "frank", "hank", "oscar"} <= writers
