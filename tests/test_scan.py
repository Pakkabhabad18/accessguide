"""End to end scan against the fake GitHub, into an in memory database."""

import pytest
from sqlalchemy import select

from accessguide.connectors.github.client import GitHubClient
from accessguide.connectors.github.scanner import AccountScanner, scan_summary
from accessguide.db import init_db, make_engine, session_factory
from accessguide.model.schema import Activity, Identity, PermissionEdge, Resource
from tests.fake_github import FakeGitHub

TOKEN = "github_pat_" + "B" * 40


@pytest.fixture()
def scanned():
    fake = FakeGitHub()
    engine = make_engine(":memory:")
    init_db(engine)
    session = session_factory(engine)()
    client = GitHubClient(TOKEN, transport=fake.transport())
    scan = AccountScanner(client, session).run()
    return session, scan, fake


def edges_for(session, scan, repo):
    res = session.scalars(select(Resource).where(Resource.scan_id == scan.id, Resource.name == repo)).one()
    rows = session.scalars(select(PermissionEdge).where(PermissionEdge.resource_id == res.id)).all()
    return {(session.get(Identity, e.identity_id).name, e.path_type): e for e in rows}, res


def test_scan_completes_and_only_reads(scanned):
    session, scan, fake = scanned
    assert scan.status == "complete"
    methods = {m for m, _ in fake.calls}
    assert methods <= {"GET", "POST"}
    assert all(path == "/graphql" for m, path in fake.calls if m == "POST")


def test_people_and_paths(scanned):
    session, scan, _ = scanned
    edges, _ = edges_for(session, scan, "alice/app")
    assert edges[("alice", "owner")].level == "admin"
    assert edges[("bob", "direct")].level == "write"
    # A bot with access that was not on the direct list.
    assert edges[("dependabot[bot]", "indirect")].level == "write"
    invite = edges[("carol", "invitation")]
    assert invite.state == "pending" and invite.level == "write"


def test_one_identity_per_person_across_repos(scanned):
    session, scan, _ = scanned
    alices = session.scalars(select(Identity).where(Identity.scan_id == scan.id, Identity.name == "alice")).all()
    assert len(alices) == 1
    # alice owns the account plus three repos.
    assert len(alices[0].edges) == 4


def test_non_human_identities(scanned):
    session, scan, _ = scanned
    edges, res = edges_for(session, scan, "alice/app")
    key = [e for (name, path), e in edges.items() if path == "deploy_key"][0]
    assert key.level == "write"
    secret_names = sorted(n for (n, path) in edges if path == "repo_secret")
    assert secret_names == ["DEPLOY_KEY (alice/app)", "NPM_TOKEN (alice/app)"]
    assert res.attrs["webhooks"][0]["host"] == "hooks.example.com"


def test_branch_protection_states(scanned):
    session, scan, _ = scanned
    status = {r.name: r.attrs["protection"]["status"]
              for r in session.scalars(select(Resource).where(Resource.scan_id == scan.id, Resource.kind == "repo"))}
    assert status == {"alice/app": "not_protected", "alice/site": "protected", "alice/empty": "unknown"}


def test_activity_rows(scanned):
    session, scan, _ = scanned
    bob = session.scalars(select(Identity).where(Identity.scan_id == scan.id, Identity.name == "bob")).one()
    kinds = {a.kind: a for a in session.scalars(select(Activity).where(Activity.identity_id == bob.id))}
    assert kinds["commit"].last_at.isoformat().startswith("2025-05-20")
    assert kinds["pull_request"].count_seen == 2
    # Someone who commented but has no access is not stored.
    assert session.scalars(select(Identity).where(Identity.name == "stranger")).first() is None


def test_skipped_endpoint_is_recorded_with_permission(scanned):
    session, scan, _ = scanned
    secrets = [s for s in scan.skipped if s["endpoint"] == "GET /repos/{o}/{r}/actions/secrets"]
    assert secrets and secrets[0]["status"] == 403
    assert secrets[0]["accepted_permissions"] == "secrets=read"


def test_summary_counts_and_no_names(scanned):
    session, scan, _ = scanned
    summary = scan_summary(session, scan)
    assert summary["repos"] == 3
    assert summary["identities_by_kind"] == {"actions_secret": 2, "deploy_key": 1, "user": 4}
    assert summary["pending_invitations"] == 1
    assert summary["api_requests"] > 0
    text = str(summary)
    for name in ("alice", "bob", "carol", "NPM_TOKEN"):
        assert name not in text
