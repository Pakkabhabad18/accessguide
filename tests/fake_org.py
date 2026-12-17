"""A fake GitHub organisation, "acme", for Phase 2 tests. Synthetic data.

People (org role, how they reach acme/api, activity on api):
  olga   owner   org owner                          commits 2026-12-10  healthy
  otto   owner   org owner                          none anywhere       DORMANT_ADMIN (org)
  erin   member  team platform (write)              commits 2026-12-01  healthy
  gina   member  team platform (write)              commits 2026-11-20  healthy
  frank  member  platform + direct admin            commits 2026-05-01  DORMANT_ADMIN, PEER_OUTLIER
  dana   member  team backend, inside platform      none                INDIRECT_ONLY_ACCESS, OVER_PRIVILEGED
  hank   member  direct write                       commits 2026-02-20  DORMANT_WRITE
  oscar  outside direct write                       commits 2025-01-10  OUTSIDE_COLLABORATOR_STALE, DORMANT_WRITE
  zed    none    on acme/docs only, write, no path  none                OVER_PRIVILEGED, "unexplained" path

Org level: base permission read; app "ci-bot" with contents write on all
repos; org secret LEGACY_TOKEN last updated 2023-01-01; invitation to ivy
since 2026-11-01; write deploy key on api created 2024-02-01; api has no
branch protection and was pushed 2026-12-10; docs is protected.

The expected findings for a clock of 2026-12-17 are in EXPECTED below.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import httpx


def user(login: str, uid: int, kind: str = "User") -> dict:
    return {"login": login, "id": uid, "type": kind, "site_admin": False}


U = {name: user(name, i) for i, name in enumerate(
    ["olga", "otto", "erin", "gina", "frank", "dana", "hank", "oscar", "zed"], start=100)}

ORG = {"login": "acme", "id": 1, "default_repository_permission": "read", "plan": {"name": "free"},
       "two_factor_requirement_enabled": False, "created_at": "2022-01-01T00:00:00Z"}


def repo(rid, name, pushed):
    return {"id": rid, "full_name": f"acme/{name}", "name": name, "owner": {"login": "acme", "type": "Organization"},
            "private": False, "visibility": "public", "fork": False, "archived": False, "default_branch": "main",
            "created_at": "2022-01-01T00:00:00Z", "pushed_at": pushed}


REPOS = [repo(201, "api", "2026-12-10T00:00:00Z"), repo(202, "docs", "2026-12-05T00:00:00Z")]


def collab(name, role):
    return {**U[name], "role_name": role, "permissions": {}}


API_ALL = [collab("olga", "admin"), collab("otto", "admin"), collab("frank", "admin"), collab("erin", "write"),
           collab("gina", "write"), collab("dana", "write"), collab("hank", "write"), collab("oscar", "write")]
API_DIRECT = [collab("frank", "admin"), collab("hank", "write"), collab("oscar", "write")]
DOCS_ALL = [collab("olga", "admin"), collab("otto", "admin"), collab("erin", "read"), collab("gina", "read"),
            collab("frank", "read"), collab("dana", "read"), collab("hank", "read"), collab("zed", "write")]

API_COMMITS = {"olga": "2026-12-10", "erin": "2026-12-01", "gina": "2026-11-20", "frank": "2026-05-01",
               "hank": "2026-02-20", "oscar": "2025-01-10"}
DOCS_COMMITS = {"olga": "2026-12-05"}

# (type, identity name or None, resource name) for clock 2026-12-17.
EXPECTED = {
    ("DORMANT_ADMIN", "frank", "acme/api"),
    ("DORMANT_ADMIN", "otto", "acme"),
    ("DORMANT_WRITE", "hank", "acme/api"),
    ("DORMANT_WRITE", "oscar", "acme/api"),
    ("OVER_PRIVILEGED", "dana", "acme/api"),
    ("OVER_PRIVILEGED", "zed", "acme/docs"),
    ("OUTSIDE_COLLABORATOR_STALE", "oscar", "acme/api"),
    ("INDIRECT_ONLY_ACCESS", "dana", "acme/api"),
    ("PEER_OUTLIER", "frank", "acme/api"),
    ("STALE_DEPLOY_KEY", "deploy (acme/api)", "acme/api"),
    ("BROAD_APP_INSTALL", "ci-bot", "acme"),
    ("STALE_SECRET", "LEGACY_TOKEN (acme)", "acme"),
    ("UNPROTECTED_DEFAULT_BRANCH", None, "acme/api"),
    ("STALE_INVITATION", "ivy", "acme"),
}
HEALTHY = {"olga", "erin", "gina"}


class FakeOrg:
    def __init__(self, base_permission: str = "read"):
        self.calls: list[tuple[str, str]] = []
        self.base_permission = base_permission

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    @staticmethod
    def j(status, body, headers=None):
        return httpx.Response(status, content=json.dumps(body).encode(),
                              headers={"X-RateLimit-Remaining": "4000", **(headers or {})})

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        path, q = url.path, parse_qs(url.query)
        self.calls.append((request.method, path))
        if request.method == "POST" and path == "/graphql":
            return self.j(200, {"data": {"repository": {"pullRequests": {"nodes": []}, "issues": {"nodes": []}}}})

        routes = {
            "/orgs/acme": {**ORG, "default_repository_permission": self.base_permission},
            "/orgs/acme/outside_collaborators": [U["oscar"]],
            "/orgs/acme/invitations": [{"id": 9, "login": "ivy", "role": "direct_member",
                                        "created_at": "2026-11-01T00:00:00Z", "inviter": {"login": "olga"}}],
            "/orgs/acme/teams": [{"id": 1, "slug": "platform", "parent": None, "privacy": "closed"},
                                 {"id": 2, "slug": "backend", "parent": {"slug": "platform"}, "privacy": "closed"}],
            # GitHub lists child team members on the parent too: dana appears on both.
            "/orgs/acme/teams/platform/members": [U["erin"], U["gina"], U["frank"], U["dana"]],
            "/orgs/acme/teams/backend/members": [U["dana"]],
            "/orgs/acme/teams/platform/repos": [{**REPOS[0], "role_name": "write"}],
            "/orgs/acme/teams/backend/repos": [],
            "/orgs/acme/installations": {"total_count": 1, "installations": [
                {"id": 500, "app_slug": "ci-bot", "repository_selection": "all",
                 "permissions": {"contents": "write", "metadata": "read"}, "created_at": "2024-03-01T00:00:00Z"}]},
            "/orgs/acme/actions/secrets": {"total_count": 1, "secrets": [
                {"name": "LEGACY_TOKEN", "created_at": "2023-01-01T00:00:00Z", "updated_at": "2023-01-01T00:00:00Z",
                 "visibility": "all"}]},
            "/orgs/acme/repos": REPOS,
            "/repos/acme/api/invitations": [], "/repos/acme/docs/invitations": [],
            "/repos/acme/api/keys": [{"id": 70, "key": "ssh-ed25519 AAAA", "title": "deploy", "read_only": False,
                                      "created_at": "2024-02-01T00:00:00Z"}],
            "/repos/acme/docs/keys": [],
            "/repos/acme/api/actions/secrets": {"total_count": 0, "secrets": []},
            "/repos/acme/docs/actions/secrets": {"total_count": 0, "secrets": []},
            "/repos/acme/api/hooks": [], "/repos/acme/docs/hooks": [],
            "/repos/acme/api/rules/branches/main": [], "/repos/acme/docs/rules/branches/main": [],
            "/repos/acme/docs/branches/main/protection": {"required_pull_request_reviews":
                                                          {"required_approving_review_count": 1}},
        }
        if path == "/orgs/acme/members":
            role = q.get("role", ["all"])[0]
            people = ["olga", "otto"] if role == "admin" else ["erin", "gina", "frank", "dana", "hank"]
            return self.j(200, [U[n] for n in people])
        if path == "/orgs/acme/personal-access-tokens":
            return self.j(403, {"message": "Must be an organization owner"},
                          {"X-Accepted-GitHub-Permissions": "organization_personal_access_tokens=read"})
        if path == "/repos/acme/api/branches/main/protection":
            return self.j(404, {"message": "Branch not protected"})
        if path in ("/repos/acme/api/collaborators", "/repos/acme/docs/collaborators"):
            direct = q.get("affiliation") == ["direct"]
            if path.endswith("api/collaborators"):
                return self.j(200, API_DIRECT if direct else API_ALL)
            return self.j(200, [] if direct else DOCS_ALL)
        if path in ("/repos/acme/api/commits", "/repos/acme/docs/commits"):
            table = API_COMMITS if "/api/" in path else DOCS_COMMITS
            day = table.get(q.get("author", [""])[0])
            return self.j(200, [{"commit": {"committer": {"date": f"{day}T00:00:00Z"}}}] if day else [])
        if path in routes:
            return self.j(200, routes[path])
        return self.j(404, {"message": f"no fake route {path}"})
