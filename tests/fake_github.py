"""A fake GitHub API for tests, built on httpx.MockTransport.

All data here is synthetic and labelled as such. It models one personal
account, "alice", with three repos that cover the Phase 1 cases:

* alice/app      a direct collaborator (bob, write), a pending invitation
                 (carol), a write deploy key, two secrets, a webhook,
                 no branch protection, and activity by alice and bob
* alice/site     only alice; protected default branch; 2 pages of collaborators
                 are simulated by setting per page paging on this repo
* alice/empty    an empty repo (commits answer 409) whose secrets endpoint
                 is refused (403), to test skipped endpoints
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import httpx

ALICE = {"login": "alice", "id": 1, "type": "User", "site_admin": False}
BOB = {"login": "bob", "id": 2, "type": "User", "site_admin": False}
CAROL = {"login": "carol", "id": 3, "type": "User", "site_admin": False}
DEPENDABOT = {"login": "dependabot[bot]", "id": 9, "type": "Bot", "site_admin": False}


def _repo(rid: int, name: str, **extra) -> dict:
    base = {"id": rid, "full_name": f"alice/{name}", "name": name, "owner": ALICE, "private": False,
            "visibility": "public", "fork": False, "archived": False, "default_branch": "main",
            "created_at": "2023-01-01T00:00:00Z", "pushed_at": "2026-12-01T00:00:00Z"}
    base.update(extra)
    return base


REPOS = [_repo(101, "app"), _repo(102, "site"), _repo(103, "empty", private=True)]


def _collab(user: dict, role: str) -> dict:
    return {**user, "role_name": role, "permissions": {}}


GRAPHQL_APP = {
    "data": {"repository": {
        "pullRequests": {"nodes": [
            {"author": {"login": "bob"}, "createdAt": "2025-06-01T00:00:00Z",
             "reviews": {"nodes": [{"author": {"login": "alice"}, "submittedAt": "2025-06-02T00:00:00Z"}]}},
            {"author": {"login": "bob"}, "createdAt": "2025-05-01T00:00:00Z", "reviews": {"nodes": []}},
            {"author": None, "createdAt": "2024-01-01T00:00:00Z", "reviews": {"nodes": []}},
        ]},
        "issues": {"nodes": [
            {"author": {"login": "alice"}, "createdAt": "2026-11-01T00:00:00Z",
             "comments": {"nodes": [{"author": {"login": "stranger"}, "createdAt": "2026-11-02T00:00:00Z"}]}},
        ]},
    }}
}
GRAPHQL_EMPTY = {"data": {"repository": {"pullRequests": {"nodes": []}, "issues": {"nodes": []}}}}


class FakeGitHub:
    """Routes requests to canned responses and records what was asked."""

    def __init__(self):
        self.calls: list[tuple[str, str]] = []
        self.etag_hits = 0

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    @staticmethod
    def _json(status: int, body, headers: dict | None = None) -> httpx.Response:
        h = {"X-RateLimit-Remaining": "4990", "X-RateLimit-Reset": "9999999999", **(headers or {})}
        return httpx.Response(status, content=json.dumps(body).encode(), headers=h)

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        path, query = url.path, parse_qs(url.query)
        self.calls.append((request.method, path + ("?" + url.query if url.query else "")))

        if request.method == "POST" and path == "/graphql":
            body = json.loads(request.content)
            name = body["variables"]["name"]
            return self._json(200, GRAPHQL_APP if name == "app" else GRAPHQL_EMPTY)

        # ETag support on /user: a matching If-None-Match gets 304.
        if path == "/user":
            if request.headers.get("If-None-Match") == '"user-v1"':
                self.etag_hits += 1
                return httpx.Response(304, headers={"X-RateLimit-Remaining": "4990"})
            return self._json(200, ALICE, {"ETag": '"user-v1"'})

        if path == "/user/repos":
            return self._json(200, REPOS)

        # alice/app
        if path == "/repos/alice/app/collaborators":
            if query.get("affiliation") == ["direct"]:
                return self._json(200, [_collab(BOB, "write")])
            return self._json(200, [_collab(ALICE, "admin"), _collab(BOB, "write"), _collab(DEPENDABOT, "write")])
        if path == "/repos/alice/app/invitations":
            return self._json(200, [{"id": 55, "invitee": CAROL, "inviter": ALICE, "permissions": "write",
                                     "created_at": "2026-10-01T00:00:00Z"}])
        if path == "/repos/alice/app/keys":
            return self._json(200, [{"id": 77, "key": "ssh-ed25519 AAAA", "title": "ci deploy", "read_only": False,
                                     "created_at": "2024-02-01T00:00:00Z", "verified": True}])
        if path == "/repos/alice/app/actions/secrets":
            return self._json(200, {"total_count": 2, "secrets": [
                {"name": "NPM_TOKEN", "created_at": "2023-03-01T00:00:00Z", "updated_at": "2023-03-01T00:00:00Z"},
                {"name": "DEPLOY_KEY", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-06-01T00:00:00Z"},
            ]})
        if path == "/repos/alice/app/hooks":
            return self._json(200, [{"id": 5, "active": True, "events": ["push"], "created_at": "2024-01-01T00:00:00Z",
                                     "config": {"url": "https://hooks.example.com/x?token=abc", "insecure_ssl": "0",
                                                "secret": "********"}}])
        if path == "/repos/alice/app/branches/main/protection":
            return self._json(404, {"message": "Branch not protected"})
        if path == "/repos/alice/app/rules/branches/main":
            return self._json(200, [])
        if path == "/repos/alice/app/commits":
            author = query.get("author", [""])[0]
            if author == "alice":
                return self._json(200, [{"commit": {"committer": {"date": "2026-12-01T00:00:00Z"}}}])
            if author == "bob":
                return self._json(200, [{"commit": {"committer": {"date": "2025-05-20T00:00:00Z"}}}])
            return self._json(200, [])

        # alice/site: collaborators come in two pages via the Link header.
        if path == "/repos/alice/site/collaborators":
            if query.get("affiliation") == ["direct"]:
                return self._json(200, [])
            if query.get("page") == ["2"]:
                return self._json(200, [])
            return self._json(200, [_collab(ALICE, "admin")], {
                "Link": '<https://api.github.com/repos/alice/site/collaborators?affiliation=all&per_page=100&page=2>; rel="next"'})
        if path in ("/repos/alice/site/invitations", "/repos/alice/site/keys", "/repos/alice/site/hooks"):
            return self._json(200, [])
        if path == "/repos/alice/site/actions/secrets":
            return self._json(200, {"total_count": 0, "secrets": []})
        if path == "/repos/alice/site/branches/main/protection":
            return self._json(200, {"required_pull_request_reviews": {"required_approving_review_count": 1},
                                    "enforce_admins": {"enabled": True}, "allow_force_pushes": {"enabled": False}})
        if path == "/repos/alice/site/rules/branches/main":
            return self._json(200, [{"type": "pull_request"}, {"type": "non_fast_forward"}])
        if path == "/repos/alice/site/commits":
            return self._json(200, [{"commit": {"committer": {"date": "2026-11-15T00:00:00Z"}}}])

        # alice/empty
        if path == "/repos/alice/empty/collaborators":
            return self._json(200, [] if query.get("affiliation") == ["direct"] else [_collab(ALICE, "admin")])
        if path in ("/repos/alice/empty/invitations", "/repos/alice/empty/keys", "/repos/alice/empty/hooks",
                    "/repos/alice/empty/rules/branches/main"):
            return self._json(200, [])
        if path == "/repos/alice/empty/actions/secrets":
            return self._json(403, {"message": "Resource not accessible by personal access token"},
                              {"X-Accepted-GitHub-Permissions": "secrets=read"})
        if path == "/repos/alice/empty/branches/main/protection":
            return self._json(403, {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."})
        if path == "/repos/alice/empty/commits":
            return self._json(409, {"message": "Git Repository is empty."})

        return self._json(404, {"message": f"Not Found (fake has no route for {path})"})
