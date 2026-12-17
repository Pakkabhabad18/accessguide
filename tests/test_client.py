"""Tests for the read only client: no writes, caching, paging, rate limits."""

import httpx
import pytest

from accessguide.connectors.github.cache import ResponseCache
from accessguide.connectors.github.client import (
    GitHubClient,
    GitHubError,
    RateLimitError,
    WriteNotAllowed,
    _next_link,
    _route_key,
)
from tests.fake_github import FakeGitHub

TOKEN = "github_pat_" + "A" * 40


def make_client(fake, **kw):
    return GitHubClient(TOKEN, transport=fake.transport(), **kw)


def test_rest_methods_other_than_get_are_refused():
    client = make_client(FakeGitHub())
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(WriteNotAllowed):
            client._send(method, "https://api.github.com/repos/alice/app/collaborators/bob")


def test_graphql_mutation_is_refused_before_sending():
    fake = FakeGitHub()
    client = make_client(fake)
    with pytest.raises(WriteNotAllowed):
        client.graphql("mutation { deleteRepository(input: {}) { clientMutationId } }")
    assert fake.calls == []  # nothing reached the network


def test_client_has_no_write_methods():
    # The public surface is get, get_paginated and graphql only.
    public = {n for n in dir(GitHubClient) if not n.startswith("_")}
    assert public == {"get", "get_paginated", "graphql", "close"}


def test_etag_cache_serves_304(tmp_path):
    fake = FakeGitHub()
    client = make_client(fake, cache=ResponseCache(tmp_path))
    first = client.get("/user")
    second = client.get("/user")
    assert first.status == 200 and second.status == 304
    assert second.body == first.body
    assert client.stats.not_modified == 1 and fake.etag_hits == 1


def test_cache_never_contains_the_token(tmp_path):
    client = make_client(FakeGitHub(), cache=ResponseCache(tmp_path))
    client.get("/user")
    for f in tmp_path.iterdir():
        assert TOKEN not in f.read_text()


def test_pagination_follows_link_header():
    client = make_client(FakeGitHub())
    people = client.get_paginated("/repos/alice/site/collaborators", {"affiliation": "all"})
    assert [p["login"] for p in people] == ["alice"]
    assert client.stats.requests == 2  # page 1 and the empty page 2


def test_wrapped_list_uses_item_key():
    client = make_client(FakeGitHub())
    secrets = client.get_paginated("/repos/alice/app/actions/secrets", item_key="secrets")
    assert [s["name"] for s in secrets] == ["NPM_TOKEN", "DEPLOY_KEY"]


def test_error_keeps_permission_hint():
    client = make_client(FakeGitHub())
    with pytest.raises(GitHubError) as info:
        client.get("/repos/alice/empty/actions/secrets")
    assert info.value.status == 403
    assert info.value.accepted_permissions == "secrets=read"
    assert client.stats.accepted_permissions["/repos/{o}/{r}/actions/secrets"] == "secrets=read"


def test_short_rate_limit_waits_then_retries():
    calls = {"n": 0}
    waits = []

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(403, json={"message": "secondary rate limit"}, headers={"Retry-After": "2"})
        return httpx.Response(200, json={"ok": True})

    client = GitHubClient(TOKEN, transport=httpx.MockTransport(handler), sleep=waits.append)
    assert client.get("/user").body == {"ok": True}
    assert waits == [2.0]


def test_long_rate_limit_stops_cleanly():
    def handler(request):
        return httpx.Response(403, json={"message": "rate limit"}, headers={"Retry-After": "3600"})

    client = GitHubClient(TOKEN, transport=httpx.MockTransport(handler), sleep=lambda s: None)
    with pytest.raises(RateLimitError):
        client.get("/user")


def test_next_link_and_route_key():
    header = '<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"'
    assert _next_link(header) == "https://api.github.com/x?page=2"
    assert _next_link(None) is None
    assert _route_key("/repos/alice/app/branches/main/protection") == "/repos/{o}/{r}/branches/{b}/protection"
