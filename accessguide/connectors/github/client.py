"""Read only GitHub API client.

What it guarantees (SECURITY.md, rule 1):
* REST calls can only be GET. There is no method for POST, PUT, PATCH or DELETE.
* The only POST is to /graphql, and any GraphQL text containing a mutation
  is refused before it is sent.

What it adds on top of plain HTTP:
* ETag caching (see cache.py), so repeat scans cost few requests.
* Pagination through the Link header.
* Rate limit handling: waits for the reset if it is short, else stops cleanly.
* Counters for the scan cost (evaluation E7).
* On 403 or 404, it keeps GitHub's X-Accepted-GitHub-Permissions header,
  which names the fine grained permission the endpoint needs. The scanner
  uses it to tell the user exactly which permission is missing.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlencode

import httpx

from accessguide.connectors.github.cache import ResponseCache
from accessguide.redact import redact

log = logging.getLogger(__name__)

API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"

# Matches a GraphQL operation that changes data. Comments are not stripped,
# so even a commented "mutation" is refused; that is the safe direction.
MUTATION_PATTERN = re.compile(r"\bmutation\b", re.IGNORECASE)


class GitHubError(Exception):
    """An API call failed. Carries what the scanner needs to report it."""

    def __init__(self, status: int, path: str, message: str, accepted_permissions: str | None = None):
        self.status = status
        self.path = path
        self.message = message
        self.accepted_permissions = accepted_permissions
        super().__init__(redact(f"GitHub {status} on {path}: {message}"))


class RateLimitError(GitHubError):
    """Rate limit reached and the reset is too far away to wait for."""


class WriteNotAllowed(Exception):
    """Raised when code tries to send anything that could change data."""


@dataclass
class Stats:
    """Request counters for one scan."""

    requests: int = 0           # HTTP requests actually sent
    not_modified: int = 0       # 304 answers served from the cache
    graphql_requests: int = 0
    rate_limit_remaining: int | None = None
    rate_limit_reset: int | None = None
    # Permission header seen per endpoint, to confirm SECURITY.md's table.
    accepted_permissions: dict[str, str] = field(default_factory=dict)


@dataclass
class Page:
    """One decoded response."""

    status: int
    body: Any
    link: str | None


def _next_link(link_header: str | None) -> str | None:
    """Pull the rel="next" URL out of a Link header, if present."""
    if not link_header:
        return None
    for part in link_header.split(","):
        section = part.split(";")
        if len(section) >= 2 and 'rel="next"' in section[1]:
            return section[0].strip().strip("<>")
    return None


def _route_key(path: str) -> str:
    """Turn /repos/alice/app/keys into /repos/{o}/{r}/keys so permission
    headers can be grouped by endpoint, without names in the key."""
    path = path.split("?")[0]
    path = re.sub(r"^/repos/[^/]+/[^/]+", "/repos/{o}/{r}", path)
    path = re.sub(r"^/orgs/[^/]+", "/orgs/{org}", path)
    path = re.sub(r"/branches/[^/]+", "/branches/{b}", path)
    path = re.sub(r"/teams/[^/]+", "/teams/{slug}", path)
    return path


class GitHubClient:
    """Small read only client. One instance per scan."""

    def __init__(
        self,
        token: str,
        cache: ResponseCache | None = None,
        transport: httpx.BaseTransport | None = None,
        base_url: str = API_URL,
        max_wait_seconds: int = 60,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.base_url = base_url.rstrip("/")
        self.cache = cache
        self.stats = Stats()
        self.max_wait_seconds = max_wait_seconds
        self._sleep = sleep
        # The token lives only in this client's default headers, in memory.
        self._http = httpx.Client(
            base_url=self.base_url,
            transport=transport,
            timeout=30.0,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "accessguide",
            },
        )

    def close(self) -> None:
        self._http.close()

    # Low level sending. Every request goes through here.

    def _send(self, method: str, url: str, headers: dict | None = None, json_body: Any = None) -> httpx.Response:
        """Send one request after the read only checks, with rate limit
        handling and one retry on a short wait."""
        if method == "POST":
            if not url.endswith("/graphql"):
                raise WriteNotAllowed(f"POST is only allowed to /graphql, not {url}")
            if json_body is None or MUTATION_PATTERN.search(str(json_body.get("query", ""))):
                raise WriteNotAllowed("GraphQL mutations are not allowed in a read only scan")
        elif method != "GET":
            raise WriteNotAllowed(f"{method} is not allowed in a read only scan")

        for attempt in range(2):
            self.stats.requests += 1
            response = self._http.request(method, url, headers=headers, json=json_body)
            self._record_rate_limit(response)
            self._record_permission_header(url, response)
            wait = self._rate_limit_wait(response)
            if wait is None:
                return response
            if attempt == 0 and wait <= self.max_wait_seconds:
                log.info("Rate limited, waiting %s seconds", int(wait))
                self._sleep(wait)
                continue
            raise RateLimitError(response.status_code, url, f"rate limit reached; resets in {int(wait)} seconds")
        return response  # pragma: no cover (loop always returns or raises)

    def _record_rate_limit(self, response: httpx.Response) -> None:
        remaining = response.headers.get("X-RateLimit-Remaining")
        reset = response.headers.get("X-RateLimit-Reset")
        if remaining is not None and remaining.isdigit():
            self.stats.rate_limit_remaining = int(remaining)
        if reset is not None and reset.isdigit():
            self.stats.rate_limit_reset = int(reset)

    def _record_permission_header(self, url: str, response: httpx.Response) -> None:
        """Keep the permission GitHub says this endpoint accepts, on success
        or failure, so SECURITY.md's permission table can be checked against
        real responses."""
        accepted = response.headers.get("X-Accepted-GitHub-Permissions")
        if accepted:
            self.stats.accepted_permissions[_route_key(url.replace(self.base_url, ""))] = accepted

    def _rate_limit_wait(self, response: httpx.Response) -> float | None:
        """Seconds to wait if this response is a rate limit, else None.

        Primary limit: 403 or 429 with X-RateLimit-Remaining = 0.
        Secondary limit: 403 or 429 with a Retry-After header.
        """
        if response.status_code not in (403, 429):
            return None
        retry_after = response.headers.get("Retry-After")
        if retry_after and retry_after.isdigit():
            return float(retry_after)
        if response.headers.get("X-RateLimit-Remaining") == "0":
            reset = response.headers.get("X-RateLimit-Reset", "0")
            return max(0.0, int(reset) - time.time()) if reset.isdigit() else 60.0
        return None

    # Public read methods.

    def get(self, path: str, params: dict | None = None) -> Page:
        """GET one URL, using the ETag cache when available.

        Raises GitHubError for any status other than 200 or 304.
        """
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        if params:
            url = f"{url}{'&' if '?' in url else '?'}{urlencode(params)}"

        cached = self.cache.get(url) if self.cache else None
        headers = {"If-None-Match": cached.etag} if cached else None
        response = self._send("GET", url, headers=headers)

        if response.status_code == 304 and cached is not None:
            self.stats.not_modified += 1
            return Page(status=304, body=cached.body, link=cached.link)

        if response.status_code != 200:
            self._raise(response, url)

        body = response.json() if response.content else None
        link = response.headers.get("Link")
        etag = response.headers.get("ETag")
        if self.cache is not None and etag:
            self.cache.put(url, etag, body, link)
        return Page(status=200, body=body, link=link)

    def get_paginated(self, path: str, params: dict | None = None, item_key: str | None = None) -> list:
        """GET every page of a list endpoint and return all items.

        item_key is for endpoints that wrap the list in an object, such as
        /actions/secrets which returns {"total_count": n, "secrets": [...]}.
        """
        params = {"per_page": 100, **(params or {})}
        items: list = []
        page = self.get(path, params)
        while True:
            body = page.body or ([] if item_key is None else {})
            chunk = body.get(item_key, []) if item_key else body
            items.extend(chunk)
            next_url = _next_link(page.link)
            if not next_url:
                return items
            page = self.get(next_url)

    def graphql(self, query: str, variables: dict | None = None) -> dict:
        """Run a read only GraphQL query and return its `data`."""
        self.stats.graphql_requests += 1
        response = self._send("POST", f"{self.base_url}/graphql", json_body={"query": query, "variables": variables or {}})
        if response.status_code != 200:
            self._raise(response, "/graphql")
        payload = response.json()
        if payload.get("errors"):
            messages = "; ".join(e.get("message", "") for e in payload["errors"])
            # Partial data can still be useful; only fail when there is none.
            if not payload.get("data"):
                raise GitHubError(200, "/graphql", messages)
            # Count only: GraphQL messages can name private repos, and logs may be shared.
            log.warning("GraphQL returned partial data (%d errors)", len(payload["errors"]))
        return payload.get("data") or {}

    def _raise(self, response: httpx.Response, url: str) -> None:
        """Turn an error response into GitHubError, keeping the permission hint."""
        path = url.replace(self.base_url, "")
        accepted = response.headers.get("X-Accepted-GitHub-Permissions")
        try:
            message = response.json().get("message", "")
        except ValueError:
            message = response.text[:200]
        raise GitHubError(response.status_code, path, message, accepted)
