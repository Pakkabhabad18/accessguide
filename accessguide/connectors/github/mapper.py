"""Pure functions that turn GitHub API JSON into plain dicts for the schema.

Keeping this separate from the HTTP code means every mapping rule can be
unit tested with a small JSON sample and no network.
"""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from accessguide.model.permissions import level_from_permissions, normalise_level, rank


def parse_time(value: str | None) -> datetime | None:
    """Parse GitHub's ISO 8601 timestamps ("2024-03-02T10:00:00Z")."""
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def user_identity(user: dict) -> dict:
    """Identity fields for a GitHub user or bot account."""
    return {
        "kind": "user",
        "external_id": str(user["id"]),
        "name": user["login"],
        "is_human": user.get("type", "User") == "User",
        "attrs": {"type": user.get("type", "User"), "site_admin": user.get("site_admin", False)},
    }


def repo_resource(repo: dict) -> dict:
    """Resource fields for a repository. Only settings that matter for
    findings are kept; no code or file contents."""
    return {
        "kind": "repo",
        "external_id": str(repo["id"]),
        "name": repo["full_name"],
        "attrs": {
            "owner": repo["owner"]["login"],
            "owner_type": repo["owner"].get("type"),
            "private": repo.get("private", False),
            "visibility": repo.get("visibility"),
            "fork": repo.get("fork", False),
            "archived": repo.get("archived", False),
            "default_branch": repo.get("default_branch"),
            "created_at": repo.get("created_at"),
            "pushed_at": repo.get("pushed_at"),
        },
    }


def collaborator_level(collab: dict) -> str:
    """The repo level for a collaborator. role_name is preferred; the older
    permissions dict is the fallback."""
    if collab.get("role_name"):
        return normalise_level(collab["role_name"])
    return level_from_permissions(collab.get("permissions"))


def collaborator_path(login: str, owner_login: str, owner_type: str | None, direct_logins: set[str]) -> str:
    """How a collaborator got access to a repo.

    * The owner of a personal repo is "owner".
    * Anyone on the affiliation=direct list is "direct".
    * Anyone else has access through the org (team, nested team or base
      permission). Phase 1 records "indirect"; Phase 2 resolves which.
    """
    if owner_type == "User" and login == owner_login:
        return "owner"
    if login in direct_logins:
        return "direct"
    return "indirect"


def edge(level: str, path_type: str, source_api: str, *, state: str = "active",
         granted_at: datetime | None = None, detail: dict | None = None) -> dict:
    """Fields for one PermissionEdge."""
    return {
        "level": level,
        "level_rank": rank(level),
        "path_type": path_type,
        "state": state,
        "granted_at": granted_at,
        "path_detail": detail or {},
        "source_api": source_api,
    }


def invitation(inv: dict) -> tuple[dict, dict]:
    """(identity, edge) for a pending repo invitation."""
    invitee = inv.get("invitee") or {}
    if invitee:
        ident = user_identity(invitee)
    else:
        # Invitations by email have no GitHub account yet.
        ident = {"kind": "user", "external_id": f"invite:{inv['id']}", "name": "(email invitation)",
                 "is_human": True, "attrs": {"email_invite": True}}
    level = normalise_level(inv.get("permissions"))
    e = edge(level, "invitation", "GET /repos/{o}/{r}/invitations", state="pending",
             granted_at=parse_time(inv.get("created_at")),
             detail={"invitation_id": inv["id"], "inviter": (inv.get("inviter") or {}).get("login")})
    return ident, e


def deploy_key(key: dict, repo_full_name: str) -> tuple[dict, dict]:
    """(identity, edge) for a deploy key. The key material itself is not kept."""
    level = "read" if key.get("read_only", True) else "write"
    ident = {
        "kind": "deploy_key",
        "external_id": str(key["id"]),
        "name": f"{key.get('title') or 'untitled key'} ({repo_full_name})",
        "is_human": False,
        "attrs": {
            "title": key.get("title"),
            "read_only": key.get("read_only", True),
            "created_at": key.get("created_at"),
            "last_used": key.get("last_used"),   # only returned by some API versions
            "added_by": key.get("added_by"),
            "verified": key.get("verified"),
        },
    }
    e = edge(level, "deploy_key", "GET /repos/{o}/{r}/keys", granted_at=parse_time(key.get("created_at")))
    return ident, e


def actions_secret(secret: dict, repo_full_name: str) -> tuple[dict, dict]:
    """(identity, edge) for a repo Actions secret. Only the name and dates
    exist in the API response; the value is never returned or requested."""
    ident = {
        "kind": "actions_secret",
        "external_id": f"{repo_full_name}:{secret['name']}",
        "name": f"{secret['name']} ({repo_full_name})",
        "is_human": False,
        "attrs": {"created_at": secret.get("created_at"), "updated_at": secret.get("updated_at")},
    }
    e = edge("use", "repo_secret", "GET /repos/{o}/{r}/actions/secrets",
             granted_at=parse_time(secret.get("created_at")))
    return ident, e


def webhook_summary(hook: dict) -> dict:
    """A webhook reduced to what a reviewer needs. Only the URL's host is
    kept, because full webhook URLs sometimes carry tokens in the query."""
    url = (hook.get("config") or {}).get("url") or ""
    return {
        "id": hook.get("id"),
        "active": hook.get("active"),
        "events": hook.get("events", []),
        "host": urlparse(url).hostname,
        "insecure_ssl": (hook.get("config") or {}).get("insecure_ssl") == "1",
        "created_at": hook.get("created_at"),
        "updated_at": hook.get("updated_at"),
        "has_secret": bool((hook.get("config") or {}).get("secret")),
    }


def protection_summary(protection: dict | None, status: str) -> dict:
    """Default branch protection, reduced to the settings that matter.

    status is "protected", "not_protected" or "unknown" (for example
    private repos on a free plan, where GitHub refuses the endpoint).
    """
    if protection is None:
        return {"status": status}
    reviews = protection.get("required_pull_request_reviews") or {}
    return {
        "status": status,
        "required_reviews": reviews.get("required_approving_review_count", 0),
        "enforce_admins": (protection.get("enforce_admins") or {}).get("enabled", False),
        "allow_force_pushes": (protection.get("allow_force_pushes") or {}).get("enabled", False),
        "required_status_checks": bool(protection.get("required_status_checks")),
    }


def ruleset_summary(rules: list[dict]) -> dict:
    """Branch rules from repository rulesets, which can protect a branch
    without classic branch protection."""
    types = sorted({r.get("type", "") for r in rules})
    return {"count": len(rules), "types": types}


# GraphQL query for activity on one repo. It reads the 100 most recently
# updated PRs and issues, with up to 20 reviews or comments each, and keeps
# only who did it and when. That is enough for "last active" per person
# on small repos; the window is recorded so reports say what was covered.
ACTIVITY_QUERY = """
query RepoActivity($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    pullRequests(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        author { login }
        createdAt
        reviews(last: 20) { nodes { author { login } submittedAt } }
      }
    }
    issues(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        author { login }
        createdAt
        comments(last: 20) { nodes { author { login } createdAt } }
      }
    }
  }
}
"""

ACTIVITY_WINDOW = "latest 100 PRs and 100 issues by update time, last 20 reviews or comments each"


def activity_from_graphql(data: dict) -> dict[str, dict[str, tuple[datetime, int]]]:
    """Reduce the ACTIVITY_QUERY result to
    {login: {kind: (latest time, count seen)}} for kinds
    pull_request, review, issue and comment."""
    out: dict[str, dict[str, tuple[datetime, int]]] = {}

    def add(login: str | None, kind: str, when: str | None) -> None:
        if not login or not when:
            return  # deleted users ("ghost") have no author
        t = parse_time(when)
        per = out.setdefault(login, {})
        if kind in per:
            latest, count = per[kind]
            per[kind] = (max(latest, t), count + 1)
        else:
            per[kind] = (t, 1)

    repo = (data or {}).get("repository") or {}
    for pr in (repo.get("pullRequests") or {}).get("nodes") or []:
        add((pr.get("author") or {}).get("login"), "pull_request", pr.get("createdAt"))
        for rv in (pr.get("reviews") or {}).get("nodes") or []:
            add((rv.get("author") or {}).get("login"), "review", rv.get("submittedAt"))
    for issue in (repo.get("issues") or {}).get("nodes") or []:
        add((issue.get("author") or {}).get("login"), "issue", issue.get("createdAt"))
        for c in (issue.get("comments") or {}).get("nodes") or []:
            add((c.get("author") or {}).get("login"), "comment", c.get("createdAt"))
    return out
