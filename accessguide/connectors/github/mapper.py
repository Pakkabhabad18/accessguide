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


# Organisation mapping (Phase 2)

def org_resource(org: dict) -> dict:
    """Resource fields for an organisation. default_repository_permission is
    the base permission every member gets on every repo."""
    return {
        "kind": "org",
        "external_id": str(org["id"]),
        "name": org["login"],
        "attrs": {
            "base_permission": normalise_level(org.get("default_repository_permission") or "none"),
            "plan": (org.get("plan") or {}).get("name"),
            "two_factor_requirement_enabled": org.get("two_factor_requirement_enabled"),
            "members_can_create_repositories": org.get("members_can_create_repositories"),
            "created_at": org.get("created_at"),
        },
    }


def team_resource(team: dict, org_login: str) -> dict:
    """Resource fields for a team. Teams are stored as resources that people
    are members of; the repos a team can reach are kept in attrs["repos"]."""
    parent = team.get("parent") or {}
    return {
        "kind": "team",
        "external_id": str(team["id"]),
        "name": f"{org_login}/{team['slug']}",
        "attrs": {
            "slug": team["slug"],
            "parent_slug": parent.get("slug"),
            "privacy": team.get("privacy"),
            "repos": {},           # repo full name -> level, filled by the scanner
            "member_count": 0,
        },
    }


def team_repo_level(repo: dict) -> str:
    """Level a team has on a repo, from GET /teams/{slug}/repos."""
    if repo.get("role_name"):
        return normalise_level(repo["role_name"])
    return level_from_permissions(repo.get("permissions"))


def app_installation(inst: dict) -> tuple[dict, dict]:
    """(identity, edge) for a GitHub App installed on the org.

    The edge level is the strongest repo level among the app's permissions
    (for example contents: write gives write). repository_selection "all"
    means every current and future repo.
    """
    perms = inst.get("permissions") or {}
    levels = [normalise_level(v) for v in perms.values()]
    level = highest_level(levels)
    app = inst.get("app_slug") or str(inst.get("app_id"))
    ident = {
        "kind": "github_app",
        "external_id": str(inst["id"]),
        "name": app,
        "is_human": False,
        "attrs": {
            "app_slug": inst.get("app_slug"),
            "repository_selection": inst.get("repository_selection"),
            "permissions": perms,
            "created_at": inst.get("created_at"),
            "updated_at": inst.get("updated_at"),
            "suspended_at": inst.get("suspended_at"),
        },
    }
    e = edge(level, "app_install", "GET /orgs/{org}/installations",
             granted_at=parse_time(inst.get("created_at")),
             detail={"repository_selection": inst.get("repository_selection")})
    return ident, e


def highest_level(levels: list[str]) -> str:
    """Highest of several levels (local helper to avoid a circular import)."""
    return max(levels, key=rank) if levels else "none"


def org_secret(secret: dict, org_login: str) -> tuple[dict, dict]:
    """(identity, edge) for an org Actions secret: name, dates and which
    repos can use it (visibility all, private or selected)."""
    ident = {
        "kind": "actions_secret",
        "external_id": f"{org_login}:{secret['name']}",
        "name": f"{secret['name']} ({org_login})",
        "is_human": False,
        "attrs": {"created_at": secret.get("created_at"), "updated_at": secret.get("updated_at"),
                  "visibility": secret.get("visibility"), "scope": "org"},
    }
    e = edge("use", "org_secret", "GET /orgs/{org}/actions/secrets", granted_at=parse_time(secret.get("created_at")),
             detail={"visibility": secret.get("visibility")})
    return ident, e


def org_invitation(inv: dict) -> tuple[dict, dict]:
    """(identity, edge) for a pending org invitation."""
    login = inv.get("login")
    if login:
        ident = {"kind": "user", "external_id": str(inv.get("id_user") or inv.get("invitee_id") or f"login:{login}"),
                 "name": login, "is_human": True, "attrs": {}}
    else:
        ident = {"kind": "user", "external_id": f"org-invite:{inv['id']}", "name": "(email invitation)",
                 "is_human": True, "attrs": {"email_invite": True}}
    role = inv.get("role") or "direct_member"
    level = "admin" if role == "admin" else "member"
    e = edge(level, "invitation", "GET /orgs/{org}/invitations", state="pending",
             granted_at=parse_time(inv.get("created_at")),
             detail={"invitation_id": inv["id"], "role": role, "inviter": (inv.get("inviter") or {}).get("login")})
    return ident, e


def approved_pat(pat: dict, org_login: str) -> tuple[dict, dict]:
    """(identity, edge) for a fine grained token approved for the org.
    Only metadata is returned by GitHub; never the token itself."""
    owner = (pat.get("owner") or {}).get("login")
    perms = pat.get("permissions") or {}
    repo_levels = [normalise_level(v) for v in (perms.get("repository") or {}).values()]
    org_levels = [normalise_level(v) for v in (perms.get("organization") or {}).values()]
    level = highest_level(repo_levels + org_levels)
    ident = {
        "kind": "fine_grained_pat",
        "external_id": str(pat["id"]),
        "name": f"token {pat.get('token_name') or pat['id']} of {owner}",
        "is_human": False,
        "attrs": {"owner": owner, "repository_selection": pat.get("repository_selection"),
                  "permissions": perms, "token_expired": pat.get("token_expired"),
                  "token_expires_at": pat.get("token_expires_at"),
                  "token_last_used_at": pat.get("token_last_used_at"),
                  "access_granted_at": pat.get("access_granted_at")},
    }
    e = edge(level, "approved_pat", "GET /orgs/{org}/personal-access-tokens",
             granted_at=parse_time(pat.get("access_granted_at")),
             detail={"repository_selection": pat.get("repository_selection")})
    return ident, e
