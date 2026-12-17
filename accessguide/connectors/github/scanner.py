"""Scan a GitHub personal account into the unified schema.

Phase 1 covers repos owned by the authenticated account. Phase 2 adds
organisations (members, teams, nested teams, base permission, app installs,
org secrets and invitations) using the same tables.

Each endpoint is called inside `_try`, so one missing permission skips
that part of the scan instead of stopping it. Skipped endpoints are saved
on the Scan row with the permission GitHub says is needed.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from accessguide.connectors.github import mapper
from accessguide.connectors.github.client import GitHubClient, GitHubError, RateLimitError
from accessguide.model.schema import Activity, Identity, PermissionEdge, Resource, Scan, utcnow

log = logging.getLogger(__name__)

SOURCE = "github"


class _Writer:
    """Adds rows for one scan and keeps identities and resources unique.

    The same person can appear on many repos; they must be one Identity
    row with many edges, not one row per repo.
    """

    def __init__(self, session: Session, scan: Scan):
        self.s = session
        self.scan = scan
        self._identities: dict[tuple[str, str], Identity] = {}

    def identity(self, fields: dict) -> Identity:
        key = (fields["kind"], fields["external_id"])
        found = self._identities.get(key)
        if found is None:
            found = Identity(scan_id=self.scan.id, source=SOURCE, **fields)
            self.s.add(found)
            self._identities[key] = found
        return found

    def find_user(self, login: str) -> Identity | None:
        """Look up a user identity already added in this scan, by login."""
        for (kind, _), ident in self._identities.items():
            if kind == "user" and ident.name == login:
                return ident
        return None

    def resource(self, fields: dict, parent: Resource | None = None) -> Resource:
        res = Resource(scan_id=self.scan.id, source=SOURCE, parent_id=parent.id if parent else None, **fields)
        self.s.add(res)
        self.s.flush()  # need res.id for edges
        return res

    def edge(self, identity: Identity, resource: Resource, fields: dict) -> PermissionEdge:
        self.s.flush()
        e = PermissionEdge(scan_id=self.scan.id, identity_id=identity.id, resource_id=resource.id, **fields)
        self.s.add(e)
        return e

    def activity(self, identity: Identity, resource: Resource, kind: str, last_at: datetime | None,
                 count: int | None, window: str, source_api: str) -> None:
        self.s.flush()
        self.s.add(Activity(scan_id=self.scan.id, identity_id=identity.id, resource_id=resource.id,
                            kind=kind, last_at=last_at, count_seen=count, window=window, source_api=source_api))


class AccountScanner:
    """Runs one scan of the authenticated account."""

    def __init__(self, client: GitHubClient, session: Session,
                 progress: Callable[[str], None] | None = None,
                 repo_limit: int | None = None,
                 include_forks: bool = True):
        self.client = client
        self.s = session
        self.progress = progress or (lambda _msg: None)
        self.repo_limit = repo_limit
        self.include_forks = include_forks
        self.skipped: list[dict] = []

    def _try(self, endpoint: str, call: Callable[[], Any], ok_statuses: tuple[int, ...] = ()) -> Any:
        """Run one API call. On failure, record it as skipped and return None.

        ok_statuses are error statuses that are a normal answer for this
        endpoint (for example 404 "Branch not protected"); those are
        re-raised so the caller can interpret them.
        """
        try:
            return call()
        except RateLimitError:
            raise  # stop the scan; partial data is saved with status "partial"
        except GitHubError as err:
            if err.status in ok_statuses:
                raise
            self.skipped.append({
                "endpoint": endpoint,
                "status": err.status,
                "message": err.message[:200],
                "accepted_permissions": err.accepted_permissions,
            })
            log.info("Skipped %s (%s)", endpoint, err.status)
            return None

    def run(self) -> Scan:
        """Scan the account and return the finished Scan row."""
        me = self.client.get("/user").body
        scan = Scan(source=SOURCE, target_kind="user", target_name=me["login"], status="running")
        self.s.add(scan)
        self.s.flush()
        w = _Writer(self.s, scan)

        account = w.resource({"kind": "account", "external_id": str(me["id"]), "name": me["login"],
                              "attrs": {"type": me.get("type", "User")}})
        owner = w.identity(mapper.user_identity(me))
        w.edge(owner, account, mapper.edge("admin", "owner", "GET /user"))

        try:
            repos = self.client.get_paginated("/user/repos", {"affiliation": "owner", "sort": "full_name"})
            if not self.include_forks:
                repos = [r for r in repos if not r.get("fork")]
            if self.repo_limit:
                repos = repos[: self.repo_limit]
            for i, repo in enumerate(repos, 1):
                self.progress(f"[{i}/{len(repos)}] {repo['full_name']}")
                self._scan_repo(w, account, repo)
            scan.status = "complete"
        except RateLimitError as err:
            scan.status = "partial"
            scan.notes = {**(scan.notes or {}), "stopped": str(err)}

        scan.finished_at = utcnow()
        scan.api_requests = self.client.stats.requests
        scan.not_modified = self.client.stats.not_modified
        scan.rate_limit_remaining = self.client.stats.rate_limit_remaining
        scan.skipped = self.skipped
        scan.notes = {**(scan.notes or {}),
                      "graphql_requests": self.client.stats.graphql_requests,
                      "accepted_permissions": self.client.stats.accepted_permissions}
        self.s.commit()
        return scan

    def _scan_repo(self, w: _Writer, account: Resource, repo: dict) -> None:
        """Everything for one repo: people, invitations, keys, secrets,
        webhooks, branch protection and activity."""
        full = repo["full_name"]
        owner_login, name = full.split("/", 1)
        base = f"/repos/{full}"
        res = w.resource(mapper.repo_resource(repo), parent=account)
        attrs = dict(res.attrs)

        # People. affiliation=all gives everyone with access and their level;
        # affiliation=direct tells which of them were added on the repo itself.
        everyone = self._try("GET /repos/{o}/{r}/collaborators",
                             lambda: self.client.get_paginated(f"{base}/collaborators", {"affiliation": "all"})) or []
        direct = self._try("GET /repos/{o}/{r}/collaborators?affiliation=direct",
                           lambda: self.client.get_paginated(f"{base}/collaborators", {"affiliation": "direct"})) or []
        direct_logins = {c["login"] for c in direct}
        people: list[Identity] = []
        for collab in everyone:
            ident = w.identity(mapper.user_identity(collab))
            level = mapper.collaborator_level(collab)
            path = mapper.collaborator_path(collab["login"], owner_login, repo["owner"].get("type"), direct_logins)
            w.edge(ident, res, mapper.edge(level, path, "GET /repos/{o}/{r}/collaborators"))
            people.append(ident)

        # Pending invitations.
        for inv in self._try("GET /repos/{o}/{r}/invitations",
                             lambda: self.client.get_paginated(f"{base}/invitations")) or []:
            ident_fields, edge_fields = mapper.invitation(inv)
            w.edge(w.identity(ident_fields), res, edge_fields)

        # Deploy keys (non human identities).
        for key in self._try("GET /repos/{o}/{r}/keys", lambda: self.client.get_paginated(f"{base}/keys")) or []:
            ident_fields, edge_fields = mapper.deploy_key(key, full)
            w.edge(w.identity(ident_fields), res, edge_fields)

        # Actions secrets: names and dates only.
        secrets = self._try("GET /repos/{o}/{r}/actions/secrets",
                            lambda: self.client.get_paginated(f"{base}/actions/secrets", item_key="secrets")) or []
        for secret in secrets:
            ident_fields, edge_fields = mapper.actions_secret(secret, full)
            w.edge(w.identity(ident_fields), res, edge_fields)

        # Webhooks, reduced to host and events.
        hooks = self._try("GET /repos/{o}/{r}/hooks", lambda: self.client.get_paginated(f"{base}/hooks"))
        attrs["webhooks"] = [mapper.webhook_summary(h) for h in hooks] if hooks is not None else None

        # Default branch protection: classic protection and rulesets.
        attrs["protection"] = self._protection(base, repo.get("default_branch"))

        res.attrs = attrs

        # Activity for every person with access.
        self._activity(w, res, base, owner_login, name, people)

    def _protection(self, base: str, branch: str | None) -> dict:
        """Classic branch protection plus rulesets for the default branch."""
        if not branch:
            return {"status": "no_default_branch"}
        result: dict
        try:
            body = self._try("GET /repos/{o}/{r}/branches/{b}/protection",
                             lambda: self.client.get(f"{base}/branches/{branch}/protection").body,
                             ok_statuses=(404, 403))
            result = mapper.protection_summary(body, "protected") if body is not None else {"status": "unknown"}
        except GitHubError as err:
            if err.status == 404:
                # GitHub answers 404 "Branch not protected" when there is none.
                result = {"status": "not_protected"}
            else:
                # 403: e.g. private repo on a free plan, or missing permission.
                result = {"status": "unknown", "reason": err.message[:120]}
                self.skipped.append({"endpoint": "GET /repos/{o}/{r}/branches/{b}/protection",
                                     "status": err.status, "message": err.message[:200],
                                     "accepted_permissions": err.accepted_permissions})
        rules = self._try("GET /repos/{o}/{r}/rules/branches/{b}",
                          lambda: self.client.get_paginated(f"{base}/rules/branches/{branch}"))
        result["rulesets"] = mapper.ruleset_summary(rules) if rules is not None else None
        return result

    def _activity(self, w: _Writer, res: Resource, base: str, owner: str, name: str, people: list[Identity]) -> None:
        """Latest commit per person (REST), then PRs, reviews, issues and
        comments for the repo (one GraphQL query)."""
        for person in people:
            try:
                page = self.client.get(f"{base}/commits", {"author": person.name, "per_page": 1})
            except GitHubError as err:
                if err.status == 409:   # "Git Repository is empty"
                    break
                self.skipped.append({"endpoint": "GET /repos/{o}/{r}/commits", "status": err.status,
                                     "message": err.message[:200],
                                     "accepted_permissions": err.accepted_permissions})
                break
            commits = page.body or []
            last = None
            if commits:
                c = commits[0].get("commit") or {}
                last = mapper.parse_time((c.get("committer") or {}).get("date") or (c.get("author") or {}).get("date"))
            w.activity(person, res, "commit", last, None, "latest commit by author on default branch",
                       "GET /repos/{o}/{r}/commits?author=")

        data = self._try("GraphQL repository activity",
                         lambda: self.client.graphql(mapper.ACTIVITY_QUERY, {"owner": owner, "name": name}))
        if data is None:
            return
        for login, kinds in mapper.activity_from_graphql(data).items():
            ident = w.find_user(login)
            if ident is None:
                # Activity by someone who no longer has access is not stored
                # here; Phase 2 may use it for "former contributor" context.
                continue
            for kind, (last_at, count) in kinds.items():
                w.activity(ident, res, kind, last_at, count, mapper.ACTIVITY_WINDOW, "GraphQL repository")


def scan_summary(session: Session, scan: Scan) -> dict:
    """Counts for one scan, printed by the CLI and saved as JSON.

    Contains no names, so it is safe to share as a cost and coverage record.
    """
    sid = scan.id

    def count_by(column, model) -> dict[str, int]:
        rows = session.execute(select(column, func.count()).where(model.scan_id == sid).group_by(column)).all()
        return {str(k): v for k, v in rows}

    edges = session.execute(select(PermissionEdge.path_type, PermissionEdge.level, PermissionEdge.state)
                            .where(PermissionEdge.scan_id == sid)).all()
    repos = session.scalars(select(Resource).where(Resource.scan_id == sid, Resource.kind == "repo")).all()
    protection = Counter((r.attrs.get("protection") or {}).get("status", "unknown") for r in repos)
    duration = None
    if scan.finished_at and scan.started_at:
        duration = round((scan.finished_at - scan.started_at).total_seconds(), 1)

    return {
        "scan_id": sid,
        "target_kind": scan.target_kind,
        "status": scan.status,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "duration_seconds": duration,
        "repos": len(repos),
        "repos_archived": sum(1 for r in repos if r.attrs.get("archived")),
        "repos_forked": sum(1 for r in repos if r.attrs.get("fork")),
        "identities_by_kind": count_by(Identity.kind, Identity),
        "edges_by_path": dict(Counter(e.path_type for e in edges)),
        "edges_by_level": dict(Counter(e.level for e in edges)),
        "pending_invitations": sum(1 for e in edges if e.state == "pending"),
        "activity_rows_by_kind": count_by(Activity.kind, Activity),
        "default_branch_protection": dict(protection),
        "api_requests": scan.api_requests,
        "graphql_requests": (scan.notes or {}).get("graphql_requests"),
        "not_modified_304": scan.not_modified,
        "rate_limit_remaining": scan.rate_limit_remaining,
        "skipped_endpoints": dict(Counter(f"{s['endpoint']} ({s['status']})" for s in scan.skipped or [])),
        "accepted_permissions": (scan.notes or {}).get("accepted_permissions", {}),
    }
