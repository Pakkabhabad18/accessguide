"""Scan a GitHub organisation into the unified schema.

On top of the per repo data from the account scan (people, invitations,
deploy keys, secrets, webhooks, protection, activity), an org scan reads:

* org settings, including the base permission every member gets
* owners and members, and outside collaborators
* teams, their parent team (nesting), their members and their repos
* GitHub App installations, org secrets, org invitations and approved
  fine grained tokens

After the scan, accessguide.graph.access.resolve_paths() works out which
team, nested team, base permission or owner role explains each person's
access to each repo.
"""

from __future__ import annotations

from accessguide.connectors.github import mapper
from accessguide.connectors.github.client import RateLimitError
from accessguide.connectors.github.scanner import SOURCE, AccountScanner, _Writer
from accessguide.model.schema import Identity, Resource, Scan, utcnow


class OrgScanner(AccountScanner):
    """Runs one scan of one organisation. Reuses the account scanner's
    per repo logic (_scan_repo) unchanged."""

    def __init__(self, client, session, org: str, **kwargs):
        super().__init__(client, session, **kwargs)
        self.org = org

    def run(self) -> Scan:
        org_body = self.client.get(f"/orgs/{self.org}").body
        scan = Scan(source=SOURCE, target_kind="org", target_name=org_body["login"], status="running")
        self.s.add(scan)
        self.s.flush()
        w = _Writer(self.s, scan)
        org_res = w.resource(mapper.org_resource(org_body))
        base = f"/orgs/{self.org}"

        try:
            self._members(w, org_res, base)
            self._teams(w, org_res, base)
            self._org_non_human(w, org_res, base)

            repos = self.client.get_paginated(f"{base}/repos", {"type": "all", "sort": "full_name"})
            if not self.include_forks:
                repos = [r for r in repos if not r.get("fork")]
            if self.repo_limit:
                repos = repos[: self.repo_limit]
            for i, repo in enumerate(repos, 1):
                self.progress(f"[{i}/{len(repos)}] {repo['full_name']}")
                self._scan_repo(w, org_res, repo)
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

    def _members(self, w: _Writer, org_res: Resource, base: str) -> None:
        """Owners, members and outside collaborators, plus org invitations."""
        for role, level, path in (("admin", "admin", "org_owner"), ("member", "member", "org_member")):
            people = self._try("GET /orgs/{org}/members",
                               lambda r=role: self.client.get_paginated(f"{base}/members", {"role": r})) or []
            for person in people:
                ident = w.identity(mapper.user_identity(person))
                ident.attrs = {**ident.attrs, "org_role": role}
                w.edge(ident, org_res, mapper.edge(level, path, "GET /orgs/{org}/members"))

        outside = self._try("GET /orgs/{org}/outside_collaborators",
                            lambda: self.client.get_paginated(f"{base}/outside_collaborators")) or []
        for person in outside:
            ident = w.identity(mapper.user_identity(person))
            ident.attrs = {**ident.attrs, "outside_collaborator": True}

        for inv in self._try("GET /orgs/{org}/invitations",
                             lambda: self.client.get_paginated(f"{base}/invitations")) or []:
            ident_fields, edge_fields = mapper.org_invitation(inv)
            w.edge(w.identity(ident_fields), org_res, edge_fields)

    def _teams(self, w: _Writer, org_res: Resource, base: str) -> None:
        """Teams, nesting, immediate members and team repo levels.

        GitHub's team member list includes the members of child teams, so a
        person's immediate teams are found by removing anyone who also
        appears in a child team. Someone who is both an immediate member of
        a parent and a member of its child is recorded only on the child;
        their effective level is the same either way, because a child team
        inherits its parent's access.
        """
        teams = self._try("GET /orgs/{org}/teams", lambda: self.client.get_paginated(f"{base}/teams")) or []
        members: dict[str, list[dict]] = {}
        resources: dict[str, Resource] = {}
        for team in teams:
            slug = team["slug"]
            res = w.resource(mapper.team_resource(team, org_res.name), parent=org_res)
            resources[slug] = res
            members[slug] = self._try("GET /orgs/{org}/teams/{slug}/members",
                                      lambda s=slug: self.client.get_paginated(f"{base}/teams/{s}/members")) or []
            repos = self._try("GET /orgs/{org}/teams/{slug}/repos",
                              lambda s=slug: self.client.get_paginated(f"{base}/teams/{s}/repos")) or []
            res.attrs = {**res.attrs, "repos": {r["full_name"]: mapper.team_repo_level(r) for r in repos},
                         "member_count": len(members[slug])}

        children: dict[str, list[str]] = {}
        for slug, res in resources.items():
            parent = res.attrs.get("parent_slug")
            if parent:
                children.setdefault(parent, []).append(slug)

        for slug, people in members.items():
            in_children = {p["login"] for c in children.get(slug, []) for p in members.get(c, [])}
            for person in people:
                if person["login"] in in_children:
                    continue
                ident = w.identity(mapper.user_identity(person))
                w.edge(ident, resources[slug],
                       mapper.edge("member", "team_member", "GET /orgs/{org}/teams/{slug}/members",
                                   detail={"immediate": True}))

    def _org_non_human(self, w: _Writer, org_res: Resource, base: str) -> None:
        """App installations, org secrets and approved fine grained tokens."""
        installs = self._try("GET /orgs/{org}/installations",
                             lambda: self.client.get_paginated(f"{base}/installations", item_key="installations")) or []
        for inst in installs:
            ident_fields, edge_fields = mapper.app_installation(inst)
            w.edge(w.identity(ident_fields), org_res, edge_fields)

        secrets = self._try("GET /orgs/{org}/actions/secrets",
                            lambda: self.client.get_paginated(f"{base}/actions/secrets", item_key="secrets")) or []
        for secret in secrets:
            ident_fields, edge_fields = mapper.org_secret(secret, org_res.name)
            w.edge(w.identity(ident_fields), org_res, edge_fields)

        pats = self._try("GET /orgs/{org}/personal-access-tokens",
                         lambda: self.client.get_paginated(f"{base}/personal-access-tokens")) or []
        for pat in pats:
            ident_fields, edge_fields = mapper.approved_pat(pat, org_res.name)
            w.edge(w.identity(ident_fields), org_res, edge_fields)
