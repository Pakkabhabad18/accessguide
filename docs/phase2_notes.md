# Phase 2 notes: org scan, access paths, graph and findings

Phase 2 is split in two:
- **2a (this):** org connector, path resolution, graph and the 12 finding rules. Built and tested on a synthetic org.
- **2b (next):** setup of the real test org `accessguide-lab` with planted problems, and evaluation E1 on it. See [eval/test_org/README.md](../eval/test_org/README.md).

## What exists

| Part | File | What it does |
|---|---|---|
| Org scanner | `accessguide/connectors/github/org_scanner.py` | Org settings and base permission, owners, members, outside collaborators, teams with nesting, team members and team repos, app installs, org secrets, org invitations, approved fine grained tokens. Then the same per repo scan as Phase 1. |
| Path resolution | `accessguide/graph/access.py` | For every person on every org repo: which of org owner, base permission, team and nested team explain the access. Stores each as its own edge. |
| Effective access | `accessguide/graph/access.py` | One line per identity per resource: highest level, every path. |
| Graph | `accessguide/graph/build.py` | NetworkX graph with teams as their own nodes, so a nested team path is a real path: person, backend, platform, repo. |
| Findings | `accessguide/findings/` | One module per finding type, a shared context, thresholds and the scan clock. |
| CLI | `accessguide/cli/main.py` | `scan --org`, `access`, `findings --as-of`. |
| Tests | `tests/test_access_paths.py`, `tests/test_findings.py` | Path rules, nesting three levels deep, the full org scan, and every finding type. |

## How a person's access is explained

GitHub's collaborators endpoint gives each person's effective level on a repo, but not why they have it. AccessGuide rebuilds the why from four sources:

| Path | Comes from | Rule |
|---|---|---|
| org_owner | `GET /orgs/{org}/members?role=admin` | Owners are admin on every repo |
| base | `GET /orgs/{org}` `default_repository_permission` | Every member gets it on every repo |
| team | team members and `GET /teams/{slug}/repos` | An immediate team of the person has the repo |
| nested_team | the team's `parent` field, followed upwards | A parent, grandparent and so on has the repo; child teams inherit |
| direct | `collaborators?affiliation=direct` | Added on the repo itself |

The effective level is the highest of these. Every path is kept, because an owner needs to know whether removing one path actually removes the access.

If the strongest explained path is lower than what GitHub reports, an `unexplained` edge is added at GitHub's level. Nothing is silently dropped. Custom repository roles and enterprise owners are the likely causes, and both are outside a free org.

**Immediate team membership.** GitHub's team member list also includes everyone in child teams. AccessGuide removes anyone who appears in a child team to get the immediate members. Someone who is a member of both a parent and its child is stored only on the child. Their effective level is the same either way, because the child inherits the parent's access.

**Direct grants.** For a direct collaborator who also has team or base access, GitHub reports only the effective level. The direct edge carries a note that the grant itself may be lower.

## The finding rules

Defaults are in `accessguide/findings/context.py` (`Thresholds`). Each one is a starting point to check in E1 and E3.

| Type | Rule | Suggested |
|---|---|---|
| DORMANT_WRITE | write or maintain; has written before, but not in 90 days | remove |
| DORMANT_ADMIN | repo admin with no activity in 90 days; or org owner with no activity on any repo in 90 days | remove (repo), downgrade (owner) |
| OVER_PRIVILEGED | active admin whose work only needs write (ask); or write with no write activity ever (downgrade to triage or read) | ask / downgrade |
| OUTSIDE_COLLABORATOR_STALE | outside collaborator, no activity in 90 days | remove |
| INDIRECT_ONLY_ACCESS | the level comes only from a team or nested team, and no activity in 90 days | ask |
| PEER_OUTLIER | at least 3 teammates with access to the repo, and fewer than half the others have this level | downgrade |
| STALE_DEPLOY_KEY | write key whose last use, or creation if no use is reported, is over 90 days old | remove |
| BROAD_APP_INSTALL | app with write or admin permission on all repos | ask |
| STALE_SECRET | Actions secret not updated in 365 days | fix setting |
| UNPROTECTED_DEFAULT_BRANCH | no protection and no ruleset on the default branch of a repo pushed in the last 90 days | fix setting |
| STALE_INVITATION | invitation pending over 7 days | remove |
| BASE_PERMISSION_TOO_HIGH | org base permission write or admin | fix setting |

Rules that hold for all of them:
- **Write activity** means commits, PRs and reviews. Issues and comments count as activity, but not as use of write access.
- Owners of the account or org are never flagged on repos. An org owner is judged once, at the org level.
- Archived repos are skipped for people rules, since nobody can write to them.
- If the scan could not check someone's activity on a repo (endpoint skipped), dormancy rules stay silent rather than guess.
- **The clock is the scan time**, not the time the rules are run, so results can be repeated. `--as-of` shifts it, which is how planted cases that cannot be backdated are tested.
- One line can have more than one finding (an outside collaborator who stopped writing is both `OUTSIDE_COLLABORATOR_STALE` and `DORMANT_WRITE`). Phase 3 merges them into one recommendation per line.

## Synthetic test org result

All numbers in this section are from the synthetic org in `tests/fake_org.py`. It is not real data. It plants 15 cases: one or more for each finding type, plus 3 healthy people.

| Check | Result |
|---|---|
| Planted findings found | 14 of 14 (base permission case: separate test, found) |
| Unexpected findings | 0 |
| Healthy people flagged | 0 of 3 |

What this shows: the rules do what they are written to do on data built to match them. It does not show the rules are right on real orgs. That is E1 (planted cases in a real GitHub org) and E3 (real owners' decisions).

## Choices to be able to explain

- **Why rebuild the paths at all, when GitHub gives the effective level?** The level alone cannot tell an owner what to change. If access comes from a team, removing the person from the repo does nothing; the team has to change. The path is also what makes the reason text concrete.
- **Why teams are graph nodes, not just labels.** "Who can reach this repo with write" then becomes a graph walk, and nested teams are handled by the same walk. This is the base for natural language queries in Phase 9.
- **Why ask, not remove, for team only access.** The fix might be the team's repo list, not the person. Only the owner knows which.
- **Why stay silent when activity was not checked.** Calling someone dormant without evidence is the error that makes owners stop trusting the tool.

## Known limits

- Activity windows from Phase 1 apply (latest 100 PRs and issues per repo).
- Read activity is invisible. Read only lines are never flagged as dormant.
- Owner and admin actions (settings, adding people) are not visible without the audit log, which needs GitHub Enterprise. OVER_PRIVILEGED for admins is "ask" for this reason.
- Deploy key last use is not returned by every API version; when it is missing, creation date is used and the evidence says so.
- Apps installed on selected repos are not expanded to the repo list; that endpoint needs a different kind of token.
