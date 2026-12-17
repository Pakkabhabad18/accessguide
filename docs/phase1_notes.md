# Phase 1 notes: GitHub connector, schema, database, scan

What was built, why it was built this way, and what the alternatives were.

## What exists

| Part | File | What it does |
|---|---|---|
| Read only client | `accessguide/connectors/github/client.py` | Sends GET requests and GraphQL queries only. Handles ETag caching, pagination, rate limits and request counts. |
| Response cache | `accessguide/connectors/github/cache.py` | Keeps the ETag and body per URL so repeat scans get 304 answers, which don't count against the rate limit. |
| Mapper | `accessguide/connectors/github/mapper.py` | Pure functions that turn GitHub JSON into schema rows. Tested without a network. |
| Scanner | `accessguide/connectors/github/scanner.py` | Calls the endpoints for each repo and writes one snapshot per scan. |
| Schema | `accessguide/model/schema.py` | Source neutral tables: Scan, Identity, Resource, PermissionEdge, Activity, plus Finding, Recommendation, Decision and Action for later phases. |
| Levels | `accessguide/model/permissions.py` | One scale for read, triage, write, maintain and admin, and "highest wins" for effective access. |
| Redaction | `accessguide/redact.py` | Masks anything shaped like a GitHub token in log output. |
| CLI | `accessguide/cli/main.py` | `scan`, `scans`, `summary`. |
| Tests | `tests/` | 33 tests against a fake GitHub (synthetic data). |

## What one scan reads, per repo

| Data | Endpoint | Stored as |
|---|---|---|
| Everyone with access and their level | `GET /repos/{o}/{r}/collaborators?affiliation=all` | Identity (user) + PermissionEdge |
| Who was added directly | same, `affiliation=direct` | decides path_type `direct` vs `indirect` |
| Pending invitations | `GET /repos/{o}/{r}/invitations` | PermissionEdge with state `pending` |
| Deploy keys | `GET /repos/{o}/{r}/keys` | Identity (deploy_key), key material not kept |
| Actions secrets | `GET /repos/{o}/{r}/actions/secrets` | Identity (actions_secret), name and dates only |
| Webhooks | `GET /repos/{o}/{r}/hooks` | repo attrs, host only |
| Branch protection | `GET .../branches/{b}/protection` and `GET .../rules/branches/{b}` | repo attrs |
| Last commit per person | `GET /repos/{o}/{r}/commits?author=` | Activity (commit) |
| PRs, reviews, issues, comments | one GraphQL query per repo | Activity by kind, with count and window |

## Choices you should be able to explain

**Why one row per access path, not one per person.** Someone can have write through a direct invite and admin through a team. Storing each path as its own edge means "how did they get this" is answered from data, and effective access is just the highest edge. The alternative, one row per person per repo with a single level, loses the path, and the path is what an owner needs before removing anything.

**Why every row has a scan id.** Each scan is a full snapshot. Before and after reports are then a comparison of two scans, and nothing is overwritten. The alternative, updating rows in place, is smaller but loses history. Small orgs make the size cost negligible.

**Why `indirect` for now.** On an org repo, `affiliation=all` minus `affiliation=direct` tells us the person came through the org, but not whether through a team, a nested team or the base permission. Phase 2 resolves this from team membership and team repo permissions. On personal repos, which Phase 1 covers, everyone should be either the owner or direct, so any `indirect` edge there is worth a look.

**Why commits through REST and the rest through GraphQL.** `commits?author=login&per_page=1` gives the latest commit for one person in one request, which is exact. PRs, reviews and issues have no per author filter in REST, so one GraphQL query per repo reads the latest 100 PRs and 100 issues and keeps only who did what and when. That is a window, not full history, and the window is saved on each Activity row so reports can say what was covered.

**Why the client cannot write.** The client class has no method other than GET, and its single internal sender refuses any method except GET and a POST to `/graphql` with no mutation in it. A test checks the class's public methods and another checks that a mutation never reaches the network. This makes "read only" a property of the code, not just of the token.

**Why skip and continue on 403.** A token that is missing one permission should still produce a useful scan. Each endpoint call is wrapped; on failure, the endpoint, status and GitHub's `X-Accepted-GitHub-Permissions` header are saved on the scan, and the summary prints them. That header names the exact permission the endpoint needs.

**Why `use` for secrets.** A secret does not have a role. It is available to workflows in the repo. Giving it its own level keeps it out of the read to admin scale while still being an edge in the graph.

## Known limits (Phase 1)

- Only repos owned by the token's account are scanned. Organisations come in Phase 2.
- Activity covers the default branch for commits, and the latest 100 PRs and 100 issues per repo for everything else.
- Read activity is invisible on GitHub. Nothing in Phase 1 draws conclusions from activity; that starts with findings in Phase 2.
- Branch protection on private repos of free accounts returns 403, and is recorded as `unknown`.
- GitHub App installs on a personal account are not listed. The endpoint for them needs a different kind of token. Org app installs come in Phase 2.

## How to run it

```
pip install -e ".[dev]"
pytest -q
export GITHUB_TOKEN=github_pat_...   # read only, see SECURITY.md
accessguide scan
accessguide scan --limit 3            # quick test on 3 repos
accessguide scans
```

The database, cache and summaries go to `.accessguide/`, which is gitignored because it holds real access data. The summary JSON holds counts only, with no names.

## Status

Code and tests are done. Phase 1 is complete only once `accessguide scan` has run on the real account with a real token, and the counts have been checked. Not run yet: the token has not been created.
