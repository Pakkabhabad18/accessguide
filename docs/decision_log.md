# Decision log

Each entry: the decision, the options considered, and why.

## D1. GitHub first, AWS IAM second (2026-12-17)

- **Options:** GitHub first; AWS first; Google Workspace first.
- **Chosen:** GitHub first.
- **Why:** Free test orgs and real pilot orgs are easy to get, and the API exposes both permissions and write activity. AWS comes second to show that two very different permission models fit one schema.

## D2. Usage means write type activity (2026-12-17)

- **Options:** use the Events API; use commit, PR, review and issue history; use the audit log.
- **Chosen:** commit, PR, review and issue history.
- **Why:** The Events API only covers 90 days and 300 events, so it can't measure dormancy over 90 days. The audit log needs GitHub Enterprise. GitHub exposes no read activity per user, so read access gets separate handling and the reason text states this limit.

## D3. Server rendered HTMX instead of a React single page app (2026-12-17)

- **Options:** React SPA with a JSON API; FastAPI with Jinja templates and HTMX.
- **Chosen:** Jinja and HTMX.
- **Why:** The whole stack stays in Python and HTML and can be explained end to end. The review queue is mostly forms and lists, which HTMX handles well. Cytoscape.js is added only for the graph view.

## D4. SQLite and NetworkX (2026-12-17)

- **Options:** a graph database such as Neo4j; Postgres; SQLite with NetworkX in memory.
- **Chosen:** SQLite for storage, NetworkX for graph queries.
- **Why:** Small orgs produce thousands of edges, not millions, so an in memory graph is enough. Nothing has to be installed to run a scan. The schema is plain SQLAlchemy, so Postgres can be swapped in later.

## D5. Rules before models (2026-12-17)

- **Options:** start with a learned model; start with rules and peer comparison.
- **Chosen:** rules and peer comparison first (Stage A). A model comes in Stage B, once owner decisions exist to train on.
- **Why:** There are no labels at the start. Rules give a reason that can be read and checked, and they become the baseline the model must beat in E5.

## D6. Fine grained token, read only, Secrets permission for secrets (2026-12-17)

- **Options:** classic token with `repo` and `read:org` scopes; fine grained token.
- **Chosen:** fine grained token with read only permissions.
- **Why:** Classic `repo` scope grants write access. Fine grained tokens can be limited to read only. The brief listed Actions for secrets, but GitHub's permissions table puts them under Secrets, so that was corrected.

## D7. One full snapshot per scan (2026-12-17)

- **Options:** update rows in place on each scan; keep every scan as its own snapshot.
- **Chosen:** snapshot per scan. Every row carries a scan id.
- **Why:** The before and after report is then a comparison of two scans, and evidence for past decisions is never overwritten. Small orgs keep the storage cost small.

## D8. One edge per access path (2026-12-17)

- **Options:** one row per person per repo with the effective level; one row per path that grants access.
- **Chosen:** one row per path. Effective access is the highest edge.
- **Why:** "How did they get this access" has to come from data. An owner needs to know whether removing a direct invite actually removes access, or whether a team still grants it.

## D9. Commits through REST, other activity through one GraphQL query (2026-12-17)

- **Options:** REST for everything; GraphQL for everything; mixed.
- **Chosen:** `commits?author=&per_page=1` for the exact latest commit per person; one GraphQL query per repo for the latest 100 PRs and 100 issues with their reviews and comments.
- **Why:** REST has an author filter for commits but not for PRs, reviews or issues. The GraphQL window is limited, so each Activity row records the window it covered.

## D10. Skip and record instead of failing on missing permissions (2026-12-17)

- **Options:** stop the scan on the first 403; skip the endpoint and record it.
- **Chosen:** skip and record, with GitHub's `X-Accepted-GitHub-Permissions` header.
- **Why:** A useful partial scan is better than none, and the summary tells the user exactly which permission to add.

## D11. Rebuild access paths from org, team and member data (2026-12-17)

- **Options:** trust GitHub's effective level only; rebuild the paths.
- **Chosen:** rebuild every path, keep the highest as the effective level, and add an `unexplained` edge when the rebuilt paths fall short of what GitHub reports.
- **Why:** An owner can't act on a level without knowing where it comes from. The `unexplained` edge means missing knowledge shows up instead of being hidden.

## D12. Immediate team members by removing child team members (2026-12-17)

- **Options:** REST member lists, minus anyone in a child team; GraphQL `membership: IMMEDIATE`.
- **Chosen:** REST with subtraction.
- **Why:** It uses the same calls already made for team repos. The only case it gets wrong is a person who is in both a parent and its child, and that doesn't change their effective level. GraphQL can replace it later without schema changes.

## D13. The scan time is the clock for every rule (2026-12-17)

- **Options:** wall clock when rules run; scan time with an override.
- **Chosen:** scan time, with `--as-of`.
- **Why:** Re-running findings on an old scan gives the same result. The override is how planted cases that can't be backdated are tested.

## D14. Several findings per line are allowed (2026-12-17)

- **Options:** one finding per line, chosen by priority; all matching findings.
- **Chosen:** all matching findings. Phase 3 combines them into one recommendation per line.
- **Why:** Findings are evidence. Merging them early would hide why a line was flagged.

## D15. Scans can run on GitHub Actions with a secret token (2026-12-19)

- **Options:** scans only from a terminal; a workflow that reads a repository secret.
- **Chosen:** both. The workflow is started by hand, logs counts only, and keeps artifacts for 7 days.
- **Why:** The maintainer doesn't have to keep a token in a terminal, and the token never passes through anyone else. The tradeoff (a stored token) is written down in SECURITY.md.

## D16. E1 checks each planted case at its own clock (2026-12-19)

- **Options:** one clock moved far forward; one clock per case.
- **Chosen:** each case has a clock offset in the spec (0, +8, +91 or +366 days).
- **Why:** A key or secret can't be backdated, but moving the clock a year forward also makes an active repo look idle. One clock can't test both kinds of case honestly.

## D17. Peer groups include child team members (2026-12-19)

- **Options:** immediate team members only; members of the team and its child teams.
- **Chosen:** team and child teams.
- **Why:** GitHub itself counts child team members as members of the parent, and child teams inherit the parent's repo access. A team's peers are everyone who gets that access through it.
