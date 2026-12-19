# Project log

Dated entries of what was done and what changed.

## 2026-12-17

- Created the GitHub repo `Pakkabhabad18/accessguide` and the local git repo.
- Phase 0 drafts: README, PRD, competitor comparison, SECURITY.md, decision log, MIT licence, .gitignore.
- Corrected the scan token permissions from the build brief: Actions secrets need the **Secrets** permission, not Actions. Recorded in SECURITY.md.
- Found that GitHub's people list CSV export and dormant users report both need GitHub Enterprise. Added to the README and competitor table as part of the gap AccessGuide fills.
- No code yet. Phase 1 starts after the PRD and scope are approved.
- Phase 0 committed and pushed.
- Phase 1 built: read only GitHub client (GET and read only GraphQL only, ETag cache, pagination, rate limit handling, request counts), unified schema, SQLite setup, account scanner, `scan`, `scans` and `summary` commands, token redaction, GitHub Actions CI.
- 33 tests pass against a fake GitHub API with synthetic data.
- Not run yet: a real scan of the account. Waiting for the read only token.
- Phase 2a built: org scanner, path resolution (owner, base, team, nested team, direct, unexplained), effective access, NetworkX graph, 12 finding rules with thresholds and a scan time clock, `scan --org`, `access` and `findings` commands.
- Synthetic org test: 14 of 14 planted findings found, plus the base permission case in its own test; 0 unexpected; 0 of 3 healthy people flagged. 52 tests pass.
- Phase 2b (real test org and E1) waits for the `accessguide-lab` org and test accounts.

## 2026-12-19

- Phase 2b prepared: E1 evaluator with a clock per planted case, ground truth spec for `accessguide-lab` (11 planted cases, 3 healthy) and for case 9, `e1` command, `findings --counts-only`.
- `scan` workflow on GitHub Actions: reads the token from a repo secret, prints counts only.
- PEER_OUTLIER now counts child team members as team members.
- Synthetic check: results/e0_synthetic_org (made up data). 55 tests pass.
- Not yet done: test org and test accounts, real account scan, E1.
