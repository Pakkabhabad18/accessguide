# Test org: planted ground truth for E1

E1 asks: does AccessGuide find every planted problem, and leave the healthy cases alone? The test org is a real free GitHub organisation, set up on purpose with known problems. Everything in it is test data.

**Status:** not set up yet. The org and test accounts don't exist yet. The setup script comes in Phase 2b.

## What is needed

- A free GitHub org, `accessguide-lab`
- 3 to 4 test accounts (called `t1` to `t4` below) that can accept invitations
- A read only scan token for the org (permissions in [SECURITY.md](../../SECURITY.md), Phase 2 table)
- A separate write token, used only by the setup script, then revoked

## Planted cases

| # | Case | How it is planted | Expected finding | Needs `--as-of` |
|---|---|---|---|---|
| 1 | Admin with no activity | `t1` direct admin on `lab-api`, makes no commits | DORMANT_ADMIN | yes, 90+ days after setup |
| 2 | Outside collaborator with write, inactive | `t2` added to `lab-api` as outside collaborator with write | OUTSIDE_COLLABORATOR_STALE | yes |
| 3 | Access only through a nested team | `t3` in team `backend`, inside `platform`; `platform` has write on `lab-api` | INDIRECT_ONLY_ACCESS (nested) | yes |
| 4 | Old or unused write deploy key | write deploy key on `lab-api`, never used | STALE_DEPLOY_KEY | yes |
| 5 | App install with broad permissions | an app installed on all repos with contents write | BROAD_APP_INSTALL | no |
| 6 | Old secret | Actions secret on `lab-api` | STALE_SECRET | yes, 365+ days |
| 7 | Default branch without protection | `lab-api` pushed, no protection or ruleset | UNPROTECTED_DEFAULT_BRANCH | no |
| 8 | Invitation older than 7 days | invite `t4` to the org, not accepted | STALE_INVITATION | yes, 8+ days |
| 9 | Base permission too high | org base permission set to write in a second run | BASE_PERMISSION_TOO_HIGH | no |
| 10 | Peer outlier | `platform` has 3 members; one also has direct admin on `lab-api` | PEER_OUTLIER | no |
| H1 | Healthy member | owner account, active on `lab-api`, least privilege | none | no |
| H2 | Healthy protected repo | `lab-docs` with branch protection | none | no |

Cases marked `--as-of` can't be created with real age (GitHub won't let you backdate a key or a secret). For those, findings are run with the clock shifted forward, for example `accessguide findings <id> --as-of 2027-12-31`, and the E1 result says which cases needed it.

## Result

Not run.
