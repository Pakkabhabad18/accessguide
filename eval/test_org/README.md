# Test org: planted ground truth for E1

E1 asks: does AccessGuide find every planted problem, and leave the healthy cases alone? The test org `accessguide-lab` is a real free GitHub organisation, set up on purpose with known problems. Everything in it is test data.

The ground truth is in [spec.json](spec.json) (and [spec_base_write.json](spec_base_write.json) for case 9). It was written before the org was scanned.

**Status:** partly set up. See [setup_log.md](setup_log.md).

## Accounts and roles

| Placeholder | Role in the org | Activity |
|---|---|---|
| owner | org owner (the maintainer's own account) | commits to `lab-api` |
| t1 | member; team `platform`; direct admin on `lab-api` | none |
| t2 | outside collaborator, write on `lab-api` | none |
| t3 | member; team `backend`, which is inside `platform` | none |
| t4 | member; team `platform` | commits to `lab-api` (healthy case) |

Teams: `platform` has write on `lab-api`, and `backend` is a child of `platform`. Base permission: read. Repos: `lab-api` (no branch protection) and `lab-docs` (protected default branch).

## Planted cases

| # | Case | How it is planted | Expected finding | Clock |
|---|---|---|---|---|
| 1 | Admin with no activity | t1 direct admin on `lab-api`, no commits | DORMANT_ADMIN | scan day |
| 2 | Outside collaborator with write, inactive | t2 on `lab-api` | OUTSIDE_COLLABORATOR_STALE | scan day |
| 2b | Write access never used | same t2 | OVER_PRIVILEGED | scan day |
| 3 | Access only through a nested team | t3 in `backend` inside `platform` | INDIRECT_ONLY_ACCESS | scan day |
| 3b | Write access never used | same t3 | OVER_PRIVILEGED | scan day |
| 4 | Write deploy key never used | key `lab-deploy-key` on `lab-api`, write | STALE_DEPLOY_KEY | +91 days |
| 5 | App on all repos with write | org owned test app, contents write, all repos | BROAD_APP_INSTALL | scan day |
| 6 | Old secret | `PLANTED_TEST_SECRET` on `lab-api` (dummy value) | STALE_SECRET | +366 days |
| 7 | No branch protection on an active repo | `lab-api` | UNPROTECTED_DEFAULT_BRANCH | scan day |
| 8 | Invitation older than 7 days | org invitation to an email address, not accepted | STALE_INVITATION | +8 days |
| 9 | Base permission too high | second scan after setting base permission to write | BASE_PERMISSION_TOO_HIGH | scan day |
| 10 | Peer outlier | in `platform` (with `backend`), t1 has admin, t3 and t4 have write | PEER_OUTLIER | scan day |
| H1 | Healthy owner | active owner on `lab-api` | none | scan day |
| H2 | Healthy repo | `lab-docs`, protected | none | scan day |
| H3 | Healthy member | t4, active, write through a team | none | scan day |

**Why some cases use a later clock.** GitHub doesn't let you backdate a key, a secret or an invitation. Those cases are checked by running the same scan's findings with the clock moved forward. The E1 result lists the clock used for each case.

## Who does what

| Step | Who | Why |
|---|---|---|
| Create the org `accessguide-lab` (free, owned by the maintainer's account) | Claude, in the maintainer's browser, after a yes | accepts GitHub's terms |
| Create test accounts t1 to t4 | maintainer | GitHub sign up needs an email and a human check |
| Accept invitations as t1 to t4, one commit as t4 | maintainer signs in; Claude can click through | needs each test account's sign in |
| Repos, teams, permissions, deploy key, secret, app, invitation | Claude, in the browser | no write token needed |
| Read only org token, saved as repo secret `ACCESSGUIDE_LAB_TOKEN` | Claude fills the form; maintainer clicks Generate and pastes | the token is never seen by Claude |
| Run the `scan` workflow with `spec=eval/test_org/spec.json`, then case 9 | Claude | |
| Write `results/e1_test_org/` | Claude | |

## Result

Not run. The check of the same code on a made up org is in [results/e0_synthetic_org](../../results/e0_synthetic_org/README.md).
