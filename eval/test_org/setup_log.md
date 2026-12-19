# Test org setup log

What has been planted in `accessguide-lab`, and when. Test data only.

| Date | Step | Status |
|---|---|---|
| 2026-12-19 | Org `accessguide-lab` created (free plan, owned by the maintainer's account) | done |
| 2026-12-19 | Repos `lab-api` and `lab-docs` created, public, each with one commit by the owner (README) | done |
| 2026-12-19 | Team `platform`; team `backend` with parent `platform` | done |
| 2026-12-19 | The owner was added to both teams automatically by GitHub on creation; to be removed so teams hold only test accounts | to do |
| | `platform` gets write on `lab-api` | waiting for GitHub sudo confirmation |
| | Branch protection on `lab-docs` main | waiting for GitHub sudo confirmation |
| | Write deploy key `lab-deploy-key` on `lab-api` (public key only; the private key is never kept) | to do |
| | Repo secret `PLANTED_TEST_SECRET` on `lab-api` (dummy value) | to do |
| | Org owned test app with contents write, installed on all repos | to do |
| | Org invitation to an email address, left pending | to do |
| | Test accounts t1 to t4 invited and roles set | waiting for test accounts |
| | Read only org token saved as repo secret `ACCESSGUIDE_LAB_TOKEN` | to do |
