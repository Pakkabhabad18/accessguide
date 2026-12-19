# Synthetic org check (not E1, made up data)

Scan 1 of `acme (synthetic)`. Scan clock 2026-12-17; cases checked at +0 days from it (age based cases cannot be backdated, so the clock is moved forward instead).

| Measure | Value |
|---|---|
| Planted cases found | 14 of 14 (recall 1.0) |
| Healthy cases flagged | 0 of 3 |
| Findings not matching a planted case | 0 |

| Finding type | Planted | Found |
|---|---|---|
| DORMANT_WRITE | 2 | 2 |
| DORMANT_ADMIN | 2 | 2 |
| OVER_PRIVILEGED | 2 | 2 |
| OUTSIDE_COLLABORATOR_STALE | 1 | 1 |
| INDIRECT_ONLY_ACCESS | 1 | 1 |
| PEER_OUTLIER | 1 | 1 |
| STALE_DEPLOY_KEY | 1 | 1 |
| BROAD_APP_INSTALL | 1 | 1 |
| STALE_SECRET | 1 | 1 |
| UNPROTECTED_DEFAULT_BRANCH | 1 | 1 |
| STALE_INVITATION | 1 | 1 |

## What this means

Every planted problem was found and no healthy case was flagged, on this org, with these thresholds.

This tests that the rules find what they are written to find on a small org built for the purpose. It does not measure how owners judge the recommendations; that is E3.
