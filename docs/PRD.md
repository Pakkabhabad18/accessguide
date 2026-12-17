# AccessGuide PRD

**Status:** Draft v0.1, 17 Dec 2026. Waiting for owner approval (Phase 0 exit).
**Owner:** Prakash Bhabad

## 1. Problem

Small GitHub organisations collect access over time and rarely remove it. People who have left keep write or admin rights. Old deploy keys and app installs keep write permission. Secrets go years without rotation. Nobody has a single view of who can do what, how they got it, or whether they still use it.

GitHub shows access repo by repo, with no usage and no recommendation. Exporting the people list and the dormant users report both need GitHub Enterprise ([sources](competitors.md)). Enterprise governance tools solve this with connectors, usage data and recommendations, but they are sold to large companies.

The underlying issue is that an access review asks a person to approve lines they can't judge. Usage and peer context make most lines decidable.

## 2. Users

| Persona | Who | Job to be done | Main worry |
|---|---|---|---|
| Org owner | Founder, club lead, tech lead | "Show me all access in one place, tell me what is risky, and let me clean it up without breaking anything." | Removing access someone still needs |
| Maintainer | Person who knows a repo | "Ask me only the questions I can answer, one line at a time." | Being asked to review hundreds of lines |
| Member | Anyone with access | "Don't take away access I'm using." | Losing access without warning |

## 3. The two errors

| Error | What happens | Why it matters | How it will be measured |
|---|---|---|---|
| Wrongly keeping risky access | A stale admin or old write key stays | Supply chain risk: a leaked old key or account can push code | Recall of planted problems in the test org (E1); share of risky lines removed after review (north star) |
| Wrongly removing needed access | Someone loses access they use | Blocks work; owners stop trusting the tool | False flags on healthy test cases (E1); owner rejections of `recommend removal` in the pilot (E3); guardrail metric below |

Both are reported. Neither is traded away silently.

## 4. Scope

### MVP (Phases 1 to 5, GitHub only)

- Read only scan of one GitHub org or personal account
- Unified schema and database, with effective access and every access path
- Write type activity per identity per repo
- The findings set in section 6
- Rule and peer based recommendation with a reason per line (Stage A)
- CLI `scan` and `report`
- Web review queue, line detail with access path, graph view, saved decisions
- Demo mode on a public host using an anonymised snapshot of the test org
- Safe apply on the test org: dry run, typed confirmation, action log

### Later

- AWS IAM connector into the same schema (Phase 6)
- Public org study on how common stale access is (Phase 7)
- Pilot with 3 to 10 real owners (Phase 8)
- Learned model from owner decisions (Stage B) and risk controlled automation (Stage C)
- Natural language questions over the graph, with the generated query shown
- More connectors: Google Workspace, Slack, Okta

### Out of scope

- Storing tokens or secret values
- Reading code or file contents beyond what activity counts need
- Continuous monitoring or alerts
- Acting on any system without the owner's explicit confirmation

## 5. User stories and acceptance criteria

**US1. Scan.** As an org owner, I run one command with a read only token and get a summary of identities, repos and access lines.
- Runs with only the read permissions listed in [SECURITY.md](../SECURITY.md)
- Prints counts of identities, repos, access edges, API requests and cache hits
- Fails with a clear message, without a stack trace, when a permission is missing, and names the missing permission
- Token never appears in logs, the database or output files

**US2. See how access was granted.** As an org owner, I open a line and see every path that grants it.
- Shows direct invite, team, nested team (with the full chain), org base permission, app install or deploy key
- When two paths grant different levels, the effective level is the highest and every path is listed
- Unit tests cover nested teams at least three levels deep

**US3. Findings.** As an org owner, I see typed findings with severity and evidence.
- Each finding has id, type, severity, identity, resource, evidence with dates and source API, and a suggested recommendation
- Every planted case in the test org is found, or the miss is explained in the E1 result file
- No healthy test case is flagged

**US4. Recommendation with a reason.** As an org owner, I see a recommendation and a plain reason on every line.
- One of `recommend removal`, `recommend downgrade`, `ask owner`, `keep`
- The reason gives numbers: days since last activity, peer counts and access path with date
- Read only access is never called dormant on write activity alone, and the reason says why

**US5. Ask the maintainer.** As a maintainer, I get one yes or no question per unclear line.
- `ask owner` lines produce one question such as "Is X still working on repo Y?"
- The answer is saved as a decision on that line

**US6. Review and label.** As an org owner, I approve or reject each line in a queue.
- Decision, reason code and timestamp are saved
- Decisions can be exported as an anonymised labels file

**US7. Apply safely.** As an org owner, I apply approved changes.
- Dry run is the default and shows the exact API calls
- Applying needs a separate write token given at apply time, and typing the repo name to confirm
- Every action is written to the action log with before and after state

**US8. Demo.** As a visitor, I click through a sample review without a token.
- The deployed app runs in demo mode only, on an anonymised snapshot labelled as test data

## 6. Findings (first set)

Thresholds are configurable. Defaults are starting points and will be reviewed against E1 and E3.

| Type | Rule | Default |
|---|---|---|
| DORMANT_WRITE | write or admin, no write activity in N days | N = 90 |
| DORMANT_ADMIN | admin, no activity in N days (higher severity) | N = 90 |
| OVER_PRIVILEGED | admin whose activity only needs write; or write with no write activity ever | |
| OUTSIDE_COLLABORATOR_STALE | outside collaborator, inactive | N = 90 |
| INDIRECT_ONLY_ACCESS | access only through a team or nested team the person shows no activity in | |
| PEER_OUTLIER | permission higher than most peers on the same team for that repo | |
| STALE_DEPLOY_KEY | write key, old or never used | |
| BROAD_APP_INSTALL | app with write or admin permission on all repos | |
| STALE_SECRET | Actions secret not updated in M days | M = 365 |
| UNPROTECTED_DEFAULT_BRANCH | no protection on the default branch of an active repo | |
| STALE_INVITATION | pending invitation older than 7 days | 7 days |
| BASE_PERMISSION_TOO_HIGH | org base permission is write or admin | |

## 7. Success metrics

Formulas will be written out in `docs/metrics.md` in Phase 3.

| Metric | Type | Definition | Source |
|---|---|---|---|
| Risky access removed within 7 days | North star | Risky lines removed within 7 days of a review, divided by risky lines found | Pilot (E3) |
| Needed access wrongly removed | Guardrail | Removals that the owner later reverses or marks wrong, divided by all removals | Pilot (E3) |
| Planted case recall | Quality | Planted problems found, divided by planted problems | Test org (E1) |
| False flags on healthy cases | Quality | Healthy cases flagged, divided by healthy cases | Test org (E1) |
| Decidable share | Usefulness | Lines owners could decide without asking someone, divided by all lines | Pilot (E3) |
| Review time | Efficiency | Minutes to review one org, AccessGuide vs GitHub settings pages | Pilot timed task (E4) |
| Scan cost | Cost | API requests and seconds per scan, by org size | All scans (E7) |

No targets are set before the first real data. Targets will be added to this table after E1 and recorded in the decision log.

## 8. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Read activity is invisible on GitHub | Readers look dormant; wrong removals | Separate handling of read access; reason text states the limit |
| Small orgs have too few peers | Peer comparison is noisy | Only use peer signals above a minimum team size; say so in the reason |
| Too few pilot labels | Stage B and C results are weak | Report label counts and wide intervals honestly; don't claim a guarantee |
| Backdated cases can't be created in the test org | E1 can't test age based rules directly | `--as-of` date to shift the clock; the E1 README lists which cases used it |
| Rate limits on large orgs | Slow or partial scans | ETags, caching, incremental sync, request counts in E7 |
| Owners don't trust write actions | No adoption of apply | Dry run default, separate token, typed confirmation, action log |
| A token leaks through logs | Security incident | Tokens only from environment or prompt; redaction test in CI |

## 9. Open questions

1. Is 90 days the right default for dormancy in student and club orgs, where work comes in semesters? Check against the pilot.
2. Should `ask owner` questions go to the repo admin with the most recent activity, or to the person who granted the access when that is known?
3. How should personal accounts be handled? They have no teams or peers, so the recommendations rely on usage alone.
4. What minimum team size makes peer comparison meaningful? Proposed: 3, to be checked on pilot data.
5. Which free host is best for demo mode (Render, Fly or Hugging Face Spaces)? Decide in Phase 4.
