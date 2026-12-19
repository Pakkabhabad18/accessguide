# AccessGuide

Find stale and risky access in a GitHub organisation, see how each person got it, and decide what to keep or remove with a reason for every line.

> **Status: Phase 2a.** Built and tested on synthetic data:
> - read only scanning of a personal account or an organisation
> - the shared data model
> - access paths (direct, team, nested team, base permission, owner)
> - the access graph and the 12 finding rules
>
> Nothing has been run on a real account or org yet. Recommendations and the web app are not built. The [Build status](#build-status) table is the source of truth for what works today.

## The problem

Small teams, startups, college clubs and course project orgs give GitHub access freely and rarely take it back. Common results:

- former teammates and interns who still have write or admin access
- admin rights given "for a day" that were never removed
- outside collaborators nobody remembers adding
- deploy keys and GitHub App installs from old experiments that still have write permission
- Actions secrets that have not been rotated in a year
- access that comes through a team the person no longer works with

GitHub's settings pages show access one repo at a time, with no usage data and no recommendation. Exporting the list of people with access to a repo needs GitHub Enterprise Cloud, and so does the dormant users report. Enterprise identity governance tools (SailPoint, Saviynt, Okta Identity Governance, Veza, ConductorOne, Lumos) solve this for large companies, at enterprise prices. Small teams are left with nothing. See [docs/competitors.md](docs/competitors.md).

The usual way to review access is to have an owner approve a long list of lines. Most of those lines can't be judged without more information, so they get approved anyway. AccessGuide adds two kinds of context to each line:

1. **Usage.** When did this identity last commit, open a PR, review or comment in this repo?
2. **Peers.** Does anyone else on the same team have this level of access here?

With both, most lines can be decided quickly. The rest become one short question to the person who knows the repo.

## What AccessGuide will do

1. **Connect.** Read only scan of a GitHub org or personal account. AWS IAM comes later.
2. **Access graph.** Every identity, resource and permission, with the path that grants it: direct invite, team, nested team, org base permission, app install or deploy key.
3. **Usage.** Last write type activity per identity per repo.
4. **Findings.** Typed risk findings with severity and evidence, for example `DORMANT_ADMIN`, `STALE_DEPLOY_KEY` or `STALE_SECRET`. The full list is in the [PRD](docs/PRD.md).
5. **Recommendation.** Every access line gets one of `recommend removal`, `recommend downgrade`, `ask owner` or `keep`, with a confidence score and a plain reason.
6. **Review.** A queue where the owner approves or rejects each line. Decisions are saved as labels.
7. **Act safely.** Approved changes are applied through the GitHub API, dry run first, with a separate write token, typed confirmation and an action log.
8. **Report.** A before and after summary.

Example of the planned reason text (illustrative only, not output from a real scan):

> No commits, PRs or reviews in 214 days. 0 of 5 people on team backend have admin here. Access comes from a direct collaborator invite on 2024-03-02.

## Known limits

These come from GitHub itself, and the tool will state them in its output:

- **Read activity is not visible.** GitHub doesn't expose clones or page views per user, so "usage" means write type activity: commits, PRs, reviews, issues and comments. Someone who only reads will look dormant. Read access is therefore treated differently, and the reason text says so.
- **The Events API is short.** It only goes back 90 days and 300 events, so dormancy is computed from commit, PR and review history instead.
- **No audit log streaming.** That needs GitHub Enterprise, which this project doesn't use.
- **Rate limits.** 5,000 REST requests per hour. The scanner will use ETags, caching and incremental sync, and log request counts for each scan.

## Design

All code lives in the `accessguide/` package. Folders marked (later) do not exist yet.

```
connectors/   github/, aws/    read only API clients for accounts and orgs (aws later)
model/        unified schema   Identity, Resource, Permission edge, Path, Activity,
                               Finding, Recommendation, Decision, Action
graph/        NetworkX graph   effective access and access path queries
findings/     one module per finding type, each with tests
recommend/    (later) scoring, thresholds, reasons, peer comparison
review/       (later) queue, decisions, labels export
actions/      (later) dry run and apply, action log
app/          (later) FastAPI + Jinja + HTMX pages, Cytoscape.js graph view
cli/          accessguide scan (report, review, apply later)
eval/         (planned) test org check, public org study, pilot analysis
docs/         PRD, competitors, decision log, study plans
```

Stack: Python 3.11, FastAPI, SQLAlchemy, SQLite, NetworkX, httpx, pytest. The frontend is server rendered with HTMX instead of a single page app, so the whole stack can be explained in one language. The schema is source neutral, so the AWS connector will write to the same tables as GitHub. Reasons for these choices are in [docs/decision_log.md](docs/decision_log.md).

**Effective access.** For each identity and repo, the tool computes the highest permission and keeps every path that grants it. If someone has write through a direct invite and admin through a nested team, both paths are stored and the line shows admin with the team path. "How did they get this access" is a main feature, not a debug view.

## How it will be evaluated

Every number in this README will come from a file in `results/`. If something hasn't been run, it is marked "not run".

| ID | Question | Data | Status |
|---|---|---|---|
| E1 | Does it find the planted problems and leave healthy cases alone? | Test org with planted cases (test data, labelled as such) | not run; code checked on a made up org in [results/e0_synthetic_org](results/e0_synthetic_org/README.md) |
| E2 | How common is stale access? | 100 to 200 public orgs, GitHub API and GH Archive, aggregates only | not run |
| E3 | Do owners agree with the recommendations? | Pilot owner decisions | not run |
| E4 | Does it save review time? | Timed pilot task vs GitHub settings pages | not run |
| E5 | Rules vs peers vs learned model | Pilot labels, split by org | not run |
| E6 | Can recommendations be automated within a set error rate? | Pilot labels, conformal risk control | not run |
| E7 | What does a scan cost? | API calls, time, cache hits by org size | not run |

## Build status

| Phase | Deliverable | Status |
|---|---|---|
| 0 | README, PRD, competitor table, security notes | done |
| 1 | GitHub connector, unified schema, database, `scan` CLI | code and tests done; real account scan not run yet ([notes](docs/phase1_notes.md)) |
| 2a | Org scan, effective access, paths, graph, 12 findings | code and tests done on a synthetic org ([notes](docs/phase2_notes.md)) |
| 2b | Test org with planted cases, E1 | evaluator, ground truth spec and scan workflow ready; test org not set up, E1 not run ([plan](eval/test_org/README.md)) |
| 3 | Recommendations with reasons, `report` | not started |
| 4 | Web app: review queue, line detail, graph view, demo mode | not started |
| 5 | Safe apply: dry run, confirmation, action log | not started |
| 6 | AWS IAM connector into the same schema | not started |
| 7 | Public org study (E2) | not started |
| 8 | Pilot (E3, E4) and learned model (E5) | not started |
| 9 | Risk controlled automation (E6), natural language queries over the graph | not started |
| 10 | Final results and write up | not started |

## Try it

Needs Python 3.11 or later and a read only fine grained token (exact permissions in [SECURITY.md](SECURITY.md)).

```
git clone https://github.com/Pakkabhabad18/accessguide
cd accessguide
pip install -e ".[dev]"
pytest -q                      # 55 tests, no network or token needed
export GITHUB_TOKEN=github_pat_...
accessguide scan               # scans repos owned by the token's account
accessguide scan --org NAME    # scans an organisation
accessguide scans              # lists saved scans
accessguide access 1           # each person's level on each repo, and how they got it
accessguide findings 1         # runs the 12 finding rules
```

The scan prints counts of:
- repos and identities (people, deploy keys, apps, secrets)
- access edges by path and level
- activity rows and branch protection states
- API requests, and any endpoint skipped for a missing permission

A scan can also run on GitHub Actions with the token kept as a repository secret: see the `scan` workflow and [SECURITY.md](SECURITY.md).

`access` lists every person on every repo with all paths, for example `team backend inside platform; platform has write`. `findings` saves typed findings with evidence (dates, paths, source endpoint) and accepts `--as-of DATE` to shift the clock. Data stays in the local `.accessguide/` folder.

## Security

Scanning is read only. Tokens are never written to disk. Secret values are never read, only their names and dates. Any change is a dry run first and needs typed confirmation. Full rules and the exact token permissions are in [SECURITY.md](SECURITY.md).

## Docs

- [Product requirements (draft)](docs/PRD.md)
- [Competitor comparison](docs/competitors.md)
- [Phase 1 notes](docs/phase1_notes.md)
- [Phase 2 notes](docs/phase2_notes.md)
- [Test org plan](eval/test_org/README.md)
- [Decision log](docs/decision_log.md)
- [Project log](docs/PROJECT_LOG.md)

## Licence

MIT. See [LICENSE](LICENSE).
