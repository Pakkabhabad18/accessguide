# Security

AccessGuide reads sensitive information about who can access what. These rules apply to every phase. A change that breaks one of them is a bug.

> **Status:** Phase 2a. Rules 1, 3, 4 and 9 are enforced in code and tested: [tests/test_client.py](tests/test_client.py) (no writes, token not in cache), [tests/test_redact.py](tests/test_redact.py) (token redaction), [tests/test_mapper.py](tests/test_mapper.py) (no key material, secret names and dates only, webhook host only) and [tests/test_scan.py](tests/test_scan.py) (scan sends only GET and read only GraphQL; summary has no names). Rules 2, 5 and 6 apply from Phase 5.

## Rules

1. **Scanning is read only.** The scan token has read permissions only (list below). The scanner makes no write calls. Tests check that the client has no write methods, refuses GraphQL mutations before sending, and that a full scan sends only GET and read only GraphQL.
2. **Writing needs a separate token, given at apply time.** The scan token is never used to change anything. The write token is read from the environment or a prompt when `apply` runs, used once, and then discarded.
3. **Tokens are never stored.** Tokens are read from the `GITHUB_TOKEN` environment variable or an interactive prompt. They are never written to the database, cache, config files, logs or result files. Log output passes through a filter that hides anything shaped like a GitHub token (`ghp_`, `github_pat_`, `gho_`, `ghs_`, `ghu_`, `ghr_`), and tests check it.
4. **Secret values are never read.** For Actions secrets, only the name, `created_at` and `updated_at` are fetched. The GitHub API does not return secret values on these endpoints anyway, and AccessGuide doesn't call any endpoint that could reveal them, such as the public key endpoint used to encrypt new secrets.
5. **Every change is a dry run first.** `apply` shows the exact API calls it would make: method, path and body. Nothing is sent until the owner types the repo name (or org name for org level changes) to confirm.
6. **Every action is logged.** Each applied change is written to an append only action log with the time, the actor, the API call, the state before, the state after and the response status.
7. **Network calls go to known hosts only.** The tool calls `api.github.com`, AWS IAM endpoints (Phase 6) and BigQuery (Phase 7 study only). There is no telemetry and no third party analytics.
8. **Data stays local.** Scan results, the API response cache and scan summaries are stored in the local `.accessguide/` folder, which is gitignored. The summary JSON holds counts only, with no names. The deployed demo uses only an anonymised snapshot of the test org, labelled as test data, and accepts no tokens.
9. **Public org study reports aggregates only.** No usernames are stored in result files for the public org study.

## Scan token: GitHub fine grained personal access token

Create it at GitHub, Settings, Developer settings, Personal access tokens, Fine grained tokens. Set every permission below to **Read-only**. Leave everything else at **No access**.

### Phase 1: your personal account

Resource owner: your user account. Repository access: All repositories (or the ones you want scanned).

| Repository permission | Level | Why it is needed | Endpoints |
|---|---|---|---|
| Metadata | Read | Repo list, collaborators and their permission level. GitHub selects it automatically. | `GET /user/repos`, `GET /repos/{o}/{r}/collaborators`, `GET /repos/{o}/{r}/collaborators/{user}/permission` |
| Administration | Read | Deploy keys, branch protection, pending repo invitations | `GET /repos/{o}/{r}/keys`, `GET /repos/{o}/{r}/branches/{b}/protection`, `GET /repos/{o}/{r}/invitations` |
| Contents | Read | Commit history, to measure activity | `GET /repos/{o}/{r}/commits`, GraphQL commit history |
| Pull requests | Read | PRs authored and reviews given, to measure activity | GraphQL pull requests and reviews |
| Issues | Read | Issues and comments, to measure activity | GraphQL issues and comments |
| Secrets | Read | Actions secret names and dates only | `GET /repos/{o}/{r}/actions/secrets` |
| Webhooks | Read | Webhook list and configuration, without the secret | `GET /repos/{o}/{r}/hooks` |

Note: the build brief listed "Actions: read" for secrets. GitHub's permissions table puts the secrets endpoints under **Secrets**, not Actions, so Actions is not needed for Phase 1.

### Phase 2: an organisation (adds these)

Resource owner: the organisation, for example `accessguide-lab`. The org may need to allow fine grained tokens, and an owner may need to approve the token request.

| Organization permission | Level | Why it is needed | Endpoints |
|---|---|---|---|
| Members | Read | Members, roles, outside collaborators, teams, team repos, org invitations | `GET /orgs/{org}/members`, `/memberships/{user}`, `/outside_collaborators`, `/teams`, `/teams/{slug}/members`, `/teams/{slug}/repos`, `/invitations` |
| Administration | Read | GitHub App installations and org settings such as the base permission | `GET /orgs/{org}/installations`, `GET /orgs/{org}` |
| Secrets | Read | Org level Actions secret names and dates only | `GET /orgs/{org}/actions/secrets` |
| Personal access tokens | Read | Fine grained tokens approved for the org (org owners only) | `GET /orgs/{org}/personal-access-tokens` |

Phase 2a code calls all of these. A missing permission skips that endpoint and the scan summary names the permission.

**To be verified in Phase 1 and 2:** the permission for `GET /orgs/{org}/installations`, `GET /orgs/{org}` and `GET /orgs/{org}/personal-access-tokens` was not confirmed against GitHub's table during Phase 0. The connector will log the `X-Accepted-GitHub-Permissions` response header GitHub sends with each response. That will confirm each permission from a real response, and this table will be corrected if needed.

Source: GitHub Docs, [Permissions required for fine grained personal access tokens](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens).

### Token handling

- Set an expiry of 30 days or less.
- Store it only in your shell session: `export GITHUB_TOKEN=...`. Don't put it in a `.env` file inside the repo. `.gitignore` excludes `.env` anyway, as a second safeguard.
- Revoke it when the scan work is done.

## Scanning from GitHub Actions

The `scan` workflow (`.github/workflows/scan.yml`) can run a scan on GitHub's servers, so a scan doesn't need a terminal.

- **The token is a repository secret.** The repo owner pastes it in Settings, Secrets and variables, Actions, under `ACCESSGUIDE_ACCOUNT_TOKEN` (own account) or `ACCESSGUIDE_LAB_TOKEN` (test org). GitHub stores it encrypted and masks it in logs. AccessGuide never writes it anywhere, and the workflow unsets it as soon as the scan ends.
- **Only people with write access can start it.** It runs on `workflow_dispatch` only. Pull requests from forks never get the secrets.
- **Logs and artifacts hold counts, not names.** Scans run with `-q`, findings with `--counts-only`, and GraphQL errors are logged as a count. The only exception is the E1 result for `accessguide-lab`, whose accounts are test accounts.
- **Artifacts are deleted after 7 days.** The database never leaves the runner.
- **The tradeoff:** a stored token is more exposed than one typed at a prompt. That's why it is read only, expires in 30 days or less, and is limited to one account or the test org.

## Write token (Phase 5, test org only)

Not needed until Phase 5. It will be a separate fine grained token with write permission limited to the test org. The exact permissions will be listed here when the apply feature is built.

## Reporting a problem

If you find a way AccessGuide could leak a token, read a secret value or make a change without confirmation, open an issue without the sensitive details and ask for a private contact.
