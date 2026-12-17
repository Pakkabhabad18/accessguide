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
