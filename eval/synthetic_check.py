"""Run the E1 evaluator on the synthetic org in tests/fake_org.py.

This is a check of the code on made up data, not E1. It writes to
results/e0_synthetic_org/ and labels everything as synthetic.

Run from the repo root:  python -m eval.synthetic_check
"""

from datetime import datetime, timezone
from pathlib import Path
import json

from accessguide.connectors.github.client import GitHubClient
from accessguide.connectors.github.org_scanner import OrgScanner
from accessguide.db import init_db, make_engine, session_factory
from accessguide.evaluation.e1 import evaluate, write_note
from accessguide.graph.access import resolve_paths
from tests.fake_org import EXPECTED, HEALTHY, FakeOrg

CLOCK = datetime(2026, 12, 17, tzinfo=timezone.utc)


def synthetic_spec() -> dict:
    """The fake org's EXPECTED and HEALTHY sets in spec form."""
    planted = [{"id": f"s{i}", "type": t, "identity": who, "identity_name": who, "resource": res,
                "clock_offset_days": 0} for i, (t, who, res) in enumerate(sorted(EXPECTED, key=str), 1)]
    healthy = [{"id": f"h{i}", "identity": who, "identity_name": who, "resource": "acme/api"}
               for i, who in enumerate(sorted(HEALTHY), 1)]
    return {"org": "acme (synthetic)", "planted": planted, "healthy": healthy}


def run(out_dir: Path = Path("results/e0_synthetic_org")) -> dict:
    engine = make_engine(":memory:")
    init_db(engine)
    session = session_factory(engine)()
    client = GitHubClient("github_pat_" + "S" * 40, transport=FakeOrg().transport())
    scan = OrgScanner(client, session, "acme").run()
    resolve_paths(session, scan)
    result = evaluate(session, scan, synthetic_spec(), base_clock=CLOCK)
    result["data"] = "synthetic: tests/fake_org.py, made up for testing, not a real org"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "result.json").write_text(json.dumps(result, indent=2))
    write_note(result, out_dir / "README.md", "Synthetic org check (not E1, made up data)")
    return result


if __name__ == "__main__":
    r = run()
    print(f"planted found {r['planted_found']} of {r['planted_cases']}, healthy flagged {r['healthy_flagged']} of {r['healthy_cases']}, unplanned {len(r['unplanned_findings'])}")
