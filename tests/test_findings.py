"""Finding rules against the fake org (planted, synthetic ground truth),
plus one small unit test per rule for the edge of its threshold."""

from datetime import datetime, timedelta, timezone

import pytest

from accessguide.connectors.github.client import GitHubClient
from accessguide.connectors.github.org_scanner import OrgScanner
from accessguide.db import init_db, make_engine, session_factory
from accessguide.findings import FINDING_TYPES, detect_all, run_findings
from accessguide.findings.context import Thresholds
from accessguide.graph.access import identities_by_id, resolve_paths, resources_by_id
from tests.fake_org import EXPECTED, HEALTHY, FakeOrg

TOKEN = "github_pat_" + "E" * 40
CLOCK = datetime(2026, 12, 17, tzinfo=timezone.utc)


def scan_org(base_permission="read"):
    engine = make_engine(":memory:")
    init_db(engine)
    session = session_factory(engine)()
    client = GitHubClient(TOKEN, transport=FakeOrg(base_permission).transport())
    scan = OrgScanner(client, session, "acme").run()
    resolve_paths(session, scan)
    return session, scan


def named(session, scan, drafts):
    idents, res = identities_by_id(session, scan.id), resources_by_id(session, scan.id)
    return {(d.type, idents[d.identity_id].name if d.identity_id else None, res[d.resource_id].name)
            for d in drafts}


@pytest.fixture(scope="module")
def org():
    return scan_org()


def test_every_planted_case_found_and_nothing_else(org):
    session, scan = org
    got = named(session, scan, detect_all(session, scan, as_of=CLOCK))
    assert got - EXPECTED == set(), f"unexpected findings: {got - EXPECTED}"
    assert EXPECTED - got == set(), f"missed: {EXPECTED - got}"


def test_healthy_people_not_flagged(org):
    session, scan = org
    got = named(session, scan, detect_all(session, scan, as_of=CLOCK))
    assert not [f for f in got if f[1] in HEALTHY]


def test_each_type_covered_by_the_fixture():
    covered = {t for t, _, _ in EXPECTED}
    # BASE_PERMISSION_TOO_HIGH has its own test below.
    assert covered | {"BASE_PERMISSION_TOO_HIGH"} == set(FINDING_TYPES)


def test_base_permission_too_high():
    session, scan = scan_org(base_permission="write")
    got = named(session, scan, detect_all(session, scan, as_of=CLOCK))
    assert ("BASE_PERMISSION_TOO_HIGH", None, "acme") in got


def test_shifting_the_clock_back_removes_age_findings(org):
    # On 2026-06-01, hank's last commit (2026-02-20) is 101 days old: still dormant.
    # frank's (2026-05-01) is 31 days old: no longer dormant.
    session, scan = org
    got = named(session, scan, detect_all(session, scan, as_of=datetime(2026, 6, 1, tzinfo=timezone.utc)))
    assert ("DORMANT_WRITE", "hank", "acme/api") in got
    assert ("DORMANT_ADMIN", "frank", "acme/api") not in got


def test_threshold_is_configurable(org):
    session, scan = org
    got = named(session, scan, detect_all(session, scan, Thresholds(dormant_days=400), as_of=CLOCK))
    assert ("DORMANT_WRITE", "hank", "acme/api") not in got      # 300 days < 400
    assert ("DORMANT_WRITE", "oscar", "acme/api") in got         # 706 days


def test_evidence_has_dates_paths_and_source(org):
    session, scan = org
    rows = run_findings(session, scan, as_of=CLOCK)
    idents = identities_by_id(session, scan.id)
    hank = next(f for f in rows if f.type == "DORMANT_WRITE" and idents[f.identity_id].name == "hank")
    ev = hank.evidence
    assert ev["last_write_activity"] == "2026-02-20" and ev["days_since_write"] == 300
    assert ev["paths"][0]["type"] in ("direct", "base") and "source_api" in ev
    assert ev["clock"] == "2026-12-17" and ev["clock_shifted"] is True
    dana = next(f for f in rows if f.type == "INDIRECT_ONLY_ACCESS")
    assert dana.evidence["nested"] is True and dana.suggested == "ask"


def test_rerun_replaces_findings(org):
    session, scan = org
    first = run_findings(session, scan, as_of=CLOCK)
    second = run_findings(session, scan, as_of=CLOCK)
    assert len(first) == len(second)
