"""The E1 evaluator, checked on the synthetic org and on clock offsets."""

import json

from eval.synthetic_check import run, synthetic_spec
from accessguide.evaluation.e1 import load_spec


def test_synthetic_org_all_found_no_false_flags(tmp_path):
    r = run(tmp_path)
    assert r["planted_found"] == r["planted_cases"] == len(synthetic_spec()["planted"])
    assert r["healthy_flagged"] == 0
    assert r["unplanned_findings"] == []
    assert (tmp_path / "README.md").read_text().startswith("# Synthetic org check")


def test_spec_placeholders_are_replaced(tmp_path):
    spec = {"accounts": {"t1": "real-user"},
            "planted": [{"id": "1", "type": "DORMANT_ADMIN", "identity": "t1", "resource": "o/r"}],
            "healthy": [{"id": "H", "identity": None, "resource": "o/r"}]}
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec))
    loaded = load_spec(path)
    assert loaded["planted"][0]["identity_name"] == "real-user"
    assert loaded["healthy"][0]["identity_name"] is None


def test_lab_spec_is_valid():
    spec = load_spec("eval/test_org/spec.json")
    types = {c["type"] for c in spec["planted"]}
    assert len(types) == 10       # every type except BASE_PERMISSION_TOO_HIGH (its own spec)
    assert all(c["resource"].startswith("accessguide-lab") for c in spec["planted"] + spec["healthy"])
