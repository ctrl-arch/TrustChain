from ecosystem_analyzer import normalize_license
from graph_builder import GraphBuilder
from models import EcosystemSignals
from risk_engine import RiskEngine


VULN = [{
    "id": "CVE-2099-0001",
    "cves": ["CVE-2099-0001"],
    "severity": "CRITICAL",
    "cvss_score": 10.0,
    "epss_score": 0.9,
    "is_kev": True,
    "has_exploit": True,
    "fixed_in": "9.9.9",
}]


def _reach(status):
    labels = {
        "runtime_used": "Used in Application",
        "test_only": "Used in Tests",
        "unused": "Not Used",
        "unknown": "Unknown",
    }
    return {
        "status": status,
        "display_label": labels[status],
        "tooltip": labels[status],
        "usage": [{"file": "app.py", "line": 1}] if status != "unused" else [],
        "reason": labels[status],
    }


def _dep(name):
    return {
        "name": name,
        "version": "1.0.0",
        "ecosystem": "PyPI",
        "depth": 0,
        "parents": [],
        "introduced_by": None,
        "manifest": "requirements.txt",
    }


def test_license_object_and_list_do_not_fail_validation():
    assert normalize_license({"type": "MIT", "url": "https://example.test"}) == "MIT"
    assert normalize_license({"name": "Apache-2.0"}) == "Apache-2.0"
    assert normalize_license({"url": "https://license.example"}) == "https://license.example"
    assert normalize_license({"unexpected": True}) == "Unknown"
    assert normalize_license([{"type": "MIT"}, {"name": "BSD-3-Clause"}]) == "MIT, BSD-3-Clause"

    model = EcosystemSignals(license={"type": "MIT"})
    assert model.license == "MIT"
    model = EcosystemSignals(license=[{"type": "MIT"}, {"name": "BSD"}])
    assert model.license == "MIT, BSD"


def test_not_used_critical_dependency_is_capped_below_reachable_priority():
    engine = RiskEngine()
    runtime = engine.score_dependency(_dep("runtime"), VULN, {}, {}, reachability=_reach("runtime_used"))
    unused = engine.score_dependency(_dep("unused"), VULN, {}, {}, reachability=_reach("unused"))

    assert unused["score"] > unused["priority"]
    assert unused["priority"] == 30
    assert runtime["priority"] > unused["priority"]
    assert "Not Used" in unused["explanation"]["sections"]["final_interpretation"]["text"]


def test_test_only_dependency_has_lower_priority_than_runtime_dependency():
    engine = RiskEngine()
    runtime = engine.score_dependency(_dep("runtime"), VULN, {}, {}, reachability=_reach("runtime_used"))
    test_only = engine.score_dependency(_dep("test-only"), VULN, {}, {}, reachability=_reach("test_only"))

    assert test_only["priority"] == 55
    assert runtime["priority"] > test_only["priority"]
    assert "test code" in test_only["explanation"]["sections"]["final_interpretation"]["text"]


def test_table_detail_and_graph_priority_values_match_backend_result():
    engine = RiskEngine()
    graph_builder = GraphBuilder()
    dep = _dep("runtime")
    graph_data = graph_builder.build([dep], root_label="root")
    result = engine.score_dependency(dep, VULN, {}, graph_data["blast_radii"]["runtime"], reachability=_reach("runtime_used"))

    graph_builder.update_node_risk(
        graph_data,
        "runtime",
        result["score"],
        result["level"],
        1,
        1,
        priority_score=result["priority"],
        priority_cap=result["priority_cap"],
        priority_reason=result["priority_reason"],
    )
    table_priority = result["priority"]
    detail_priority = result["explanation"]["priority_score"]
    graph_priority = next(n for n in graph_data["nodes"] if n["id"] == "runtime")["priority_score"]

    assert table_priority == detail_priority == graph_priority


def test_repository_explanation_mentions_same_top_dependencies_as_priority_sort():
    engine = RiskEngine()
    deps = [
        {"name": "alpha", "priority_score": 90, "risk_score": 90, "risk_level": "Critical", "depth": 0, "reachability": _reach("runtime_used"), "vulnerabilities": VULN},
        {"name": "beta", "priority_score": 70, "risk_score": 95, "risk_level": "Critical", "depth": 0, "reachability": _reach("runtime_used"), "vulnerabilities": VULN},
        {"name": "gamma", "priority_score": 30, "risk_score": 99, "risk_level": "Critical", "depth": 0, "reachability": _reach("unused"), "vulnerabilities": VULN},
    ]
    agg = engine.aggregate_repo_score(deps, context={"value": 1.0, "environment_label": "Development", "exposure_label": "Internal"})
    top_names = [d["name"] for d in sorted(deps, key=lambda item: item["priority_score"], reverse=True)[:3]]
    explained_names = [d["name"] for d in agg["explanation"]["top_priority_dependencies"]]

    assert explained_names == top_names
    assert all(name in agg["explanation"]["summary"] for name in ["alpha", "beta"])


def test_repository_explanation_moderates_internal_staging_context():
    engine = RiskEngine()
    deps = [
        {"name": "alpha", "priority_score": 40, "risk_score": 40, "risk_level": "Medium", "depth": 0, "reachability": _reach("runtime_used"), "vulnerabilities": VULN},
    ]
    agg = engine.aggregate_repo_score(
        deps,
        context={
            "value": 1.2,
            "environment_label": "Staging",
            "exposure_label": "Internal",
            "data_sensitivity_labels": [],
            "app_type_labels": [],
        },
    )

    effect = agg["explanation"]["context_effect"]
    assert "moderated risk" in effect
    assert "reduced amplification" in effect
