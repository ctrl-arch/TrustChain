import json
import logging
import os
from fastapi.testclient import TestClient

from main import app
from risk_engine import WEIGHTS, RiskEngine
from vuln_client import VulnClient


logging.getLogger("trustchain").setLevel(logging.WARNING)

client = TestClient(app)


def _assert(condition, message):
    if not condition:
        raise AssertionError(message)


def _factor(factors, key):
    return next((f for f in factors if f.get("key") == key), None)


def run():
    repo = os.environ.get("TRUSTCHAIN_VALIDATE_REPO", "https://github.com/psf/requests")
    context = {
        "exposure": "Internet Facing",
        "data_sensitivity": ["Credentials"],
        "app_types": ["Identity and Authentication"],
        "environment": "Production",
    }

    print(f"Starting validation scan for {repo}")
    resp = client.post("/api/scan", json={"url": repo, "context": context})
    if resp.status_code != 200:
        raise RuntimeError(f"Scan failed: {resp.status_code} {resp.text}")

    results = resp.json()
    deps = results["dependencies"]
    graph = results["dependency_graph"]
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])

    print(f"Scan complete: {len(deps)} dependencies, {len(nodes)} graph nodes, {len(edges)} graph edges")

    _assert(deps, "scan produced no dependencies")
    _assert(results.get("context", {}).get("value") == 1.5, "context multiplier was not applied")
    _assert(results.get("context", {}).get("environment_label") == "Production", "environment context missing")
    _assert(results.get("repository_explanation"), "repository score explanation missing")
    repo_explanation = results.get("repository_explanation") or {}
    _assert("top_priority_dependencies" in repo_explanation, "repository explanation missing top priority dependencies")
    dev_context = RiskEngine.compute_context("Internal", [], [], "Development")
    prod_context = RiskEngine.compute_context("Internet Facing", ["Credentials"], ["Identity and Authentication"], "Production")
    _assert(dev_context["value"] < prod_context["value"], "context inputs do not affect multiplier")
    _assert(abs(sum(WEIGHTS.values()) - 1.0) < 0.0001, "risk weights do not sum to 1.0")

    dep_names = {dep["name"] for dep in deps}
    node_ids = {node["id"] for node in nodes}
    _assert("root" in node_ids, "graph is missing the root node")
    _assert(dep_names.issubset(node_ids), "graph is missing dependency nodes")
    _assert(len(dep_names) == len(deps), "dependency list contains duplicate names")

    for dep in deps:
        expl = dep.get("risk_explanation") or {}
        factors = expl.get("factors") or []
        sections = expl.get("sections") or {}
        _assert(len(factors) == 6, f"{dep['name']} missing risk factors")
        _assert(sections, f"{dep['name']} missing structured explanation")
        for section_name in ("severity", "usage", "dependency_context", "graph_impact", "context", "final_interpretation"):
            _assert(section_name in sections, f"{dep['name']} missing explanation section {section_name}")
        _assert("reachability" not in sections, f"{dep['name']} exposes old reachability explanation section")
        _assert(dep.get("type") == "dependency", f"{dep['name']} has dependency type classification leakage")

        _assert(dep.get("cve_count", 0) == len(dep.get("cves") or []), f"{dep['name']} cve_count does not match cves[]")
        sev_total = sum((dep.get("severity_breakdown") or {}).values())
        _assert(sev_total == len(dep.get("vulnerabilities") or []), f"{dep['name']} severity breakdown mismatch")

        expected_technical = round(sum(f.get("weighted_score", 0) for f in factors), 1)
        _assert(
            abs(expected_technical - expl.get("technical_risk", 0)) <= 0.2,
            f"{dep['name']} technical risk does not match weighted factors",
        )

        expected_final = round(
            min(100.0, expl.get("technical_risk", 0) * expl.get("ecosystem_modifier", 1.0) * expl.get("context_multiplier", 1.0)),
            1,
        )
        _assert(
            abs(expected_final - dep.get("risk_score", 0)) <= 0.2,
            f"{dep['name']} final risk formula mismatch",
        )
        priority = dep.get("priority_score", dep.get("effective_priority", dep.get("risk_score", 0)))
        _assert(priority <= dep.get("risk_score", 0) + 0.01, f"{dep['name']} effective priority exceeds intrinsic risk")
        _assert(abs(priority - expl.get("priority_score", priority)) <= 0.01, f"{dep['name']} detail priority mismatch")
        final_section = sections.get("final_interpretation", {})
        _assert(
            abs(priority - final_section.get("effective_priority", priority)) <= 0.01,
            f"{dep['name']} explanation priority mismatch",
        )

        reach = dep.get("reachability")
        _assert(reach is not None, f"{dep['name']} missing reachability")
        _assert(reach.get("status") in {"runtime_used", "test_only", "unused", "unknown"}, f"{dep['name']} bad reachability status")
        _assert(reach.get("display_label") in {"Used in Application", "Used in Tests", "Not Used", "Unknown"}, f"{dep['name']} missing usage display label")
        _assert(reach.get("tooltip"), f"{dep['name']} missing usage tooltip")
        priority_caps = {"runtime_used": 100, "test_only": 55, "unused": 30, "unknown": 60}
        _assert(
            priority <= priority_caps[reach.get("status")] + 0.01,
            f"{dep['name']} priority cap mismatch for usage {reach.get('status')}",
        )

        prov = dep.get("provenance")
        _assert(prov is not None, f"{dep['name']} missing provenance")
        paths = prov.get("dependency_paths") or []
        _assert(paths, f"{dep['name']} has no dependency paths")
        for path in paths:
            _assert(path[0] == "root", f"{dep['name']} path does not start at root: {path}")
            _assert(path[-1] == dep["name"], f"{dep['name']} path does not end at dependency: {path}")
            for parent, child in zip(path, path[1:]):
                _assert({"source": parent, "target": child} in edges, f"graph missing edge {parent}->{child}")

        for key, weight in WEIGHTS.items():
            f = _factor(factors, key)
            _assert(f is not None, f"{dep['name']} missing {key} factor")
            _assert(abs(f.get("weight", 0) - weight) <= 0.001, f"{dep['name']} {key} weight mismatch")

        node = next((n for n in nodes if n.get("id") == dep["name"]), None)
        _assert(node is not None, f"{dep['name']} missing from graph")
        _assert(node.get("type") == "dependency", f"{dep['name']} graph node has dependency type classification leakage")
        _assert(abs(node.get("risk_score", 0) - dep.get("risk_score", 0)) <= 0.01, f"{dep['name']} graph/table risk mismatch")
        _assert(abs(node.get("priority_score", 0) - priority) <= 0.01, f"{dep['name']} graph/table priority mismatch")
        _assert(node.get("cve_count", 0) == dep.get("cve_count", 0), f"{dep['name']} graph/table CVE mismatch")
        vuln_sort_keys = [
            (1 if v.get("is_kev") else 0, v.get("epss_score") or 0, v.get("cvss_score") or 0)
            for v in dep.get("vulnerabilities") or []
        ]
        _assert(vuln_sort_keys == sorted(vuln_sort_keys, reverse=True), f"{dep['name']} vulnerabilities are not priority sorted")

        if not dep.get("vulnerabilities"):
            note = sections.get("severity", {}).get("text", "")
            _assert(
                "Risk is driven by reachability, graph impact, and context, not known vulnerabilities." in note,
                f"{dep['name']} missing no-vulnerability explanation",
            )
        if dep.get("version_spec") == "*":
            _assert(
                dep.get("version_warning") == "Unpinned version \u2014 may introduce unstable or vulnerable updates",
                f"{dep['name']} has incorrect unpinned version warning",
            )

    csv_resp = client.get("/api/export/csv")
    _assert(csv_resp.status_code == 200, "CSV export failed")
    csv_header = csv_resp.text.splitlines()[0]
    _assert("Type" not in csv_header, "CSV export still exposes Type column")
    _assert("Usage" in csv_header, "CSV export is missing Usage column")
    _assert("Effective Priority" in csv_header, "CSV export is missing Effective Priority column")

    top_by_priority = [d["name"] for d in sorted(deps, key=lambda d: d.get("priority_score", 0), reverse=True)[:3]]
    explained_top = [d.get("name") for d in repo_explanation.get("top_priority_dependencies", [])]
    _assert(explained_top == top_by_priority, "repository explanation top dependencies do not match table/chart priority sort")

    vulnerable = [dep for dep in deps if dep.get("cve_count", 0) > 0]
    print(f"Vulnerability ingestion in scan: {sum(dep.get('cve_count', 0) for dep in deps)} CVEs across {len(vulnerable)} packages")
    _assert(vulnerable, "real repository scan produced no CVEs")

    urllib3 = next((dep for dep in deps if dep.get("name") == "urllib3"), None)
    if urllib3:
        _assert(urllib3.get("cve_count", 0) > 0, "urllib3 did not return CVEs in repository scan")
        _assert(urllib3.get("cvss_score", 0) > 0, "urllib3 missing dependency-level CVSS")
        _assert(urllib3.get("epss_score", 0) > 0, "urllib3 missing dependency-level EPSS")
        _assert(urllib3.get("upgrade_recommendation"), "urllib3 missing upgrade recommendation")

    print("Running direct vulnerability smoke checks for urllib3@1.21.1 and cryptography@3.1")
    vc = VulnClient()
    for package, version in (("urllib3", "1.21.1"), ("cryptography", "3.1")):
        vulns = vc.query(package, version, "PyPI")
        cves = sorted({c for v in vulns for c in (v.get("cves") or [])})
        _assert(isinstance(vulns, list), f"{package} vulnerability client did not return a list")
        _assert(vulns, f"{package}@{version} vulnerability smoke check returned no vulnerabilities")
        _assert(cves, f"{package}@{version} returned no CVE IDs")
        _assert(any(v.get("cvss_score") or v.get("severity") for v in vulns), f"{package} enrichment missing severity data")
        _assert(any(v.get("epss_score") is not None for v in vulns), f"{package} EPSS enrichment missing")

    _assert(vc._check_kev("CVE-2023-3519") is True, "KEV catalog mapping failed for known KEV CVE")

    print("Running direct vulnerability smoke check for django@1.2")
    vulns = vc.query("django", "1.2", "PyPI")
    _assert(isinstance(vulns, list), "vulnerability client did not return a list")
    _assert(vulns, "vulnerability smoke check returned no known django@1.2 vulnerabilities")
    _assert(any(v.get("cvss_score") or v.get("severity") for v in vulns), "vulnerability enrichment missing severity data")

    target = max(deps, key=lambda d: d.get("priority_score", 0))
    print("\nTop dependency snapshot:")
    print(json.dumps({
        "name": target["name"],
        "risk_score": target["risk_score"],
        "priority_score": target["priority_score"],
        "risk_level": target["risk_level"],
        "reachability": target["reachability"],
        "provenance": target["provenance"],
        "risk_explanation": target["risk_explanation"],
        "graph_node": next((n for n in nodes if n.get("id") == target["name"]), None),
    }, indent=2))

    print("\nSUCCESS: scan, provenance, reachability, risk, graph consistency, and vulnerability ingestion validated.")


if __name__ == "__main__":
    run()
