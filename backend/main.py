"""
TrustChain - FastAPI Application
Main entry point for the backend API server.
Orchestrates: Context -> Repo Config -> Scan -> Results
"""

import os
import io
import csv
import json
import datetime
import logging
import tempfile
import uvicorn
from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from packaging.version import InvalidVersion, parse as parse_version

from models import (
    ScanRequest, ContextConfig, ScanResult, RepoMetadata, Dependency,
    Vulnerability, VulnReference, CWEEntry, CVSSMetrics,
    EcosystemSignals, BlastRadius, RiskExplanation, RiskFactor,
    DependencyGraph, GraphNode, GraphEdge,
    ReachabilityInfo, ProvenanceInfo, ContextResult,
)
from scanner import RepoScanner
from vuln_client import VulnClient
from ecosystem_analyzer import EcosystemAnalyzer
from graph_builder import GraphBuilder
from risk_engine import RiskEngine
from reachability_engine import ReachabilityEngine
from provenance_engine import ProvenanceEngine

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s"
)
logger = logging.getLogger("trustchain.api")

app = FastAPI(
    title="TrustChain API",
    version="3.0",
    description="Dependency Risk Intelligence Platform"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# State
last_scan_result = None
scan_in_progress = False
scan_progress = {"status": "idle", "step": "", "progress": 0}


def _map_ecosystem(eco):
    """Map ecosystem string to OSV format."""
    mapping = {"PyPI": "PyPI", "npm": "npm", "Maven": "Maven"}
    return mapping.get(eco, eco)


def _collect_cves(vulns):
    cves = []
    for vuln in vulns or []:
        for cve in vuln.get("cves") or []:
            if cve not in cves:
                cves.append(cve)
        vid = vuln.get("id", "")
        if vid.startswith("CVE-") and vid not in cves:
            cves.append(vid)
    return sorted(cves)


def _severity_breakdown(vulns):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for vuln in vulns or []:
        sev = (vuln.get("severity") or "UNKNOWN").upper()
        if sev == "MODERATE":
            sev = "MEDIUM"
        if sev not in counts:
            sev = "UNKNOWN"
        counts[sev] += 1
    return counts


def _fixed_versions(vulns):
    fixed = []
    for vuln in vulns or []:
        version = vuln.get("fixed_in")
        if version and version not in fixed:
            fixed.append(version)
    return sorted(fixed, key=_version_sort_key)


def _highest_risk_vuln(vulns):
    return max(
        vulns or [],
        key=lambda v: (
            1 if v.get("is_kev") else 0,
            v.get("epss_score") or 0,
            v.get("cvss_score") or 0,
        ),
        default=None,
    )


def _sort_vulnerabilities(vulns):
    return sorted(
        vulns or [],
        key=lambda v: (
            1 if v.get("is_kev") else 0,
            v.get("epss_score") or 0,
            v.get("cvss_score") or 0,
        ),
        reverse=True,
    )


def _version_sort_key(version):
    try:
        return (0, parse_version(str(version)))
    except InvalidVersion:
        return (1, str(version))


def _preferred_fixed_version(current_version, fixed_versions):
    if not fixed_versions:
        return None
    try:
        current = parse_version(str(current_version))
        for fixed in fixed_versions:
            try:
                if parse_version(str(fixed)) > current:
                    return fixed
            except InvalidVersion:
                continue
    except InvalidVersion:
        pass
    return fixed_versions[0]


def _build_upgrade_recommendation(dep, vulns):
    fixed = _fixed_versions(vulns)
    if not vulns:
        return None
    highest_risk = _highest_risk_vuln(vulns)
    highest_risk_fix = highest_risk.get("fixed_in") if highest_risk else None
    recommended_all = None
    all_fix_versions_known = bool(fixed) and all(v.get("fixed_in") for v in vulns)
    if all_fix_versions_known:
        recommended_all = fixed[-1]
    fallback = "latest supported stable version"
    recommended = recommended_all or fallback
    return {
        "current_version": dep.get("version", "unknown"),
        "minimum_fix_version": highest_risk_fix,
        "highest_risk_cve": (highest_risk.get("id") if highest_risk else None),
        "recommended_version": recommended,
        "fixed_version": recommended,
        "fixed_versions": fixed,
        "fixes_all_known": bool(recommended_all),
        "text": (
            f"Upgrade {dep.get('name')} from {dep.get('version', 'unknown')} to {recommended}."
            if recommended_all
            else f"Upgrade {dep.get('name')} from {dep.get('version', 'unknown')} to the latest supported stable version."
        ),
    }


@app.post("/api/scan")
async def scan_repo(request: ScanRequest):
    global last_scan_result, scan_in_progress, scan_progress

    if scan_in_progress:
        raise HTTPException(status_code=409, detail="A scan is already in progress.")

    if not request.url.startswith("https://github.com/"):
        raise HTTPException(status_code=400, detail="Only GitHub URLs are supported.")

    scan_in_progress = True
    scan_progress = {"status": "running", "step": "Cloning repository...", "progress": 5}

    scanner = RepoScanner()
    vuln_client = VulnClient()
    eco_analyzer = EcosystemAnalyzer(github_token=request.token)
    graph_builder = GraphBuilder()
    risk_engine = RiskEngine()
    reachability_engine = ReachabilityEngine()
    provenance_engine = ProvenanceEngine()

    # Compute context from request
    context = None
    if request.context:
        context = RiskEngine.compute_context(
            request.context.exposure,
            request.context.data_sensitivity,
            request.context.app_types,
            request.context.environment,
        )
    else:
        context = {"value": 1.0, "exposure": 1.0, "data_sensitivity": 1.0,
                   "app_type": 1.0, "environment": 1.0,
                   "exposure_label": "Internal",
                   "data_sensitivity_labels": [], "app_type_labels": [],
                   "environment_label": "Development",
                   "explanation": "Default context multiplier is 1.00x."}

    try:
        # Step 1: Scan repository (keep clone dir alive for reachability)
        scan_progress = {"status": "running", "step": "Parsing dependencies...", "progress": 15}
        work_dir = tempfile.mkdtemp(prefix="trustchain_scan_")
        clone_target = os.path.join(work_dir, "repo")

        scanner._clone(request.url, clone_target, pat=request.token)
        metadata = scanner._build_metadata(clone_target, request.url)

        direct_deps = []
        py_deps = scanner._parse_python(clone_target)
        direct_deps.extend(py_deps)
        npm_deps = scanner._parse_npm(clone_target)
        direct_deps.extend(npm_deps)
        java_deps = scanner._parse_java(clone_target)
        direct_deps.extend(java_deps)

        ecosystems = list(set(d["ecosystem"] for d in direct_deps))
        metadata["ecosystems"] = ecosystems

        raw_deps = scanner._resolve_transitives(direct_deps)
        logger.info("Found %d dependencies in %s", len(raw_deps), metadata["name"])

        # Step 2: Build dependency graph
        scan_progress = {"status": "running", "step": "Building dependency graph...", "progress": 25}
        graph_data = graph_builder.build(raw_deps, root_label=metadata["name"])

        # Step 3: Compute reachability
        scan_progress = {"status": "running", "step": "Analyzing code reachability...", "progress": 30}
        reach_map = {}
        try:
            reach_map = reachability_engine.analyze(clone_target, raw_deps)
        except Exception as e:
            logger.warning("Reachability analysis failed: %s", e)

        # Step 4: Compute provenance
        scan_progress = {"status": "running", "step": "Computing dependency provenance...", "progress": 33}
        prov_map = {}
        try:
            prov_map = provenance_engine.compute(raw_deps, clone_target)
        except Exception as e:
            logger.warning("Provenance computation failed: %s", e)

        # Step 5: Query vulnerabilities
        scan_progress = {"status": "running", "step": "Querying vulnerability databases...", "progress": 35}
        vuln_map = {}
        total = len(raw_deps)
        for i, dep in enumerate(raw_deps):
            key = f"{dep.get('ecosystem')}:{dep['name']}@{dep['version']}"
            if key not in vuln_map:
                eco = _map_ecosystem(dep["ecosystem"])
                vulns = vuln_client.query(dep["name"], dep["version"], eco)
                vuln_map[key] = vulns
            pct = 35 + int((i / max(total, 1)) * 25)
            scan_progress = {"status": "running", "step": f"Querying vulnerabilities ({i+1}/{total})...", "progress": pct}

        # Step 6: Analyze ecosystem signals
        scan_progress = {"status": "running", "step": "Analyzing ecosystem signals...", "progress": 65}
        eco_map = {}
        for dep in raw_deps:
            if dep["name"] not in eco_map:
                eco_map[dep["name"]] = eco_analyzer.analyze(dep["name"], dep["ecosystem"])

        # Step 7: Compute risk scores with new model
        scan_progress = {"status": "running", "step": "Computing risk scores...", "progress": 80}
        enriched_deps = []
        for dep in raw_deps:
            key = f"{dep.get('ecosystem')}:{dep['name']}@{dep['version']}"
            vulns = _sort_vulnerabilities(vuln_map.get(key, []))
            eco_sig = eco_map.get(dep["name"], {})
            blast = graph_data["blast_radii"].get(dep["name"], {})
            reach = reach_map.get(dep["name"])
            prov = prov_map.get(dep["name"])
            cves = _collect_cves(vulns)
            cve_count = len(cves)
            severity_counts = _severity_breakdown(vulns)
            max_cvss = round(max((v.get("cvss_score") or 0 for v in vulns), default=0), 1)
            max_epss = round(max((v.get("epss_score") or 0 for v in vulns), default=0), 4)
            kev_flag = any(v.get("is_kev", False) for v in vulns)
            upgrade_recommendation = _build_upgrade_recommendation(dep, vulns)
            version_warning = None
            if dep.get("version_spec") == "*":
                version_warning = "Unpinned version \u2014 may introduce unstable or vulnerable updates"

            risk_result = risk_engine.score_dependency(
                dep, vulns, eco_sig, blast,
                reachability=reach,
                context=context,
                provenance=prov,
            )

            # Update graph node
            graph_builder.update_node_risk(
                graph_data, dep["name"],
                risk_result["score"], risk_result["level"],
                cve_count,
                len(vulns),
                priority_score=risk_result["priority"],
                priority_cap=risk_result.get("priority_cap", 100),
                priority_reason=risk_result.get("priority_reason", ""),
            )

            # Build vulnerability models
            vuln_models = []
            for v in vulns:
                cvss_m = None
                if v.get("cvss_metrics"):
                    cvss_m = CVSSMetrics(**v["cvss_metrics"])
                vuln_models.append(Vulnerability(
                    id=v.get("id", ""),
                    cves=v.get("cves", []),
                    aliases=v.get("aliases", []),
                    summary=v.get("summary", ""),
                    details=v.get("details", ""),
                    severity=v.get("severity", "UNKNOWN"),
                    cvss_score=v.get("cvss_score"),
                    cvss_vector=v.get("cvss_vector"),
                    cvss_metrics=cvss_m,
                    epss_score=v.get("epss_score"),
                    epss_percentile=v.get("epss_percentile"),
                    is_kev=v.get("is_kev", False),
                    has_exploit=v.get("has_exploit", False),
                    cwes=[CWEEntry(**c) for c in v.get("cwes", [])],
                    fixed_in=v.get("fixed_in"),
                    affected_versions=v.get("affected_versions"),
                    references=[VulnReference(**r) for r in v.get("references", [])],
                    published=v.get("published"),
                    modified=v.get("modified"),
                ))

            # Build ecosystem signals model
            eco_model = EcosystemSignals(**eco_sig) if eco_sig else None

            # Build blast radius model
            blast_model = BlastRadius(**blast) if blast else None

            # Build risk explanation model
            expl = risk_result.get("explanation", {})
            risk_factors = [RiskFactor(**f) for f in expl.get("factors", [])]
            explanation_model = RiskExplanation(
                technical_risk=expl.get("technical_risk", 0),
                ecosystem_modifier=expl.get("ecosystem_modifier", 1.0),
                context_multiplier=expl.get("context_multiplier", 1.0),
                vulnerability_risk=expl.get("vulnerability_risk", 0),
                ecosystem_risk=expl.get("ecosystem_risk", 0),
                dependency_risk=expl.get("dependency_risk", 0),
                priority_score=expl.get("priority_score", 0),
                effective_priority=expl.get("effective_priority", expl.get("priority_score", 0)),
                priority_cap=expl.get("priority_cap", 100),
                priority_reason=expl.get("priority_reason", ""),
                blast_radius_score=expl.get("blast_radius_score", 0),
                factors=risk_factors,
                narrative=expl.get("narrative", ""),
                sections=expl.get("sections", {}),
            )

            # Build reachability model
            reach_model = None
            if reach:
                reach_model = ReachabilityInfo(
                    reachable=reach.get("reachable"),
                    status=reach.get("status", "unknown"),
                    display_label=reach.get("display_label", "Unknown"),
                    tooltip=reach.get("tooltip", "Usage could not be determined from static analysis."),
                    usage=reach.get("usage", []),
                    reason=reach.get("reason", ""),
                )

            # Build provenance model
            prov_model = None
            if prov:
                prov_model = ProvenanceInfo(
                    is_direct=prov.get("is_direct", True),
                    introduced_by=prov.get("introduced_by", []),
                    dependency_paths=prov.get("dependency_paths", []),
                    manifest_file=prov.get("manifest_file", ""),
                    manifest_line=prov.get("manifest_line"),
                    depth=prov.get("depth", 0),
                )

            # Determine recommended version
            recommended = upgrade_recommendation.get("recommended_version") if upgrade_recommendation else None

            enriched_deps.append(Dependency(
                id=f"{dep.get('ecosystem', 'PyPI')}:{dep['name']}",
                name=dep["name"],
                version=dep["version"],
                type="dependency",
                ecosystem=dep.get("ecosystem", "PyPI"),
                depth=dep.get("depth", 0),
                introduced_by=dep.get("introduced_by"),
                parents=dep.get("parents", []),
                manifest=dep.get("manifest", ""),
                version_spec=dep.get("version_spec", ""),
                risk_score=risk_result["score"],
                risk_level=risk_result["level"],
                priority_score=risk_result["priority"],
                effective_priority=risk_result["priority"],
                priority_cap=risk_result.get("priority_cap", 100),
                priority_reason=risk_result.get("priority_reason", ""),
                cve_count=cve_count,
                cves=cves,
                cvss_score=max_cvss,
                epss_score=max_epss,
                kev_flag=kev_flag,
                severity_breakdown=severity_counts,
                vulnerabilities=vuln_models,
                ecosystem_signals=eco_model,
                blast_radius=blast_model,
                risk_explanation=explanation_model,
                reachability=reach_model,
                provenance=prov_model,
                recommended_version=recommended,
                upgrade_recommendation=upgrade_recommendation,
                version_warning=version_warning,
            ))

        # Step 8: Aggregate
        scan_progress = {"status": "running", "step": "Finalizing results...", "progress": 95}
        enriched_dicts = [d.model_dump() for d in enriched_deps]
        repo_agg = risk_engine.aggregate_repo_score(enriched_dicts, context=context)

        # Build graph model
        graph_model = DependencyGraph(
            nodes=[GraphNode(**n) for n in graph_data["nodes"]],
            edges=[GraphEdge(**e) for e in graph_data["edges"]],
        )

        # Build context result model
        context_model = ContextResult(**context) if context else None

        last_scan_result = ScanResult(
            repo_metadata=RepoMetadata(**metadata),
            repository_risk_score=repo_agg["score"],
            repository_risk_level=repo_agg["level"],
            risk_summary=repo_agg["summary"],
            repository_explanation=repo_agg.get("explanation", {}),
            scan_timestamp=datetime.datetime.now().isoformat(),
            dependencies=enriched_deps,
            dependency_graph=graph_model,
            context=context_model,
            total_dependencies=len(enriched_deps),
            vulnerable_dependencies=sum(1 for d in enriched_deps if d.vulnerabilities),
            critical_count=repo_agg["critical_count"],
            high_count=repo_agg["high_count"],
            medium_count=repo_agg["medium_count"],
            low_count=repo_agg["low_count"],
        )

        scan_progress = {"status": "done", "step": "Scan complete", "progress": 100}
        scan_in_progress = False

        # Cleanup clone directory
        _cleanup_dir(work_dir)

        return last_scan_result

    except Exception as e:
        import traceback
        logger.error("Scan failed: %s\n%s", e, traceback.format_exc())
        scan_in_progress = False
        scan_progress = {"status": "error", "step": str(e), "progress": 0}
        # Cleanup on error too
        try:
            _cleanup_dir(work_dir)
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=str(e))


def _cleanup_dir(path):
    """Force-remove a directory tree."""
    import shutil
    if os.path.exists(path):
        try:
            def _force_remove(func, fpath, excinfo):
                os.chmod(fpath, 0o777)
                func(fpath)
            shutil.rmtree(path, onerror=_force_remove)
        except Exception:
            pass


@app.get("/api/progress")
async def get_progress():
    return scan_progress


@app.get("/api/results")
async def get_results():
    if last_scan_result is None:
        raise HTTPException(status_code=404, detail="No scan results available.")
    return last_scan_result


@app.get("/api/dependency/{name:path}")
async def get_dependency(name: str):
    if last_scan_result is None:
        raise HTTPException(status_code=404, detail="No scan results available.")
    for dep in last_scan_result.dependencies:
        if dep.name == name or dep.id == name:
            return dep
    raise HTTPException(status_code=404, detail=f"Dependency '{name}' not found.")


@app.get("/api/graph")
async def get_graph():
    if last_scan_result is None or last_scan_result.dependency_graph is None:
        raise HTTPException(status_code=404, detail="No graph data available.")
    return last_scan_result.dependency_graph


@app.get("/api/export/json")
async def export_json():
    if last_scan_result is None:
        raise HTTPException(status_code=404, detail="No scan results available.")
    return last_scan_result


@app.get("/api/export/csv")
async def export_csv():
    if last_scan_result is None:
        raise HTTPException(status_code=404, detail="No scan results available.")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Dependency", "Version", "Ecosystem", "Depth", "Introduced By",
        "Intrinsic Risk", "Risk Level", "Effective Priority", "CVE Count", "Blast Radius",
        "Usage", "Severity Breakdown", "Recommended Version"
    ])

    for dep in last_scan_result.dependencies:
        reach_status = dep.reachability.status if dep.reachability else "unknown"
        writer.writerow([
            dep.name, dep.version, dep.ecosystem, dep.depth,
            dep.introduced_by or "direct",
            dep.risk_score, dep.risk_level, dep.priority_score, dep.cve_count,
            dep.blast_radius.score if dep.blast_radius else 0,
            reach_status,
            json.dumps(dep.severity_breakdown),
            dep.recommended_version or "N/A",
        ])

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=trustchain_scan.csv"}
    )


@app.get("/api/health")
async def health_check():
    return {"status": "ok", "service": "TrustChain API", "version": "3.0"}


@app.post("/api/context")
async def compute_context(config: ContextConfig):
    return RiskEngine.compute_context(
        config.exposure,
        config.data_sensitivity,
        config.app_types,
        config.environment,
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
