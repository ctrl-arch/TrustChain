"""
TrustChain - Pydantic Models
All data structures for the dependency risk intelligence platform.
"""

from pydantic import BaseModel, field_validator
from typing import List, Optional, Dict, Any


class ContextConfig(BaseModel):
    exposure: str = "Internal"
    data_sensitivity: List[str] = []
    app_types: List[str] = []
    environment: str = "Development"


class ScanRequest(BaseModel):
    url: str
    token: Optional[str] = None
    context: Optional[ContextConfig] = None


class RepoMetadata(BaseModel):
    name: str
    owner: str
    full_name: str
    url: str
    description: str = ""
    environment: str = ""
    ecosystems: List[str] = []


class VulnReference(BaseModel):
    type: str
    url: str


class CWEEntry(BaseModel):
    id: str
    name: Optional[str] = None


class CVSSMetrics(BaseModel):
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    scope: Optional[str] = None
    confidentiality: Optional[str] = None
    integrity: Optional[str] = None
    availability: Optional[str] = None


class Vulnerability(BaseModel):
    id: str
    cves: List[str] = []
    aliases: List[str] = []
    summary: Optional[str] = None
    details: Optional[str] = None
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_metrics: Optional[CVSSMetrics] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_kev: bool = False
    has_exploit: bool = False
    cwes: List[CWEEntry] = []
    fixed_in: Optional[str] = None
    affected_versions: Optional[str] = None
    references: List[VulnReference] = []
    published: Optional[str] = None
    modified: Optional[str] = None


class EcosystemSignals(BaseModel):
    stars: Optional[int] = None
    forks: Optional[int] = None
    contributors: Optional[int] = None
    commit_frequency: Optional[int] = None
    open_issues: Optional[int] = None
    open_prs: Optional[int] = None
    last_commit: Optional[str] = None
    last_release_days_ago: Optional[int] = None
    maintainer_count: Optional[int] = None
    total_releases: Optional[int] = None
    license: Optional[str] = None
    has_readme: bool = False
    has_contributing: bool = False
    is_dormant: bool = False
    single_maintainer: bool = False
    low_adoption: bool = False
    release_anomaly: bool = False
    details: List[str] = []
    # Sub-scores for risk calculation (0-100)
    maintainer_activity_score: float = 0
    contributor_distribution_score: float = 0
    version_hygiene_score: float = 0
    release_cadence_score: float = 0

    @field_validator("license", mode="before")
    @classmethod
    def normalize_license(cls, value):
        if value is None:
            return None
        if isinstance(value, str):
            return value or None
        if isinstance(value, dict):
            for key in ("type", "name", "url"):
                item = value.get(key)
                if isinstance(item, str) and item.strip():
                    return item.strip()
            return "Unknown"
        if isinstance(value, list):
            parts = []
            for item in value:
                normalized = cls.normalize_license(item)
                if normalized and normalized not in parts:
                    parts.append(normalized)
            return ", ".join(parts) if parts else None
        return str(value)


class RiskFactor(BaseModel):
    name: str
    key: str = ""
    raw_score: float
    weighted_score: float
    weight: float
    description: str


class BlastRadius(BaseModel):
    reach: int = 0
    reach_score: float = 0
    centrality: float = 0
    centrality_score: float = 0
    depth_factor: float = 0
    depth_score: float = 0
    score: float = 0
    level: str = "Low"
    explanation: str = ""
    interpretation: str = ""


class ReachabilityInfo(BaseModel):
    reachable: Optional[bool] = None
    status: str = "unknown"
    display_label: str = "Unknown"
    tooltip: str = "Usage could not be determined from static analysis."
    usage: List[Dict[str, Any]] = []
    reason: str = ""


class ProvenanceInfo(BaseModel):
    is_direct: bool = True
    introduced_by: List[str] = []
    dependency_paths: List[List[str]] = []
    manifest_file: str = ""
    manifest_line: Optional[int] = None
    depth: int = 0


class ContextResult(BaseModel):
    value: float = 1.0
    exposure: float = 1.0
    data_sensitivity: float = 1.0
    app_type: float = 1.0
    environment: float = 1.0
    exposure_label: str = "Internal"
    data_sensitivity_labels: List[str] = []
    app_type_labels: List[str] = []
    environment_label: str = "Development"
    explanation: str = ""


class RiskExplanation(BaseModel):
    technical_risk: float = 0
    ecosystem_modifier: float = 1.0
    context_multiplier: float = 1.0
    vulnerability_risk: float = 0
    ecosystem_risk: float = 0
    dependency_risk: float = 0
    priority_score: float = 0
    effective_priority: float = 0
    priority_cap: float = 100
    priority_reason: str = ""
    blast_radius_score: float = 0
    factors: List[RiskFactor] = []
    narrative: str = ""
    sections: Dict[str, Any] = {}


class Dependency(BaseModel):
    id: Optional[str] = None
    name: str
    version: str
    type: str = "dependency"
    ecosystem: str = "PyPI"
    depth: int = 0
    introduced_by: Optional[str] = None
    parents: List[str] = []
    manifest: str = ""
    version_spec: str = ""
    risk_score: float = 0
    risk_level: str = "Low"
    priority_score: float = 0
    effective_priority: float = 0
    priority_cap: float = 100
    priority_reason: str = ""
    cve_count: int = 0
    cves: List[str] = []
    cvss_score: float = 0
    epss_score: float = 0
    kev_flag: bool = False
    severity_breakdown: Dict[str, int] = {}
    vulnerabilities: List[Vulnerability] = []
    ecosystem_signals: Optional[EcosystemSignals] = None
    blast_radius: Optional[BlastRadius] = None
    risk_explanation: Optional[RiskExplanation] = None
    reachability: Optional[ReachabilityInfo] = None
    provenance: Optional[ProvenanceInfo] = None
    recommended_version: Optional[str] = None
    upgrade_recommendation: Optional[Dict[str, Any]] = None
    version_warning: Optional[str] = None


class GraphNode(BaseModel):
    id: str
    label: str
    version: str
    depth: int = 0
    type: str = "dependency"
    risk_score: float = 0
    risk_level: str = "Low"
    priority_score: float = 0
    effective_priority: float = 0
    priority_cap: float = 100
    priority_reason: str = ""
    cve_count: int = 0
    vulnerability_count: int = 0
    blast_radius: float = 0
    is_root: bool = False


class GraphEdge(BaseModel):
    source: str
    target: str


class DependencyGraph(BaseModel):
    nodes: List[GraphNode] = []
    edges: List[GraphEdge] = []


class ScanResult(BaseModel):
    repo_metadata: RepoMetadata
    repository_risk_score: float = 0
    repository_risk_level: str = "Low"
    risk_summary: str = ""
    repository_explanation: Dict[str, Any] = {}
    scan_timestamp: str = ""
    dependencies: List[Dependency] = []
    dependency_graph: Optional[DependencyGraph] = None
    context: Optional[ContextResult] = None
    total_dependencies: int = 0
    vulnerable_dependencies: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
