"""
TrustChain - Risk Scoring Engine (v3)
Implements the new 6-factor risk model:

  Technical Risk =
    0.24*KEV +
    0.19*EPSS +
    0.19*Reachability +
    0.14*GraphImpact +
    0.14*ExploitMaturity +
    0.10*CVSS

  Ecosystem Modifier = 1 + (MaintainerHealth + SupplyIntegrity + SourceViability) / 30
  Context = min(1.5, Exposure * DataSensitivity * AppType)
  Final Risk = Technical Risk * Ecosystem Modifier * Context
"""

import logging

logger = logging.getLogger("trustchain.risk")

# New model weights (from spec: KEV=5, EPSS=4, Reach=4, Graph=3, Exploit=3, CVSS=2, total=21)
WEIGHTS = {
    "kev": 5 / 21,           # ~0.238
    "epss": 4 / 21,          # ~0.190
    "reachability": 4 / 21,  # ~0.190
    "graph_impact": 3 / 21,  # ~0.143
    "exploit_maturity": 3 / 21,  # ~0.143
    "cvss": 2 / 21,          # ~0.095
}


class RiskEngine:
    """Deterministic, explainable risk scoring engine using the 6-factor model."""

    def score_dependency(self, dep, vulns, eco_signals, blast_radius,
                         reachability=None, context=None):
        """
        Compute risk score for a single dependency using the new model.

        Args:
            dep: dependency dict
            vulns: list of vulnerability dicts
            eco_signals: ecosystem signals dict
            blast_radius: blast radius dict
            reachability: reachability dict {reachable, status, usage}
            context: context multiplier dict {value, exposure, data_sensitivity, app_type}

        Returns: dict with score, level, priority, and explanation.
        """
        # ---- Factor Scores (all normalized 0-1) ----

        # 1. KEV: 1 if any vuln is in KEV, else 0
        kev_score = self._compute_kev(vulns)

        # 2. EPSS: max EPSS probability (already 0-1)
        epss_score = self._compute_epss(vulns)

        # 3. Reachability: 1 if reachable, 0 if not, 0.5 if unknown
        reach_score = self._compute_reachability(reachability)

        # 4. Graph Impact: normalized from blast radius data
        graph_impact = self._compute_graph_impact(blast_radius)

        # 5. Exploit Maturity: mapped score (0-1)
        exploit_maturity = self._compute_exploit_maturity(vulns)

        # 6. CVSS: normalized 0-10 -> 0-1
        cvss_score = self._compute_cvss(vulns)

        # ---- Technical Risk (0-1) ----
        technical_risk = (
            WEIGHTS["kev"] * kev_score +
            WEIGHTS["epss"] * epss_score +
            WEIGHTS["reachability"] * reach_score +
            WEIGHTS["graph_impact"] * graph_impact +
            WEIGHTS["exploit_maturity"] * exploit_maturity +
            WEIGHTS["cvss"] * cvss_score
        )

        # ---- Ecosystem Modifier (1.0 - 1.5) ----
        eco_modifier = self._compute_ecosystem_modifier(eco_signals)

        # ---- Context Multiplier (1.0 - 1.5) ----
        context_value = 1.0
        if context and context.get("value"):
            context_value = min(1.5, context["value"])

        # ---- Final Risk (0-100) ----
        final_risk_raw = technical_risk * eco_modifier * context_value * 100
        final_risk = round(min(max(final_risk_raw, 0), 100), 1)

        level = self._score_to_level(final_risk)

        # Priority: same as final risk but allows seeing the un-clamped value
        priority = round(final_risk, 1)

        # ---- Build Explanation ----
        factors = self._build_factors(
            kev_score, epss_score, reach_score, graph_impact,
            exploit_maturity, cvss_score, vulns, reachability, blast_radius
        )

        narrative = self._build_narrative(
            dep, vulns, eco_signals, blast_radius, reachability,
            technical_risk, eco_modifier, context_value, final_risk, context
        )

        explanation = {
            "technical_risk": round(technical_risk * 100, 1),
            "ecosystem_modifier": round(eco_modifier, 3),
            "context_multiplier": round(context_value, 3),
            "vulnerability_risk": round(technical_risk * 100, 1),
            "ecosystem_risk": round((eco_modifier - 1.0) * 100, 1),
            "dependency_risk": final_risk,
            "priority_score": priority,
            "blast_radius_score": blast_radius.get("score", 0) if blast_radius else 0,
            "factors": factors,
            "narrative": narrative,
        }

        return {
            "score": final_risk,
            "level": level,
            "priority": priority,
            "explanation": explanation,
        }

    def aggregate_repo_score(self, enriched_deps):
        """Compute repository-level risk score from all dependencies."""
        if not enriched_deps:
            return {
                "score": 0,
                "level": "Low",
                "summary": "No dependencies found.",
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
            }

        weighted_sum = 0.0
        total_weight = 0.0
        critical = high = medium = low = 0

        for dep in enriched_deps:
            score = dep.get("risk_score", 0)
            depth = dep.get("depth", 0)

            weight = 2.0 if depth == 0 else 1.0
            level = dep.get("risk_level", "Low")
            if level == "Critical":
                weight *= 1.5
                critical += 1
            elif level == "High":
                weight *= 1.3
                high += 1
            elif level == "Medium":
                medium += 1
            else:
                low += 1

            weighted_sum += score * weight
            total_weight += weight

        repo_score = round(weighted_sum / total_weight, 1) if total_weight > 0 else 0
        repo_level = self._score_to_level(repo_score)

        vuln_count = sum(1 for d in enriched_deps if d.get("cve_count", 0) > 0)
        total_vulns = sum(d.get("cve_count", 0) for d in enriched_deps)

        parts = [f"{len(enriched_deps)} dependencies analyzed"]
        if vuln_count > 0:
            parts.append(f"{vuln_count} packages with {total_vulns} known vulnerabilities")
        else:
            parts.append("no known vulnerabilities detected")

        return {
            "score": repo_score,
            "level": repo_level,
            "summary": "; ".join(parts) + ".",
            "critical_count": critical,
            "high_count": high,
            "medium_count": medium,
            "low_count": low,
        }

    # ---- Factor Computations (all return 0-1) ----

    def _compute_kev(self, vulns):
        """1 if any vulnerability is in CISA KEV, else 0."""
        if not vulns:
            return 0
        for v in vulns:
            if v.get("is_kev"):
                return 1.0
        return 0.0

    def _compute_epss(self, vulns):
        """Max EPSS probability score (0-1)."""
        if not vulns:
            return 0
        max_epss = 0
        for v in vulns:
            epss = v.get("epss_score") or 0
            if epss > max_epss:
                max_epss = epss
        return min(max_epss, 1.0)

    def _compute_reachability(self, reachability):
        """1 if reachable, 0 if unreachable, 0.5 if unknown."""
        if not reachability:
            return 0.5
        status = reachability.get("status", "unknown")
        if status == "reachable":
            return 1.0
        elif status == "unreachable":
            return 0.0
        return 0.5  # unknown

    def _compute_graph_impact(self, blast_radius):
        """Normalized graph impact from blast radius data (0-1)."""
        if not blast_radius:
            return 0
        # blast_radius.score is already 0-100
        return min(blast_radius.get("score", 0) / 100.0, 1.0)

    def _compute_exploit_maturity(self, vulns):
        """
        Exploit maturity mapped to 0-1.
        Spec: none=1/4=0.25, poc=3/4=0.75, weaponized=4/4=1.0
        We detect: has_exploit -> poc level, is_kev -> weaponized (actively exploited)
        """
        if not vulns:
            return 0
        has_kev = any(v.get("is_kev") for v in vulns)
        has_exploit = any(v.get("has_exploit") for v in vulns)
        has_vuln = len(vulns) > 0

        if has_kev:
            return 1.0  # weaponized
        elif has_exploit:
            return 0.75  # poc
        elif has_vuln:
            return 0.25  # none (but vuln exists)
        return 0.0

    def _compute_cvss(self, vulns):
        """Max CVSS score normalized to 0-1."""
        if not vulns:
            return 0
        max_cvss = 0
        for v in vulns:
            score = v.get("cvss_score")
            if score and score > max_cvss:
                max_cvss = score
        if max_cvss == 0:
            # Fallback to severity string
            sev_map = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.5, "MODERATE": 5.5, "LOW": 2.5}
            for v in vulns:
                s = sev_map.get(v.get("severity", "").upper(), 0)
                if s > max_cvss:
                    max_cvss = s
        return min(max_cvss / 10.0, 1.0)

    # ---- Ecosystem Modifier ----

    def _compute_ecosystem_modifier(self, eco_signals):
        """
        EM = 1 + (MH + SI + SV) / 30
        Where MH, SI, SV are sub-scores (0-10 each) derived from ecosystem signals.
        Range: 1.0 to 1.5
        """
        if not eco_signals:
            return 1.0

        # MH: Maintainer Health risk (0-10)
        mh = 0
        ma_score = eco_signals.get("maintainer_activity_score", 0)
        mh = min(ma_score / 10.0, 10)  # scale 0-100 -> 0-10

        # SI: Supply Integrity risk (0-10)
        si = 0
        cd_score = eco_signals.get("contributor_distribution_score", 0)
        si = min(cd_score / 10.0, 10)

        # SV: Source Viability risk (0-10)
        sv = 0
        vh_score = eco_signals.get("version_hygiene_score", 0)
        rc_score = eco_signals.get("release_cadence_score", 0)
        sv = min((vh_score + rc_score) / 20.0, 10)

        em = 1.0 + (mh + si + sv) / 30.0
        return min(max(em, 1.0), 1.5)

    # ---- Context Engine ----

    @staticmethod
    def compute_context(exposure, data_sensitivity_list, app_type_list):
        """
        Compute context multiplier.
        Context = min(1.5, Exposure * max(DataSensitivity) * max(AppType))

        Args:
            exposure: str - one of the exposure options
            data_sensitivity_list: list of str - selected data sensitivity values
            app_type_list: list of str - selected application type values

        Returns: dict {value, exposure, data_sensitivity, app_type}
        """
        exposure_map = {
            "Internal": 1.0,
            "Customer Facing": 1.2,
            "Public API": 1.3,
            "Internet Facing": 1.5,
        }

        data_map = {
            "None": 1.0,
            "PII": 1.2,
            "Financial Data": 1.3,
            "Credentials": 1.4,
        }

        app_map = {
            "Internal Tool": 1.0,
            "SaaS": 1.1,
            "Marketplace": 1.2,
            "AI/ML System": 1.2,
            "Financial System": 1.4,
            "Healthcare": 1.4,
            "Critical Infrastructure": 1.5,
            "Identity and Authentication": 1.5,
        }

        exp_val = exposure_map.get(exposure, 1.0)

        ds_val = 1.0
        if data_sensitivity_list:
            ds_val = max(data_map.get(ds, 1.0) for ds in data_sensitivity_list)

        at_val = 1.0
        if app_type_list:
            at_val = max(app_map.get(at, 1.0) for at in app_type_list)

        raw = exp_val * ds_val * at_val
        value = min(1.5, round(raw, 3))

        return {
            "value": value,
            "exposure": exp_val,
            "data_sensitivity": ds_val,
            "app_type": at_val,
            "exposure_label": exposure,
            "data_sensitivity_labels": data_sensitivity_list or [],
            "app_type_labels": app_type_list or [],
        }

    # ---- Factor Explanation Builder ----

    def _build_factors(self, kev, epss, reach, graph, exploit, cvss,
                       vulns, reachability, blast_radius):
        """Build keyed factor list for the new model."""
        factors = []

        factors.append({
            "name": "KEV (Known Exploited)",
            "key": "kev",
            "raw_score": round(kev, 3),
            "weighted_score": round(WEIGHTS["kev"] * kev * 100, 1),
            "weight": round(WEIGHTS["kev"], 3),
            "description": "In CISA KEV catalog (actively exploited)" if kev > 0 else "Not in KEV catalog",
        })

        epss_pct = ""
        if vulns:
            max_e = max((v.get("epss_score") or 0) for v in vulns)
            if max_e > 0:
                epss_pct = f" ({max_e:.2%} probability)"
        factors.append({
            "name": "EPSS (Exploit Probability)",
            "key": "epss",
            "raw_score": round(epss, 3),
            "weighted_score": round(WEIGHTS["epss"] * epss * 100, 1),
            "weight": round(WEIGHTS["epss"], 3),
            "description": f"Exploit probability score{epss_pct}" if epss > 0 else "No EPSS data available",
        })

        reach_desc = "Unknown (analysis inconclusive)"
        if reachability:
            status = reachability.get("status", "unknown")
            if status == "reachable":
                usage_count = len(reachability.get("usage", []))
                reach_desc = f"Reachable - found in {usage_count} location(s)"
            elif status == "unreachable":
                reach_desc = "Not imported in source code"
        factors.append({
            "name": "Reachability",
            "key": "reachability",
            "raw_score": round(reach, 3),
            "weighted_score": round(WEIGHTS["reachability"] * reach * 100, 1),
            "weight": round(WEIGHTS["reachability"], 3),
            "description": reach_desc,
        })

        blast_desc = "No graph impact data"
        if blast_radius:
            bs = blast_radius.get("score", 0)
            downstream = blast_radius.get("reach", 0)
            blast_desc = f"Graph impact score: {bs}, {downstream} downstream package(s)"
        factors.append({
            "name": "Graph Impact",
            "key": "graph_impact",
            "raw_score": round(graph, 3),
            "weighted_score": round(WEIGHTS["graph_impact"] * graph * 100, 1),
            "weight": round(WEIGHTS["graph_impact"], 3),
            "description": blast_desc,
        })

        exploit_labels = {0: "No vulnerabilities", 0.25: "No known exploit", 0.75: "PoC/exploit available", 1.0: "Weaponized (actively exploited)"}
        exploit_desc = exploit_labels.get(exploit, "Unknown maturity")
        factors.append({
            "name": "Exploit Maturity",
            "key": "exploit_maturity",
            "raw_score": round(exploit, 3),
            "weighted_score": round(WEIGHTS["exploit_maturity"] * exploit * 100, 1),
            "weight": round(WEIGHTS["exploit_maturity"], 3),
            "description": exploit_desc,
        })

        cvss_desc = "No known vulnerabilities"
        if vulns:
            scores = [v.get("cvss_score", 0) for v in vulns if v.get("cvss_score")]
            if scores:
                cvss_desc = f"Max CVSS: {max(scores)}/10"
            else:
                sevs = [v.get("severity", "UNKNOWN") for v in vulns]
                cvss_desc = f"Severity: {', '.join(set(sevs))}"
        factors.append({
            "name": "CVSS Severity",
            "key": "cvss",
            "raw_score": round(cvss, 3),
            "weighted_score": round(WEIGHTS["cvss"] * cvss * 100, 1),
            "weight": round(WEIGHTS["cvss"], 3),
            "description": cvss_desc,
        })

        return factors

    # ---- Narrative Builder ----

    def _build_narrative(self, dep, vulns, eco_signals, blast_radius,
                         reachability, tech_risk, eco_mod, ctx_val, final_risk, context):
        """Generate human-readable risk explanation."""
        parts = []
        dep_name = dep.get("name", "This dependency")

        # Risk level opening
        if final_risk >= 75:
            parts.append(f"{dep_name} has critical risk (score: {final_risk}).")
        elif final_risk >= 50:
            parts.append(f"{dep_name} has high risk (score: {final_risk}).")
        elif final_risk >= 25:
            parts.append(f"{dep_name} has medium risk (score: {final_risk}).")
        else:
            parts.append(f"{dep_name} has low risk (score: {final_risk}).")

        # Vulnerability details
        if vulns:
            kev_vulns = [v for v in vulns if v.get("is_kev")]
            if kev_vulns:
                parts.append("CRITICAL: Listed in CISA Known Exploited Vulnerabilities catalog, indicating active exploitation.")

            epss_scores = [v.get("epss_score", 0) for v in vulns if v.get("epss_score")]
            if epss_scores and max(epss_scores) > 0.05:
                parts.append(f"EPSS exploit probability: {max(epss_scores):.1%}.")

            poc_vulns = [v for v in vulns if v.get("has_exploit")]
            if poc_vulns:
                parts.append("Public exploit/PoC code is available.")

            cvss_scores = [v.get("cvss_score", 0) for v in vulns if v.get("cvss_score")]
            if cvss_scores:
                parts.append(f"Max CVSS score: {max(cvss_scores)}/10.")
        else:
            parts.append("No known vulnerabilities found.")

        # Reachability
        if reachability:
            status = reachability.get("status", "unknown")
            if status == "reachable":
                usage = reachability.get("usage", [])
                if usage:
                    first = usage[0]
                    parts.append(f"Reachable in code: imported in {first.get('file', 'unknown')} (line {first.get('line', '?')}).")
                else:
                    parts.append("Reachable in code.")
            elif status == "unreachable":
                parts.append("Not imported in source code (potentially unused dependency).")

        # Graph impact
        if blast_radius and blast_radius.get("score", 0) > 20:
            reach = blast_radius.get("reach", 0)
            parts.append(f"Graph impact: {reach} downstream package(s), blast radius score {blast_radius.get('score', 0)}.")

        # Ecosystem modifier
        if eco_mod > 1.05:
            eco_issues = []
            if eco_signals:
                if eco_signals.get("is_dormant"):
                    eco_issues.append("dormant project")
                if eco_signals.get("single_maintainer"):
                    eco_issues.append("single maintainer")
                if eco_signals.get("low_adoption"):
                    eco_issues.append("low adoption")
            if eco_issues:
                parts.append(f"Ecosystem concerns: {', '.join(eco_issues)} (modifier: {eco_mod:.2f}x).")

        # Context multiplier
        if ctx_val > 1.0 and context:
            ctx_parts = []
            if context.get("exposure_label") and context["exposure_label"] != "Internal":
                ctx_parts.append(f"exposure: {context['exposure_label']}")
            if context.get("data_sensitivity_labels"):
                ctx_parts.append(f"data: {', '.join(context['data_sensitivity_labels'])}")
            if context.get("app_type_labels"):
                ctx_parts.append(f"app: {', '.join(context['app_type_labels'])}")
            if ctx_parts:
                parts.append(f"Context increases risk ({', '.join(ctx_parts)}; multiplier: {ctx_val:.2f}x).")

        # Depth context
        depth = dep.get("depth", 0)
        if depth == 0:
            parts.append("Direct dependency with prominent position in the dependency graph.")
        elif depth >= 2:
            intro = dep.get("introduced_by", "an upstream package")
            parts.append(f"Transitive dependency (depth {depth}), introduced by {intro}.")

        return " ".join(parts)

    def _score_to_level(self, score):
        if score >= 75:
            return "Critical"
        elif score >= 50:
            return "High"
        elif score >= 25:
            return "Medium"
        return "Low"
