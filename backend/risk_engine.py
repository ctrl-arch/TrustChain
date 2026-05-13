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
  Context = min(1.5, Exposure * DataSensitivity * AppType * Environment)
  Final Risk = Technical Risk * Ecosystem Modifier * Context
"""

import logging

logger = logging.getLogger("trustchain.risk")

# Locked model weights from the product spec. These intentionally use the
# decimal coefficients, not the 5/21-derived approximations.
WEIGHTS = {
    "kev": 0.24,
    "epss": 0.19,
    "reachability": 0.19,
    "graph_impact": 0.14,
    "exploit_maturity": 0.14,
    "cvss": 0.10,
}

NO_VULN_CONTEXT_NOTE = "Risk is driven by reachability, graph impact, and context, not known vulnerabilities."
LOW_RISK_NOTE = "Safe dependency \u2014 no known vulnerabilities and low impact"


PRIORITY_CAPS = {
    "runtime_used": 100,
    "test_only": 55,
    "unused": 30,
    "unknown": 60,
    "reachable": 100,
    "unreachable": 30,
}


class RiskEngine:
    """Deterministic, explainable risk scoring engine using the 6-factor model."""

    def score_dependency(self, dep, vulns, eco_signals, blast_radius,
                         reachability=None, context=None, provenance=None):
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

        # 3. Reachability / usage: runtime imports score highest, unused scores 0.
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

        priority_cap, priority_reason = self._priority_cap(reachability)
        priority = round(min(final_risk, priority_cap), 1)

        # ---- Build Explanation ----
        factors = self._build_factors(
            kev_score, epss_score, reach_score, graph_impact,
            exploit_maturity, cvss_score, vulns, reachability, blast_radius
        )

        narrative = self._build_narrative(
            dep, vulns, eco_signals, blast_radius, reachability,
            technical_risk, eco_modifier, context_value, final_risk, priority, priority_cap, context,
            provenance
        )
        sections = self._build_sections(
            dep, vulns, blast_radius, reachability, context, provenance,
            final_risk, priority, priority_cap, priority_reason, level, cvss_score, epss_score, kev_score
        )

        explanation = {
            "technical_risk": round(technical_risk * 100, 1),
            "ecosystem_modifier": round(eco_modifier, 3),
            "context_multiplier": round(context_value, 3),
            "vulnerability_risk": round(technical_risk * 100, 1),
            "ecosystem_risk": round((eco_modifier - 1.0) * 100, 1),
            "dependency_risk": final_risk,
            "priority_score": priority,
            "effective_priority": priority,
            "priority_cap": priority_cap,
            "priority_reason": priority_reason,
            "blast_radius_score": blast_radius.get("score", 0) if blast_radius else 0,
            "factors": factors,
            "narrative": narrative,
            "sections": sections,
        }

        return {
            "score": final_risk,
            "level": level,
            "priority": priority,
            "effective_priority": priority,
            "priority_cap": priority_cap,
            "priority_reason": priority_reason,
            "explanation": explanation,
        }

    def aggregate_repo_score(self, enriched_deps, context=None):
        """Compute repository-level risk score from all dependencies."""
        if not enriched_deps:
            return {
                "score": 0,
                "level": "Low",
                "summary": "No dependencies found.",
                "explanation": {
                    "dependency_count": 0,
                    "vulnerable_packages": 0,
                    "high_risk_dependencies": 0,
                    "context_multiplier": context.get("value", 1.0) if context else 1.0,
                    "summary": "No dependencies found.",
                },
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
            }

        weighted_sum = 0.0
        total_weight = 0.0
        critical = high = medium = low = 0

        for dep in enriched_deps:
            score = dep.get("priority_score", dep.get("effective_priority", dep.get("risk_score", 0)))
            depth = dep.get("depth", 0)

            weight = 2.0 if depth == 0 else 1.0
            level = self._score_to_level(score)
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

        vuln_count = sum(1 for d in enriched_deps if d.get("vulnerabilities") or d.get("cve_count", 0) > 0)
        total_vulns = sum(len(d.get("vulnerabilities") or []) for d in enriched_deps)
        high_priority_count = sum(1 for d in enriched_deps if d.get("priority_score", 0) >= 50)
        context_value = context.get("value", 1.0) if context else 1.0
        labels = []
        if context:
            if context.get("exposure_label"):
                labels.append(context["exposure_label"])
            if context.get("environment_label"):
                labels.append(context["environment_label"])
            if context.get("data_sensitivity_labels"):
                labels.extend(context["data_sensitivity_labels"])
            if context.get("app_type_labels"):
                labels.extend(context["app_type_labels"])
        label_text = f" ({', '.join(labels)})" if labels else ""
        environment_label = context.get("environment_label") if context else ""
        exposure_label = context.get("exposure_label") if context else ""
        moderated_context = (
            environment_label in {"Staging", "Development"} or
            exposure_label == "Internal"
        )
        if context_value >= 1.5 and not moderated_context:
            context_text = f"Context increased risk by {context_value:.2f}x{label_text}."
        elif context_value > 1.0:
            if moderated_context:
                context_text = (
                    f"Context moderated risk at {context_value:.2f}x{label_text}; "
                    "internal, staging, or development context reduced amplification compared with a production internet-facing setting."
                )
            else:
                context_text = f"Context moderately increased risk by {context_value:.2f}x{label_text}."
        else:
            context_text = f"Context moderated risk at {context_value:.2f}x{label_text}; no production-style amplification was applied."

        by_priority = sorted(enriched_deps, key=lambda d: d.get("priority_score", 0), reverse=True)
        top_priority = [
            {
                "name": d.get("name"),
                "priority_score": d.get("priority_score", 0),
                "risk_score": d.get("risk_score", 0),
                "usage": (d.get("reachability") or {}).get("display_label", "Unknown"),
            }
            for d in by_priority[:3]
        ]
        top_runtime = [
            {
                "name": d.get("name"),
                "priority_score": d.get("priority_score", 0),
                "risk_score": d.get("risk_score", 0),
            }
            for d in by_priority
            if (d.get("reachability") or {}).get("status") in ("runtime_used", "reachable")
        ][:3]

        if repo_level in ("Critical", "High"):
            score_reason = "The repository priority is high because reachable or high-impact dependencies dominate the weighted dependency set."
        elif repo_level == "Medium":
            score_reason = "The repository priority is medium because some dependencies have meaningful vulnerability, usage, graph, or context signals."
        else:
            score_reason = "The repository priority is low because most dependencies have low known vulnerability, usage, and impact signals."
        if top_runtime:
            score_reason += " Top runtime contributors: " + ", ".join(item["name"] for item in top_runtime) + "."

        parts = [f"{len(enriched_deps)} dependencies analyzed"]
        if vuln_count > 0:
            parts.append(f"{vuln_count} packages with {total_vulns} known vulnerabilities")
        else:
            parts.append("no known vulnerabilities detected")
        if high_priority_count > 0:
            parts.append(f"{high_priority_count} high-priority dependencies")
        parts.append(f"context multiplier {context_value:.2f}x")

        return {
            "score": repo_score,
            "level": repo_level,
            "summary": "; ".join(parts) + ".",
            "explanation": {
                "dependency_count": len(enriched_deps),
                "vulnerable_packages": vuln_count,
                "total_vulnerabilities": total_vulns,
                "high_risk_dependencies": high_priority_count,
                "high_priority_dependencies": high_priority_count,
                "context_multiplier": round(context_value, 3),
                "context_effect": context_text,
                "top_priority_dependencies": top_priority,
                "top_runtime_dependencies": top_runtime,
                "summary": score_reason,
            },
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
        """Map static usage analysis to a normalized reachability score."""
        if not reachability:
            return 0.5
        status = reachability.get("status", "unknown")
        score_map = {
            "runtime_used": 1.0,
            "test_only": 0.35,
            "unused": 0.0,
            "unknown": 0.5,
            # Backward compatibility for older cached scans.
            "reachable": 1.0,
            "unreachable": 0.0,
        }
        return score_map.get(status, 0.5)

    def _priority_cap(self, reachability):
        status = (reachability or {}).get("status", "unknown")
        label = (reachability or {}).get("display_label") or self._usage_label(status)
        cap = PRIORITY_CAPS.get(status, PRIORITY_CAPS["unknown"])
        if status in ("runtime_used", "reachable"):
            reason = "Used in Application: no runtime priority cap applied."
        elif status == "test_only":
            reason = "Used in Tests: effective priority is capped at 55 because usage appears limited to test code."
        elif status in ("unused", "unreachable"):
            reason = "Not Used: effective priority is capped at 30 because static analysis found no application imports."
        else:
            reason = f"{label}: effective priority is capped at 60 because usage is unknown."
        return cap, reason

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
    def compute_context(exposure, data_sensitivity_list, app_type_list, environment="Development"):
        """
        Compute context multiplier.
        Context = min(1.5, Exposure * max(DataSensitivity) * max(AppType) * Environment)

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

        environment_map = {
            "Production": 1.5,
            "Staging": 1.2,
            "Development": 1.0,
        }

        exp_val = exposure_map.get(exposure, 1.0)

        ds_val = 1.0
        if data_sensitivity_list:
            ds_val = max(data_map.get(ds, 1.0) for ds in data_sensitivity_list)

        at_val = 1.0
        if app_type_list:
            at_val = max(app_map.get(at, 1.0) for at in app_type_list)

        env_val = environment_map.get(environment, 1.0)

        raw = exp_val * ds_val * at_val * env_val
        value = min(1.5, round(raw, 3))
        explanation = (
            f"Context multiplier {value:.2f}x from exposure {exposure} ({exp_val:.2f}), "
            f"data sensitivity {ds_val:.2f}, app type {at_val:.2f}, "
            f"and environment {environment} ({env_val:.2f})."
        )

        return {
            "value": value,
            "exposure": exp_val,
            "data_sensitivity": ds_val,
            "app_type": at_val,
            "environment": env_val,
            "exposure_label": exposure,
            "data_sensitivity_labels": data_sensitivity_list or [],
            "app_type_labels": app_type_list or [],
            "environment_label": environment,
            "explanation": explanation,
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
                epss_pct = f" Max EPSS {max_e:.2%}: estimated probability of exploitation in the next 30 days."
        factors.append({
            "name": "EPSS (Exploit Probability)",
            "key": "epss",
            "raw_score": round(epss, 3),
            "weighted_score": round(WEIGHTS["epss"] * epss * 100, 1),
            "weight": round(WEIGHTS["epss"], 3),
            "description": epss_pct.strip() if epss > 0 else ("No EPSS because no known vulnerabilities" if not vulns else "No EPSS score was available for matched vulnerabilities"),
        })

        reach_desc = "Unknown: static usage analysis was inconclusive"
        if reachability:
            status = reachability.get("status", "unknown")
            label = reachability.get("display_label") or self._usage_label(status)
            reason = reachability.get("reason", "")
            reach_desc = f"{label}: {reason}" if reason else label
        factors.append({
            "name": "Usage (Reachability)",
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

        exploit_desc = self._exploit_maturity_text(vulns)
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

    def _usage_label(self, status):
        labels = {
            "runtime_used": "Used in Application",
            "test_only": "Used in Tests",
            "unused": "Not Used",
            "unknown": "Unknown",
            "reachable": "Used in Application",
            "unreachable": "Not Used",
        }
        return labels.get(status, "Unknown")

    def _exploit_maturity_text(self, vulns):
        if not vulns:
            return "Exploit availability: none. KEV status: no known vulnerabilities."
        if any(v.get("is_kev") for v in vulns):
            return "Exploit availability: weaponized or actively exploited. KEV status: listed."
        if any(v.get("has_exploit") for v in vulns):
            return "Exploit availability: public PoC or exploit reference observed. KEV status: not listed."
        return "Exploit availability: no public PoC observed. KEV status: not listed."

    def _first_reference_url(self, vuln):
        for ref in vuln.get("references") or []:
            url = ref.get("url")
            if url:
                return url
        for cve in vuln.get("cves") or []:
            if cve.startswith("CVE-"):
                return f"https://nvd.nist.gov/vuln/detail/{cve}"
        vid = vuln.get("id", "")
        if vid.startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{vid}"
        return ""

    # ---- Narrative Builder ----

    def _build_narrative(self, dep, vulns, eco_signals, blast_radius,
                         reachability, tech_risk, eco_mod, ctx_val, final_risk, priority, priority_cap, context,
                         provenance=None):
        """Generate human-readable risk explanation."""
        parts = []
        dep_name = dep.get("name", "This dependency")

        # Risk level opening
        if final_risk >= 75:
            parts.append(f"{dep_name} has critical intrinsic risk (score: {final_risk}) and effective priority {priority}.")
        elif final_risk >= 50:
            parts.append(f"{dep_name} has high intrinsic risk (score: {final_risk}) and effective priority {priority}.")
        elif final_risk >= 25:
            parts.append(f"{dep_name} has medium intrinsic risk (score: {final_risk}) and effective priority {priority}.")
        else:
            parts.append(f"{dep_name} has low intrinsic risk (score: {final_risk}) and effective priority {priority}.")

        # Vulnerability details
        if vulns:
            kev_vulns = [v for v in vulns if v.get("is_kev")]
            if kev_vulns:
                parts.append("CRITICAL: Listed in CISA Known Exploited Vulnerabilities catalog, indicating active exploitation.")

            epss_scores = [v.get("epss_score", 0) for v in vulns if v.get("epss_score")]
            if epss_scores and max(epss_scores) > 0.05:
                parts.append(f"EPSS exploit probability in the next 30 days: {max(epss_scores):.1%}.")

            poc_vulns = [v for v in vulns if v.get("has_exploit")]
            if poc_vulns:
                parts.append("Public exploit/PoC code is available.")

            cvss_scores = [v.get("cvss_score", 0) for v in vulns if v.get("cvss_score")]
            if cvss_scores:
                parts.append(f"Max CVSS score: {max(cvss_scores)}/10.")
        else:
            parts.append(f"No known vulnerabilities found. {NO_VULN_CONTEXT_NOTE}")

        # Reachability
        if reachability:
            status = reachability.get("status", "unknown")
            if status in ("runtime_used", "reachable"):
                usage = reachability.get("usage", [])
                if usage:
                    first = usage[0]
                    parts.append(f"Used in application code: imported in {first.get('file', 'unknown')} (line {first.get('line', '?')}).")
                else:
                    parts.append("Used in application code.")
            elif status == "test_only":
                parts.append("Usage is test-only, so effective priority is capped at 55.")
            elif status in ("unused", "unreachable"):
                parts.append("No runtime imports were found; vulnerabilities still raise intrinsic risk, but effective priority is capped at 30.")
            elif status == "unknown":
                parts.append("Usage is unknown, so effective priority is capped at 60.")

        if priority < final_risk:
            parts.append(f"Usage reduced effective priority from {final_risk} to {priority} (cap {priority_cap}).")

        # Provenance
        if provenance:
            paths = provenance.get("dependency_paths") or []
            if paths:
                first_path = " -> ".join(paths[0])
                if len(paths) > 1:
                    parts.append(f"Introduced through {len(paths)} dependency paths; primary path: {first_path}.")
                else:
                    parts.append(f"Introduced through dependency path: {first_path}.")

            manifest = provenance.get("manifest_file")
            line = provenance.get("manifest_line")
            if manifest:
                location = f"{manifest}:{line}" if line else manifest
                parts.append(f"Manifest provenance: {location}.")

        # Graph impact
        if blast_radius:
            reach = blast_radius.get("reach", 0)
            parts.append(f"Graph impact: {reach} downstream package(s), normalized impact score {blast_radius.get('score', 0)}.")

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
            if context.get("environment_label") and context["environment_label"] != "Development":
                ctx_parts.append(f"environment: {context['environment_label']}")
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

    def _build_sections(self, dep, vulns, blast_radius, reachability, context, provenance,
                        final_risk, priority, priority_cap, priority_reason, level, cvss_score, epss_score, kev_score):
        """Build structured dependency explanation sections for UI rendering."""
        dep_name = dep.get("name", "dependency")
        cves = []
        for vuln in vulns or []:
            for cve in vuln.get("cves") or []:
                if cve not in cves:
                    cves.append(cve)
            vid = vuln.get("id", "")
            if vid.startswith("CVE-") and vid not in cves:
                cves.append(vid)

        max_cvss = round(cvss_score * 10, 1) if cvss_score else 0
        max_epss = round(epss_score, 4) if epss_score else 0
        has_kev = bool(kev_score)
        max_epss_vuln = max(vulns or [], key=lambda v: v.get("epss_score") or 0, default={})
        epss_reference = "https://www.first.org/epss/" if max_epss else ""
        cve_reference = self._first_reference_url(max_epss_vuln) if vulns else ""
        exploit_text = self._exploit_maturity_text(vulns)
        exploit_references = []
        for vuln in vulns or []:
            if vuln.get("has_exploit") or vuln.get("is_kev"):
                url = self._first_reference_url(vuln)
                if url and url not in exploit_references:
                    exploit_references.append(url)
        if vulns:
            epss_phrase = f"max EPSS {max_epss:.2%} (probability of exploitation in the next 30 days)" if max_epss else "no EPSS score"
            severity_text = (
                f"{len(vulns)} vulnerability record(s), {len(cves)} CVE(s), "
                f"max CVSS {max_cvss}, {epss_phrase}. {exploit_text}"
            )
        else:
            severity_text = f"No known vulnerabilities. {NO_VULN_CONTEXT_NOTE}"

        reach_status = "unknown"
        usage = []
        reach_label = "Unknown"
        reach_tooltip = "Usage could not be determined from static analysis."
        reach_text = "Usage analysis was inconclusive."
        if reachability:
            reach_status = reachability.get("status", "unknown")
            usage = reachability.get("usage", []) or []
            reach_label = reachability.get("display_label") or self._usage_label(reach_status)
            reach_tooltip = reachability.get("tooltip") or reach_tooltip
            if reach_status in ("runtime_used", "reachable") and usage:
                first = usage[0]
                reach_text = f"{reach_label}: first detected in {first.get('file', 'unknown')} line {first.get('line', '?')}."
            elif reach_status in ("runtime_used", "reachable"):
                reach_text = f"{reach_label}: runtime import detected."
            elif reach_status == "test_only":
                reach_text = f"{reach_label}: imports were found only in test files."
            elif reach_status in ("unused", "unreachable"):
                reach_text = "No source imports were found for this dependency."
            else:
                reach_text = reachability.get("reason") or reach_text

        paths = []
        manifest = dep.get("manifest", "")
        manifest_line = None
        depth = dep.get("depth", 0)
        if provenance:
            paths = provenance.get("dependency_paths") or []
            manifest = provenance.get("manifest_file") or manifest
            manifest_line = provenance.get("manifest_line")
            depth = provenance.get("depth", depth)
        path_text = "Direct dependency."
        if paths:
            first_path = " -> ".join(paths[0])
            path_text = f"Primary dependency path: {first_path}."
            if len(paths) > 1:
                path_text += f" {len(paths)} paths are tracked."
        if manifest:
            path_text += f" Manifest: {manifest}"
            if manifest_line:
                path_text += f":{manifest_line}"
            path_text += "."

        blast = blast_radius or {}
        downstream = blast.get("reach", 0)
        centrality = blast.get("centrality", 0)
        graph_level = blast.get("level", "Low")
        graph_text = (
            f"Downstream reach: {downstream} package(s). Centrality {centrality} indicates "
            "how often this dependency sits on dependency paths."
        )
        graph_interpretation = blast.get("interpretation") or (
            f"This dependency has {graph_level.lower()} blast radius based on downstream reach and centrality."
        )

        ctx = context or {}
        ctx_value = ctx.get("value", 1.0)
        context_text = ctx.get("explanation") if ctx_value > 1.0 else "No additional context amplification was applied."

        if final_risk < 10 and not vulns and (blast.get("score", 0) or 0) < 25:
            interpretation = LOW_RISK_NOTE
        elif not vulns:
            interpretation = f"{dep_name} has {level.lower()} intrinsic risk and effective priority {priority}. {NO_VULN_CONTEXT_NOTE}"
        else:
            if reach_status in ("unused", "unreachable"):
                interpretation = (
                    f"{dep_name} has {level.lower()} intrinsic risk from vulnerabilities and exploit signals, "
                    f"but effective priority is {priority} because it is Not Used at runtime."
                )
            elif reach_status == "test_only":
                interpretation = (
                    f"{dep_name} has {level.lower()} intrinsic risk, but effective priority is {priority} "
                    "because usage appears limited to test code."
                )
            elif reach_status in ("runtime_used", "reachable"):
                interpretation = (
                    f"{dep_name} has {level.lower()} intrinsic risk and effective priority {priority} "
                    "because it is used in application code."
                )
            else:
                interpretation = (
                    f"{dep_name} has {level.lower()} intrinsic risk and effective priority {priority}; "
                    "usage is unknown, so priority is moderated until runtime exposure is confirmed."
                )
            if ctx_value > 1.0:
                interpretation += f" Context multiplier {ctx_value:.2f}x was applied."

        return {
            "severity": {
                "cve_count": len(cves),
                "vulnerability_count": len(vulns or []),
                "cves": cves,
                "cvss_score": max_cvss,
                "epss_score": max_epss,
                "epss_percent": round(max_epss * 100, 2),
                "epss_reference": epss_reference,
                "cve_reference": cve_reference,
                "kev": has_kev,
                "exploit_maturity": exploit_text,
                "exploit_references": exploit_references[:3],
                "text": severity_text,
            },
            "usage": {
                "status": reach_status,
                "display_label": reach_label,
                "tooltip": reach_tooltip,
                "usage": usage,
                "text": reach_text,
            },
            "dependency_context": {
                "paths": paths,
                "depth": depth,
                "manifest_file": manifest,
                "manifest_line": manifest_line,
                "text": path_text,
            },
            "graph_impact": {
                "downstream_count": blast.get("reach", 0),
                "centrality": blast.get("centrality", 0),
                "score": blast.get("score", 0),
                "level": blast.get("level", "Low"),
                "text": graph_text,
                "interpretation": graph_interpretation,
            },
            "context": {
                "multiplier": round(ctx.get("value", 1.0), 3),
                "exposure": ctx.get("exposure_label", "Internal"),
                "data_sensitivity": ctx.get("data_sensitivity_labels", []),
                "app_type": ctx.get("app_type_labels", []),
                "environment": ctx.get("environment_label", "Development"),
                "text": context_text,
            },
            "final_interpretation": {
                "risk_level": level,
                "risk_score": final_risk,
                "effective_priority": priority,
                "priority_cap": priority_cap,
                "priority_reason": priority_reason,
                "text": interpretation,
            },
        }

    def _score_to_level(self, score):
        if score >= 75:
            return "Critical"
        elif score >= 50:
            return "High"
        elif score >= 25:
            return "Medium"
        return "Low"
