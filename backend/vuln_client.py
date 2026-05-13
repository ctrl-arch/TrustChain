"""
TrustChain - Vulnerability Intelligence Client
Queries OSV, NVD, EPSS, and CISA KEV for comprehensive vulnerability data.
"""

import os
import json
import time
import hashlib
import logging
import requests

logger = logging.getLogger("trustchain.vuln")

CACHE_TTL = 3600
CACHE_SCHEMA_VERSION = 2
RATE_LIMIT_DELAY = 0.25
OSV_API_URL = "https://api.osv.dev/v1/query"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class VulnClient:
    """Unified vulnerability intelligence client."""

    def __init__(self, cache_dir=".cache/vulns"):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        self._last_call = 0
        self._kev_set = None
        self._epss_cache = {}

    def query(self, package, version, ecosystem):
        """Query all sources for vulnerability data on a package."""
        if not version or version == "latest":
            return []

        cached = self._read_cache(package, version, ecosystem)
        if cached is not None:
            return cached

        self._throttle()

        try:
            # Query OSV
            payload = {
                "version": version,
                "package": {"name": package, "ecosystem": ecosystem},
            }
            resp = requests.post(OSV_API_URL, json=payload, timeout=15)
            if resp.status_code != 200:
                logger.warning("OSV query failed for %s@%s: HTTP %s", package, version, resp.status_code)
                return []

            raw_vulns = resp.json().get("vulns", [])
            vulns = [self._normalize(v) for v in raw_vulns]

            # Enrich with EPSS and KEV for every CVE alias returned by OSV.
            for vuln in vulns:
                cve_ids = vuln.get("cves") or self._get_cve_ids(vuln)
                epss_values = []
                epss_percentiles = []
                for cve_id in cve_ids:
                    epss_score, epss_percentile = self._fetch_epss(cve_id)
                    if epss_score is not None:
                        epss_values.append(epss_score)
                    if epss_percentile is not None:
                        epss_percentiles.append(epss_percentile)
                    if self._check_kev(cve_id):
                        vuln["is_kev"] = True

                vuln["epss_score"] = max(epss_values) if epss_values else None
                vuln["epss_percentile"] = max(epss_percentiles) if epss_percentiles else None

                if cve_ids:
                    # Try NVD for better description and CWE data.
                    nvd_data = self._fetch_nvd(cve_ids[0])
                    if nvd_data:
                        if nvd_data.get("description") and len(nvd_data["description"]) > len(vuln.get("details") or ""):
                            vuln["details"] = nvd_data["description"]
                        if nvd_data.get("cwes"):
                            vuln["cwes"] = nvd_data["cwes"]

            self._write_cache(package, version, ecosystem, vulns)
            return vulns

        except requests.RequestException as e:
            logger.warning("Vuln request error for %s@%s: %s", package, version, e)
            return []

    def _get_cve_id(self, vuln):
        """Extract the primary CVE ID from vulnerability."""
        cves = self._get_cve_ids(vuln)
        return cves[0] if cves else None

    def _get_cve_ids(self, vuln):
        """Extract all CVE IDs from a normalized vulnerability."""
        cves = list(vuln.get("cves") or [])
        if vuln.get("id", "").startswith("CVE-"):
            cves.append(vuln["id"])
        for alias in vuln.get("aliases", []):
            if alias.startswith("CVE-"):
                cves.append(alias)
        return sorted(dict.fromkeys(cves))

    def _normalize(self, vuln):
        """Normalize raw OSV vulnerability data."""
        vuln_id = vuln.get("id", "")
        aliases = vuln.get("aliases", [])
        cves = self._extract_cves(vuln_id, aliases)

        cve_id = cves[0] if cves else None
        display_id = cve_id or vuln_id
        severity_data = self._extract_severity(vuln)
        fixed_versions = self._extract_fixed_versions(vuln)
        has_exploit = self._check_exploit_refs(vuln)

        references = []
        for ref in vuln.get("references", []):
            references.append({"type": ref.get("type", "WEB"), "url": ref.get("url", "")})

        affected_versions = ""
        for affected in vuln.get("affected", []):
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "introduced" in event:
                        affected_versions = f">= {event['introduced']}"
                    if "fixed" in event:
                        affected_versions += f", < {event['fixed']}"

        normalized_aliases = []
        for alias in [vuln_id] + aliases:
            if alias and alias not in normalized_aliases and alias != display_id:
                normalized_aliases.append(alias)

        return {
            "id": display_id,
            "cves": cves,
            "aliases": normalized_aliases,
            "summary": vuln.get("summary", ""),
            "details": vuln.get("details", vuln.get("summary", "No description available.")),
            "severity": severity_data.get("severity", "UNKNOWN"),
            "cvss_score": severity_data.get("cvss_score"),
            "cvss_vector": severity_data.get("cvss_vector"),
            "cvss_metrics": severity_data.get("cvss_metrics"),
            "epss_score": None,
            "epss_percentile": None,
            "is_kev": False,
            "has_exploit": has_exploit,
            "cwes": [],
            "fixed_in": fixed_versions[0] if fixed_versions else None,
            "affected_versions": affected_versions or None,
            "references": references,
            "published": vuln.get("published", ""),
            "modified": vuln.get("modified", ""),
        }

    def _extract_cves(self, vuln_id, aliases):
        cves = []
        for value in [vuln_id] + list(aliases or []):
            if isinstance(value, str) and value.startswith("CVE-") and value not in cves:
                cves.append(value)
        return cves

    def _extract_severity(self, vuln):
        result = {"severity": "UNKNOWN", "cvss_score": None, "cvss_vector": None, "cvss_metrics": None}

        for sev in vuln.get("severity", []):
            if sev.get("type", "").startswith("CVSS_V3"):
                result["cvss_vector"] = sev.get("score", "")
                parsed = self._parse_cvss_vector(sev["score"])
                if parsed:
                    result["cvss_score"] = parsed["base_score"]
                    result["severity"] = parsed["severity"]
                    result["cvss_metrics"] = parsed["metrics"]
                break

        if result["severity"] == "UNKNOWN":
            db_sev = vuln.get("database_specific", {}).get("severity", "")
            if db_sev:
                result["severity"] = db_sev.upper()
                result["cvss_score"] = self._severity_to_score(db_sev.upper())

        if result["severity"] == "UNKNOWN":
            for affected in vuln.get("affected", []):
                eco_sev = affected.get("ecosystem_specific", {}).get("severity", "")
                if eco_sev:
                    result["severity"] = eco_sev.upper()
                    result["cvss_score"] = self._severity_to_score(eco_sev.upper())
                    break

        return result

    def _parse_cvss_vector(self, vector_string):
        if not vector_string or "CVSS:3" not in vector_string:
            return None

        parts = {}
        for segment in vector_string.split("/"):
            if ":" in segment:
                key, val = segment.split(":", 1)
                parts[key] = val

        av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
        ac_w = {"L": 0.77, "H": 0.44}
        pr_w = {"N": 0.85, "L": 0.62, "H": 0.27}
        ui_w = {"N": 0.85, "R": 0.62}
        impact_w = {"H": 0.56, "L": 0.22, "N": 0.0}

        av = parts.get("AV", "N")
        ac = parts.get("AC", "L")
        pr = parts.get("PR", "N")
        ui = parts.get("UI", "N")

        exploit_sub = 8.22 * av_w.get(av, 0.85) * ac_w.get(ac, 0.77) * pr_w.get(pr, 0.85) * ui_w.get(ui, 0.85)

        c = impact_w.get(parts.get("C", "N"), 0)
        i = impact_w.get(parts.get("I", "N"), 0)
        a = impact_w.get(parts.get("A", "N"), 0)
        iss = 1 - ((1 - c) * (1 - i) * (1 - a))

        scope_changed = parts.get("S", "U") == "C"
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            impact = 6.42 * iss

        if impact <= 0:
            base_score = 0.0
        elif scope_changed:
            base_score = min(1.08 * (impact + exploit_sub), 10.0)
        else:
            base_score = min(impact + exploit_sub, 10.0)

        base_score = round(min(max(base_score, 0), 10), 1)

        if base_score >= 9.0:
            severity = "CRITICAL"
        elif base_score >= 7.0:
            severity = "HIGH"
        elif base_score >= 4.0:
            severity = "MEDIUM"
        elif base_score > 0:
            severity = "LOW"
        else:
            severity = "UNKNOWN"

        av_labels = {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}
        ac_labels = {"L": "Low", "H": "High"}
        pr_labels = {"N": "None", "L": "Low", "H": "High"}
        ui_labels = {"N": "None", "R": "Required"}

        return {
            "base_score": base_score,
            "severity": severity,
            "metrics": {
                "attack_vector": av_labels.get(av, "Unknown"),
                "attack_complexity": ac_labels.get(ac, "Unknown"),
                "privileges_required": pr_labels.get(pr, "Unknown"),
                "user_interaction": ui_labels.get(ui, "Unknown"),
                "scope": "Changed" if scope_changed else "Unchanged",
                "confidentiality": parts.get("C", "N"),
                "integrity": parts.get("I", "N"),
                "availability": parts.get("A", "N"),
            },
        }

    def _severity_to_score(self, severity):
        return {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}.get(severity)

    def _extract_fixed_versions(self, vuln):
        fixed = set()
        for affected in vuln.get("affected", []):
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        fixed.add(event["fixed"])
        return sorted(fixed)

    def _check_exploit_refs(self, vuln):
        exploit_types = {"EXPLOIT", "EVIDENCE"}
        for ref in vuln.get("references", []):
            if ref.get("type", "").upper() in exploit_types:
                return True
            url = ref.get("url", "").lower()
            if any(m in url for m in ["exploit-db", "packetstorm", "metasploit", "rapid7"]):
                return True
        return False

    # ---- EPSS ----

    def _fetch_epss(self, cve_id):
        """Fetch EPSS score for a CVE."""
        if cve_id in self._epss_cache:
            return self._epss_cache[cve_id]

        try:
            resp = requests.get(f"{EPSS_API_URL}?cve={cve_id}", timeout=10)
            if resp.status_code == 200:
                data = resp.json().get("data", [])
                if data:
                    score = float(data[0].get("epss", 0))
                    percentile = float(data[0].get("percentile", 0))
                    self._epss_cache[cve_id] = (score, percentile)
                    return score, percentile
        except Exception as e:
            logger.debug("EPSS fetch failed for %s: %s", cve_id, e)

        self._epss_cache[cve_id] = (None, None)
        return None, None

    # ---- KEV ----

    def _check_kev(self, cve_id):
        """Check if CVE is in CISA KEV catalog."""
        if self._kev_set is None:
            self._load_kev()
        return cve_id in self._kev_set

    def _load_kev(self):
        """Load KEV catalog (cached)."""
        self._kev_set = set()
        kev_cache = os.path.join(self.cache_dir, "kev_catalog.json")

        # Try cache first
        if os.path.isfile(kev_cache):
            try:
                with open(kev_cache, "r") as f:
                    data = json.load(f)
                if time.time() - data.get("timestamp", 0) < 86400:
                    self._kev_set = set(data.get("cves", []))
                    return
            except Exception:
                pass

        try:
            resp = requests.get(KEV_URL, timeout=15)
            if resp.status_code == 200:
                vulns = resp.json().get("vulnerabilities", [])
                cves = [v.get("cveID", "") for v in vulns if v.get("cveID")]
                self._kev_set = set(cves)
                with open(kev_cache, "w") as f:
                    json.dump({"timestamp": time.time(), "cves": cves}, f)
        except Exception as e:
            logger.debug("KEV catalog fetch failed: %s", e)

    # ---- NVD ----

    def _fetch_nvd(self, cve_id):
        """Fetch NVD data for detailed descriptions and CWEs."""
        nvd_cache_key = os.path.join(self.cache_dir, f"nvd_{cve_id.replace('-', '_')}.json")

        if os.path.isfile(nvd_cache_key):
            try:
                with open(nvd_cache_key, "r") as f:
                    data = json.load(f)
                if time.time() - data.get("timestamp", 0) < CACHE_TTL:
                    return data.get("result")
            except Exception:
                pass

        try:
            time.sleep(0.6)  # NVD rate limit
            resp = requests.get(f"{NVD_API_URL}?cveId={cve_id}", timeout=15)
            if resp.status_code == 200:
                items = resp.json().get("vulnerabilities", [])
                if items:
                    cve_data = items[0].get("cve", {})
                    descriptions = cve_data.get("descriptions", [])
                    desc = ""
                    for d in descriptions:
                        if d.get("lang") == "en":
                            desc = d.get("value", "")
                            break

                    cwes = []
                    for weakness in cve_data.get("weaknesses", []):
                        for wd in weakness.get("description", []):
                            cwe_id = wd.get("value", "")
                            if cwe_id.startswith("CWE-"):
                                cwes.append({"id": cwe_id, "name": None})

                    result = {"description": desc, "cwes": cwes}
                    with open(nvd_cache_key, "w") as f:
                        json.dump({"timestamp": time.time(), "result": result}, f)
                    return result
        except Exception as e:
            logger.debug("NVD fetch failed for %s: %s", cve_id, e)

        return None

    # ---- Cache ----

    def _cache_key(self, package, version, ecosystem):
        raw = f"{ecosystem}:{package}:{version}"
        h = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return os.path.join(self.cache_dir, f"{h}.json")

    def _read_cache(self, package, version, ecosystem):
        path = self._cache_key(package, version, ecosystem)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r") as f:
                data = json.load(f)
            if (
                data.get("schema_version") == CACHE_SCHEMA_VERSION
                and time.time() - data.get("timestamp", 0) < CACHE_TTL
            ):
                return data["vulns"]
        except Exception:
            pass
        return None

    def _write_cache(self, package, version, ecosystem, vulns):
        path = self._cache_key(package, version, ecosystem)
        try:
            with open(path, "w") as f:
                json.dump({
                    "schema_version": CACHE_SCHEMA_VERSION,
                    "timestamp": time.time(),
                    "vulns": vulns,
                }, f)
        except Exception as e:
            logger.debug("Cache write error: %s", e)

    def _throttle(self):
        elapsed = time.time() - self._last_call
        if elapsed < RATE_LIMIT_DELAY:
            time.sleep(RATE_LIMIT_DELAY - elapsed)
        self._last_call = time.time()
