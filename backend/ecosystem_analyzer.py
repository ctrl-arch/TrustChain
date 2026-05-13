"""
TrustChain - Ecosystem Signals Analyzer
Collects maintenance, popularity, and community signals from package registries and GitHub.
"""

import logging
import requests
from datetime import datetime, timezone

logger = logging.getLogger("trustchain.ecosystem")

REGISTRY_TIMEOUT = 10
DORMANT_THRESHOLD_DAYS = 365
LOW_ADOPTION_STARS = 50


def normalize_license(value):
    """Normalize registry/GitHub license metadata to a string or None."""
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
            normalized = normalize_license(item)
            if normalized and normalized not in parts:
                parts.append(normalized)
        return ", ".join(parts) if parts else None
    return str(value)


class EcosystemAnalyzer:

    def __init__(self, github_token=None):
        self._cache = {}
        self._github_token = github_token

    def analyze(self, package, ecosystem):
        cache_key = f"{ecosystem}:{package}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        signals = {
            "stars": None,
            "forks": None,
            "contributors": None,
            "commit_frequency": None,
            "open_issues": None,
            "open_prs": None,
            "last_commit": None,
            "last_release_days_ago": None,
            "maintainer_count": None,
            "total_releases": None,
            "license": None,
            "has_readme": False,
            "has_contributing": False,
            "is_dormant": False,
            "single_maintainer": False,
            "low_adoption": False,
            "release_anomaly": False,
            "details": [],
            "maintainer_activity_score": 0,
            "contributor_distribution_score": 0,
            "version_hygiene_score": 0,
            "release_cadence_score": 0,
        }

        github_url = None

        if ecosystem == "PyPI":
            github_url = self._analyze_pypi(package, signals)
        elif ecosystem == "npm":
            github_url = self._analyze_npm(package, signals)

        if github_url:
            self._analyze_github(github_url, signals)

        # Compute sub-scores for risk calculation
        self._compute_subscores(signals)

        self._cache[cache_key] = signals
        return signals

    def _analyze_pypi(self, package, signals):
        github_url = None
        try:
            url = f"https://pypi.org/pypi/{package}/json"
            resp = requests.get(url, timeout=REGISTRY_TIMEOUT)
            if resp.status_code != 200:
                return None

            data = resp.json()
            info = data.get("info", {})
            releases = data.get("releases", {})

            # Maintainer count
            author = info.get("author", "")
            maintainer = info.get("maintainer", "")
            unique_people = set()
            if author:
                unique_people.add(author.strip().lower())
            if maintainer:
                unique_people.add(maintainer.strip().lower())

            signals["maintainer_count"] = len(unique_people) if unique_people else None
            if signals["maintainer_count"] == 1:
                signals["single_maintainer"] = True
                signals["details"].append("Registry metadata lists one maintainer")

            # License
            signals["license"] = normalize_license(info.get("license", None))

            # Release history
            release_dates = []
            for ver, files in releases.items():
                for f in files:
                    upload = f.get("upload_time_iso_8601") or f.get("upload_time", "")
                    if upload:
                        try:
                            dt = datetime.fromisoformat(upload.replace("Z", "+00:00"))
                            release_dates.append(dt)
                        except Exception:
                            pass
                        break

            signals["total_releases"] = len(releases)

            if release_dates:
                release_dates.sort()
                latest = release_dates[-1]
                now = datetime.now(timezone.utc)
                days_old = (now - latest).days
                signals["last_release_days_ago"] = days_old

                if days_old > DORMANT_THRESHOLD_DAYS:
                    signals["is_dormant"] = True
                    signals["details"].append(f"No release in {days_old} days (dormancy risk)")

                if len(release_dates) >= 5:
                    recent_30d = sum(1 for d in release_dates if (now - d).days <= 30)
                    if recent_30d >= 5:
                        signals["release_anomaly"] = True
                        signals["details"].append(f"{recent_30d} releases in last 30 days (unusual burst)")

            # GitHub URL
            project_urls = info.get("project_urls") or {}
            for label, url_val in project_urls.items():
                if "github.com" in (url_val or ""):
                    github_url = url_val
                    break

            if not github_url:
                home_page = info.get("home_page", "") or ""
                if "github.com" in home_page:
                    github_url = home_page

        except Exception as e:
            logger.debug("PyPI analysis failed for %s: %s", package, e)

        return github_url

    def _analyze_npm(self, package, signals):
        github_url = None
        try:
            url = f"https://registry.npmjs.org/{package}"
            resp = requests.get(url, timeout=REGISTRY_TIMEOUT)
            if resp.status_code != 200:
                return None

            data = resp.json()

            # Maintainer count
            maintainers = data.get("maintainers", [])
            signals["maintainer_count"] = len(maintainers) if maintainers else None
            if len(maintainers) == 1:
                signals["single_maintainer"] = True
                signals["details"].append("Registry metadata lists one npm maintainer")

            # License
            signals["license"] = normalize_license(data.get("license", None))

            # Release history
            time_map = data.get("time", {})
            release_dates = []
            for ver, ts in time_map.items():
                if ver in ("created", "modified"):
                    continue
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    release_dates.append(dt)
                except Exception:
                    pass

            signals["total_releases"] = len(release_dates)

            if release_dates:
                release_dates.sort()
                latest = release_dates[-1]
                now = datetime.now(timezone.utc)
                days_old = (now - latest).days
                signals["last_release_days_ago"] = days_old

                if days_old > DORMANT_THRESHOLD_DAYS:
                    signals["is_dormant"] = True
                    signals["details"].append(f"No release in {days_old} days (dormancy risk)")

            # GitHub URL
            repo_info = data.get("repository", {})
            repo_url = repo_info.get("url", "") if isinstance(repo_info, dict) else ""
            if "github.com" in repo_url:
                github_url = repo_url

        except Exception as e:
            logger.debug("npm analysis failed for %s: %s", package, e)

        return github_url

    def _analyze_github(self, url, signals):
        """Fetch detailed GitHub metrics for the package repository."""
        try:
            clean = url.replace("git+", "").replace("git://", "https://")
            clean = clean.replace("ssh://", "https://").replace(".git", "").rstrip("/")
            if "github.com" not in clean:
                return

            parts = clean.split("github.com/")[-1].split("/")
            if len(parts) < 2:
                return

            owner, repo = parts[0], parts[1]
            api_base = f"https://api.github.com/repos/{owner}/{repo}"

            headers = {"Accept": "application/vnd.github.v3+json"}
            if self._github_token:
                headers["Authorization"] = f"token {self._github_token}"

            # Repository info
            resp = requests.get(api_base, timeout=10, headers=headers)
            if resp.status_code != 200:
                return

            repo_data = resp.json()
            signals["stars"] = repo_data.get("stargazers_count", 0)
            signals["forks"] = repo_data.get("forks_count", 0)
            signals["open_issues"] = repo_data.get("open_issues_count", 0)
            signals["has_readme"] = True  # If repo exists, usually has README
            signals["license"] = normalize_license(repo_data.get("license")) or signals["license"]

            if signals["stars"] and signals["stars"] < LOW_ADOPTION_STARS:
                signals["low_adoption"] = True
                signals["details"].append(f"Low GitHub stars ({signals['stars']})")

            last_push = repo_data.get("pushed_at", "")
            if last_push:
                signals["last_commit"] = last_push

            # Contributors count
            try:
                resp_c = requests.get(f"{api_base}/contributors?per_page=1&anon=0", timeout=8, headers=headers)
                if resp_c.status_code == 200:
                    link = resp_c.headers.get("Link", "")
                    if 'rel="last"' in link:
                        import re
                        match = re.search(r'page=(\d+)>; rel="last"', link)
                        if match:
                            signals["contributors"] = int(match.group(1))
                    else:
                        signals["contributors"] = len(resp_c.json())
            except Exception:
                pass

            # Commit frequency (last 90 days)
            try:
                resp_commits = requests.get(f"{api_base}/stats/participation", timeout=8, headers=headers)
                if resp_commits.status_code == 200:
                    weekly = resp_commits.json().get("all", [])
                    if weekly:
                        recent = weekly[-13:]  # Last ~90 days
                        signals["commit_frequency"] = sum(recent)
            except Exception:
                pass

            # Open PRs
            try:
                resp_prs = requests.get(f"{api_base}/pulls?state=open&per_page=1", timeout=8, headers=headers)
                if resp_prs.status_code == 200:
                    link = resp_prs.headers.get("Link", "")
                    if 'rel="last"' in link:
                        import re
                        match = re.search(r'page=(\d+)>; rel="last"', link)
                        if match:
                            signals["open_prs"] = int(match.group(1))
                    else:
                        signals["open_prs"] = len(resp_prs.json())
            except Exception:
                pass

            # Contributing guidelines
            try:
                resp_cont = requests.get(f"{api_base}/community/profile", timeout=8, headers=headers)
                if resp_cont.status_code == 200:
                    files = resp_cont.json().get("files", {})
                    signals["has_contributing"] = files.get("contributing") is not None
            except Exception:
                pass

        except Exception as e:
            logger.debug("GitHub analysis failed for %s: %s", url, e)

    def _compute_subscores(self, signals):
        """Compute normalized sub-scores (0-100) for risk calculation."""

        # Maintainer Activity (0-100, higher = more risk)
        activity_score = 0
        if signals["is_dormant"]:
            activity_score += 50
        if signals.get("commit_frequency") is not None:
            if signals["commit_frequency"] == 0:
                activity_score += 30
            elif signals["commit_frequency"] < 10:
                activity_score += 15
        if signals.get("last_release_days_ago") is not None:
            if signals["last_release_days_ago"] > 180:
                activity_score += 20
        signals["maintainer_activity_score"] = min(activity_score, 100)

        # Contributor Distribution (0-100, higher = more risk)
        dist_score = 0
        if signals["single_maintainer"]:
            dist_score += 60
        mc = signals.get("maintainer_count")
        if mc is not None:
            if mc <= 1:
                dist_score += 20
            elif mc <= 3:
                dist_score += 10
        contrib = signals.get("contributors") or 0
        if contrib < 5:
            dist_score += 20
        elif contrib < 20:
            dist_score += 10
        signals["contributor_distribution_score"] = min(dist_score, 100)

        # Version Hygiene (0-100, higher = more risk)
        hygiene_score = 0
        releases = signals.get("total_releases") or 0
        if releases < 5:
            hygiene_score += 40
        elif releases < 10:
            hygiene_score += 20
        if signals["release_anomaly"]:
            hygiene_score += 30
        days = signals.get("last_release_days_ago") or 0
        if days > 365:
            hygiene_score += 30
        elif days > 180:
            hygiene_score += 15
        signals["version_hygiene_score"] = min(hygiene_score, 100)

        # Release Cadence (0-100, higher = more risk)
        cadence_score = 0
        if releases == 0:
            cadence_score = 80
        elif releases < 3:
            cadence_score = 50
        elif releases < 10:
            cadence_score = 20
        if signals["is_dormant"]:
            cadence_score += 20
        signals["release_cadence_score"] = min(cadence_score, 100)
