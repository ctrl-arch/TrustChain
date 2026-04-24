"""
TrustChain - Repository Scanner
Handles repo cloning, manifest detection, dependency parsing,
and transitive dependency resolution with provenance tracking.
"""

import os
import json
import shutil
import tempfile
import subprocess
import logging
import requests as http_requests
from packaging.requirements import Requirement, InvalidRequirement

logger = logging.getLogger("trustchain.scanner")

MAX_DEPTH = 3
REGISTRY_TIMEOUT = 10


class RepoScanner:
    """Scans a GitHub repository for dependencies across ecosystems."""

    def scan(self, repo_url, pat=None):
        work_dir = tempfile.mkdtemp(prefix="trustchain_scan_")
        clone_target = os.path.join(work_dir, "repo")

        try:
            self._clone(repo_url, clone_target, pat)
            metadata = self._build_metadata(clone_target, repo_url)

            direct_deps = []

            py_deps = self._parse_python(clone_target)
            direct_deps.extend(py_deps)

            npm_deps = self._parse_npm(clone_target)
            direct_deps.extend(npm_deps)

            java_deps = self._parse_java(clone_target)
            direct_deps.extend(java_deps)

            envs = set(d["environment"] for d in direct_deps)
            if "production" in envs and "development" in envs:
                metadata["environment"] = "mixed"
            elif "development" in envs:
                metadata["environment"] = "development"
            else:
                metadata["environment"] = "production"

            ecosystems = list(set(d["ecosystem"] for d in direct_deps))
            metadata["ecosystems"] = ecosystems

            all_deps = self._resolve_transitives(direct_deps)
            return {"metadata": metadata, "dependencies": all_deps}
        finally:
            if os.path.exists(work_dir):
                try:
                    def _force_remove(func, path, excinfo):
                        os.chmod(path, 0o777)
                        func(path)
                    shutil.rmtree(work_dir, onerror=_force_remove)
                except Exception:
                    pass

    # ---- Cloning ----

    def _clone(self, repo_url, dest, pat=None):
        url = repo_url
        if pat:
            url = repo_url.replace("https://", f"https://{pat}@")

        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, dest],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        if result.returncode != 0:
            err = result.stderr or "Unknown git error"
            if pat:
                err = err.replace(pat, "[REDACTED]")
            raise RuntimeError(f"Clone failed: {err.strip()}")

    # ---- Metadata ----

    def _build_metadata(self, work_dir, repo_url):
        parts = repo_url.rstrip("/").rstrip(".git").split("/")
        repo_name = parts[-1] if parts else "unknown"
        owner = parts[-2] if len(parts) >= 2 else "unknown"

        description = ""
        for name in ["README.md", "readme.md", "README.rst", "README.txt", "README"]:
            rpath = os.path.join(work_dir, name)
            if os.path.isfile(rpath):
                try:
                    with open(rpath, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f.readlines()[:10]:
                            txt = line.strip().lstrip("#").strip()
                            if txt and len(txt) > 10:
                                description = txt[:200]
                                break
                except Exception:
                    pass
                break

        return {
            "name": repo_name,
            "owner": owner,
            "full_name": f"{owner}/{repo_name}",
            "url": repo_url,
            "description": description,
            "environment": "production",
            "ecosystems": [],
        }

    # ---- Python parsing ----

    def _parse_python(self, work_dir):
        deps = []

        # Check for lockfiles first
        pipfile_lock = os.path.join(work_dir, "Pipfile.lock")
        poetry_lock = os.path.join(work_dir, "poetry.lock")

        if os.path.isfile(pipfile_lock):
            deps.extend(self._parse_pipfile_lock(pipfile_lock))
            return deps

        if os.path.isfile(poetry_lock):
            deps.extend(self._parse_poetry_lock(poetry_lock))
            return deps

        # Fall back to manifest files
        req_path = os.path.join(work_dir, "requirements.txt")
        if os.path.isfile(req_path):
            deps.extend(self._parse_requirements_file(req_path, "production"))

        req_dev = os.path.join(work_dir, "requirements-dev.txt")
        if os.path.isfile(req_dev):
            deps.extend(self._parse_requirements_file(req_dev, "development"))

        pyproject = os.path.join(work_dir, "pyproject.toml")
        if os.path.isfile(pyproject):
            deps.extend(self._parse_pyproject(pyproject))

        pipfile = os.path.join(work_dir, "Pipfile")
        if os.path.isfile(pipfile) and not deps:
            deps.extend(self._parse_pipfile(pipfile))

        return deps

    def _parse_requirements_file(self, filepath, environment):
        deps = []
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or line.startswith("-"):
                        continue
                    if "://" in line or line.startswith("."):
                        continue
                    try:
                        req = Requirement(line)
                        name = req.name.lower().replace("_", "-")
                        version = self._pinned_version(req.specifier)
                        deps.append({
                            "name": name,
                            "version": version or "latest",
                            "version_spec": str(req.specifier) or "*",
                            "ecosystem": "PyPI",
                            "environment": environment,
                            "depth": 0,
                            "introduced_by": None,
                            "manifest": os.path.basename(filepath),
                        })
                    except InvalidRequirement:
                        continue
        except Exception as e:
            logger.warning("Error reading %s: %s", filepath, e)
        return deps

    def _parse_pyproject(self, filepath):
        deps = []
        try:
            import tomli as tomllib
        except ImportError:
            try:
                import tomllib
            except ImportError:
                logger.warning("No TOML parser available, skipping pyproject.toml")
                return deps

        try:
            with open(filepath, "rb") as f:
                data = tomllib.load(f)

            project = data.get("project", {})

            for dep_str in project.get("dependencies", []):
                try:
                    req = Requirement(dep_str)
                    name = req.name.lower().replace("_", "-")
                    version = self._pinned_version(req.specifier)
                    deps.append({
                        "name": name,
                        "version": version or "latest",
                        "version_spec": str(req.specifier) or "*",
                        "ecosystem": "PyPI",
                        "environment": "production",
                        "depth": 0,
                        "introduced_by": None,
                        "manifest": "pyproject.toml",
                    })
                except InvalidRequirement:
                    continue

            for group, group_deps in project.get("optional-dependencies", {}).items():
                env = "development" if any(k in group.lower() for k in ["dev", "test"]) else "production"
                for dep_str in group_deps:
                    try:
                        req = Requirement(dep_str)
                        name = req.name.lower().replace("_", "-")
                        version = self._pinned_version(req.specifier)
                        deps.append({
                            "name": name,
                            "version": version or "latest",
                            "version_spec": str(req.specifier) or "*",
                            "ecosystem": "PyPI",
                            "environment": env,
                            "depth": 0,
                            "introduced_by": None,
                            "manifest": "pyproject.toml",
                        })
                    except InvalidRequirement:
                        continue
        except Exception as e:
            logger.warning("Error parsing pyproject.toml: %s", e)
        return deps

    def _parse_pipfile(self, filepath):
        deps = []
        try:
            import tomli as tomllib
        except ImportError:
            try:
                import tomllib
            except ImportError:
                return deps

        try:
            with open(filepath, "rb") as f:
                data = tomllib.load(f)

            for name, spec in data.get("packages", {}).items():
                version = spec if isinstance(spec, str) else spec.get("version", "*")
                version = version.lstrip("=~<>! ")
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": spec if isinstance(spec, str) else str(spec),
                    "ecosystem": "PyPI",
                    "environment": "production",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile",
                })

            for name, spec in data.get("dev-packages", {}).items():
                version = spec if isinstance(spec, str) else spec.get("version", "*")
                version = version.lstrip("=~<>! ")
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": spec if isinstance(spec, str) else str(spec),
                    "ecosystem": "PyPI",
                    "environment": "development",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile",
                })
        except Exception as e:
            logger.warning("Error parsing Pipfile: %s", e)
        return deps

    def _parse_pipfile_lock(self, filepath):
        deps = []
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            for name, info in data.get("default", {}).items():
                version = info.get("version", "").lstrip("=")
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": info.get("version", "*"),
                    "ecosystem": "PyPI",
                    "environment": "production",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile.lock",
                })

            for name, info in data.get("develop", {}).items():
                version = info.get("version", "").lstrip("=")
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": info.get("version", "*"),
                    "ecosystem": "PyPI",
                    "environment": "development",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile.lock",
                })
        except Exception as e:
            logger.warning("Error parsing Pipfile.lock: %s", e)
        return deps

    def _parse_poetry_lock(self, filepath):
        deps = []
        try:
            import tomli as tomllib
        except ImportError:
            try:
                import tomllib
            except ImportError:
                return deps

        try:
            with open(filepath, "rb") as f:
                data = tomllib.load(f)

            for pkg in data.get("package", []):
                name = pkg.get("name", "").lower().replace("_", "-")
                version = pkg.get("version", "latest")
                category = pkg.get("category", "main")
                env = "development" if category == "dev" else "production"
                deps.append({
                    "name": name,
                    "version": version,
                    "version_spec": f"=={version}",
                    "ecosystem": "PyPI",
                    "environment": env,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "poetry.lock",
                })
        except Exception as e:
            logger.warning("Error parsing poetry.lock: %s", e)
        return deps

    # ---- npm parsing ----

    def _parse_npm(self, work_dir):
        deps = []

        # Prioritize lockfile
        lock_path = os.path.join(work_dir, "package-lock.json")
        pkg_path = os.path.join(work_dir, "package.json")

        if os.path.isfile(lock_path) and os.path.isfile(pkg_path):
            return self._parse_npm_lockfile(lock_path, pkg_path)

        if not os.path.isfile(pkg_path):
            return deps

        try:
            with open(pkg_path, "r", encoding="utf-8") as f:
                pkg = json.load(f)

            for name, ver_spec in pkg.get("dependencies", {}).items():
                version = ver_spec.lstrip("^~>=<! ")
                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": ver_spec,
                    "ecosystem": "npm",
                    "environment": "production",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "package.json",
                })

            for name, ver_spec in pkg.get("devDependencies", {}).items():
                version = ver_spec.lstrip("^~>=<! ")
                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": ver_spec,
                    "ecosystem": "npm",
                    "environment": "development",
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "package.json",
                })
        except Exception as e:
            logger.warning("Error parsing package.json: %s", e)

        return deps

    def _parse_npm_lockfile(self, lock_path, pkg_path):
        deps = []
        try:
            with open(pkg_path, "r", encoding="utf-8") as f:
                pkg = json.load(f)
            with open(lock_path, "r", encoding="utf-8") as f:
                lock = json.load(f)

            prod_names = set(pkg.get("dependencies", {}).keys())
            dev_names = set(pkg.get("devDependencies", {}).keys())

            packages = lock.get("packages", {})
            for key, info in packages.items():
                if not key or key == "":
                    continue
                name = key.replace("node_modules/", "").split("node_modules/")[-1]
                version = info.get("version", "latest")
                is_dev = info.get("dev", False)

                if name.lower() in {n.lower() for n in prod_names}:
                    env = "production"
                    dep_type = 0
                elif name.lower() in {n.lower() for n in dev_names}:
                    env = "development"
                    dep_type = 0
                else:
                    env = "development" if is_dev else "production"
                    dep_type = 1

                deps.append({
                    "name": name.lower(),
                    "version": version,
                    "version_spec": f"=={version}",
                    "ecosystem": "npm",
                    "environment": env,
                    "depth": dep_type,
                    "introduced_by": None if dep_type == 0 else "lockfile",
                    "manifest": "package-lock.json",
                })
        except Exception as e:
            logger.warning("Error parsing package-lock.json: %s", e)
        return deps

    # ---- Java parsing ----

    def _parse_java(self, work_dir):
        deps = []
        pom_path = os.path.join(work_dir, "pom.xml")
        if os.path.isfile(pom_path):
            deps.extend(self._parse_pom(pom_path))
        return deps

    def _parse_pom(self, filepath):
        deps = []
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(filepath)
            root = tree.getroot()

            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"

            for dep_elem in root.iter(f"{ns}dependency"):
                group_id = dep_elem.findtext(f"{ns}groupId", "")
                artifact_id = dep_elem.findtext(f"{ns}artifactId", "")
                version = dep_elem.findtext(f"{ns}version", "latest")
                scope = dep_elem.findtext(f"{ns}scope", "compile")

                if not artifact_id:
                    continue

                name = f"{group_id}:{artifact_id}" if group_id else artifact_id
                env = "development" if scope in ("test", "provided") else "production"

                # Skip version placeholders
                if version and version.startswith("${"):
                    version = "latest"

                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": version or "*",
                    "ecosystem": "Maven",
                    "environment": env,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "pom.xml",
                })
        except Exception as e:
            logger.warning("Error parsing pom.xml: %s", e)
        return deps

    # ---- Transitive resolution ----

    def _resolve_transitives(self, direct_deps):
        all_deps = list(direct_deps)
        seen = set()
        for dep in direct_deps:
            seen.add(f"{dep['ecosystem']}:{dep['name']}")

        queue = [d for d in direct_deps if d["depth"] == 0]
        while queue:
            current = queue.pop(0)
            if current["depth"] >= MAX_DEPTH:
                continue

            children = []
            if current["ecosystem"] == "PyPI":
                children = self._pypi_deps(current["name"], current["version"])
            elif current["ecosystem"] == "npm":
                children = self._npm_deps(current["name"], current["version"])

            for child_name, child_ver in children:
                key = f"{current['ecosystem']}:{child_name}"
                if key in seen:
                    continue
                seen.add(key)

                child = {
                    "name": child_name,
                    "version": child_ver or "latest",
                    "version_spec": child_ver or "*",
                    "ecosystem": current["ecosystem"],
                    "environment": current["environment"],
                    "depth": current["depth"] + 1,
                    "introduced_by": current["name"],
                    "manifest": current["manifest"],
                }
                all_deps.append(child)
                queue.append(child)

        return all_deps

    def _pypi_deps(self, package, version):
        try:
            if version and version != "latest":
                url = f"https://pypi.org/pypi/{package}/{version}/json"
            else:
                url = f"https://pypi.org/pypi/{package}/json"
            resp = http_requests.get(url, timeout=REGISTRY_TIMEOUT)
            if resp.status_code != 200:
                return []
            requires = resp.json().get("info", {}).get("requires_dist") or []
            out = []
            for req_str in requires:
                try:
                    req = Requirement(req_str)
                    if req.marker and "extra" in str(req.marker):
                        continue
                    name = req.name.lower().replace("_", "-")
                    ver = self._pinned_version(req.specifier)
                    out.append((name, ver))
                except InvalidRequirement:
                    continue
            return out
        except Exception:
            return []

    def _npm_deps(self, package, version):
        try:
            if version and version != "latest":
                url = f"https://registry.npmjs.org/{package}/{version}"
            else:
                url = f"https://registry.npmjs.org/{package}/latest"
            resp = http_requests.get(url, timeout=REGISTRY_TIMEOUT)
            if resp.status_code != 200:
                return []
            dep_map = resp.json().get("dependencies", {})
            return [(n.lower(), v.lstrip("^~>=<! ")) for n, v in dep_map.items()]
        except Exception:
            return []

    # ---- Helpers ----

    def _pinned_version(self, specifier):
        spec_str = str(specifier)
        if not spec_str:
            return None
        for spec in specifier:
            if spec.operator == "==":
                return str(spec.version).rstrip(".*")
        for spec in specifier:
            if spec.operator in (">=", "~="):
                return str(spec.version)
        return None
