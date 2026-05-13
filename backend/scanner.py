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

# Registry metadata resolution is guarded to prevent runaway registry walks.
# Lockfiles remain authoritative and are parsed as complete graphs.
MAX_DEPTH = 20
REGISTRY_TIMEOUT = 10
DEPENDENCY_SCOPE = "dependency"


class RepoScanner:
    """Scans a GitHub repository for dependencies across ecosystems."""

    def _dep_key(self, ecosystem, name):
        return f"{ecosystem}:{name.lower()}"

    def _normalize_dep(self, dep):
        dep = dict(dep)
        dep["name"] = dep.get("name", "").lower().replace("_", "-") if dep.get("ecosystem") == "PyPI" else dep.get("name", "").lower()
        dep["version"] = dep.get("version") or "latest"
        dep["version_spec"] = dep.get("version_spec") or "*"
        dep["ecosystem"] = dep.get("ecosystem") or "PyPI"
        dep["environment"] = DEPENDENCY_SCOPE
        dep["depth"] = int(dep.get("depth") or 0)
        dep["introduced_by"] = dep.get("introduced_by")
        parents = dep.get("parents") or []
        if dep.get("introduced_by") and dep["introduced_by"] not in parents:
            parents.append(dep["introduced_by"])
        dep["parents"] = [p for p in dict.fromkeys(parents) if p and p != "direct"]
        dep["manifest"] = dep.get("manifest") or ""
        return dep

    def _dedupe_dependencies(self, dependencies):
        """Merge duplicate package entries while preserving all known parents."""
        merged = {}
        for raw in dependencies:
            dep = self._normalize_dep(raw)
            key = self._dep_key(dep["ecosystem"], dep["name"])
            existing = merged.get(key)
            if not existing:
                merged[key] = dep
                continue

            if existing.get("version") in ("", "latest") and dep.get("version") not in ("", "latest"):
                existing["version"] = dep["version"]
                existing["version_spec"] = dep.get("version_spec") or existing.get("version_spec", "*")

            if dep.get("depth", 0) < existing.get("depth", 0):
                existing["depth"] = dep["depth"]
                existing["introduced_by"] = dep.get("introduced_by")
                if dep.get("manifest"):
                    existing["manifest"] = dep["manifest"]

            for parent in dep.get("parents", []):
                if parent not in existing["parents"]:
                    existing["parents"].append(parent)

            if not existing.get("manifest") and dep.get("manifest"):
                existing["manifest"] = dep["manifest"]

        return sorted(merged.values(), key=lambda d: (d.get("depth", 0), d.get("ecosystem", ""), d.get("name", "")))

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

        return {
            "name": repo_name,
            "owner": owner,
            "full_name": f"{owner}/{repo_name}",
            "url": repo_url,
            "description": "",
            "environment": "",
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
            pyproject = os.path.join(work_dir, "pyproject.toml")
            deps.extend(self._parse_poetry_lock(poetry_lock, pyproject if os.path.isfile(pyproject) else None))
            return deps

        # Fall back to manifest files
        req_path = os.path.join(work_dir, "requirements.txt")
        if os.path.isfile(req_path):
            deps.extend(self._parse_requirements_file(req_path))

        req_dev = os.path.join(work_dir, "requirements-dev.txt")
        if os.path.isfile(req_dev):
            deps.extend(self._parse_requirements_file(req_dev))

        pyproject = os.path.join(work_dir, "pyproject.toml")
        if os.path.isfile(pyproject):
            deps.extend(self._parse_pyproject(pyproject))

        pipfile = os.path.join(work_dir, "Pipfile")
        if os.path.isfile(pipfile) and not deps:
            deps.extend(self._parse_pipfile(pipfile))

        return deps

    def _parse_requirements_file(self, filepath):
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
                            "environment": DEPENDENCY_SCOPE,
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
                        "environment": DEPENDENCY_SCOPE,
                        "depth": 0,
                        "introduced_by": None,
                        "manifest": "pyproject.toml",
                    })
                except InvalidRequirement:
                    continue

            for group_deps in project.get("optional-dependencies", {}).values():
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
                            "environment": DEPENDENCY_SCOPE,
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
                version_spec = spec if isinstance(spec, str) else spec.get("version", "*")
                version = self._pipfile_exact_version(version_spec)
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": version_spec if isinstance(version_spec, str) else str(version_spec),
                    "ecosystem": "PyPI",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile",
                })

            for name, spec in data.get("dev-packages", {}).items():
                version_spec = spec if isinstance(spec, str) else spec.get("version", "*")
                version = self._pipfile_exact_version(version_spec)
                deps.append({
                    "name": name.lower().replace("_", "-"),
                    "version": version or "latest",
                    "version_spec": version_spec if isinstance(version_spec, str) else str(version_spec),
                    "ecosystem": "PyPI",
                    "environment": DEPENDENCY_SCOPE,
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
                    "environment": DEPENDENCY_SCOPE,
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
                    "environment": DEPENDENCY_SCOPE,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "Pipfile.lock",
                })
        except Exception as e:
            logger.warning("Error parsing Pipfile.lock: %s", e)
        return deps

    def _parse_poetry_lock(self, filepath, pyproject_path=None):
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

            direct_names = set()
            if pyproject_path and os.path.isfile(pyproject_path):
                direct_names = self._read_pyproject_direct_names(pyproject_path)

            package_rows = data.get("package", [])
            parent_map = {}
            package_by_name = {}

            for pkg in package_rows:
                name = pkg.get("name", "").lower().replace("_", "-")
                if not name:
                    continue
                package_by_name[name] = pkg
                for child in self._poetry_dependency_names(pkg.get("dependencies", {})):
                    parent_map.setdefault(child, set()).add(name)

            if not direct_names:
                depended_on = set(parent_map.keys())
                direct_names = {name for name in package_by_name if name not in depended_on}
                if not direct_names:
                    direct_names = set(package_by_name.keys())

            depths = {name: 0 for name in direct_names}
            queue = list(direct_names)
            while queue:
                parent = queue.pop(0)
                parent_depth = depths[parent]
                pkg = package_by_name.get(parent, {})
                for child in self._poetry_dependency_names(pkg.get("dependencies", {})):
                    if child not in package_by_name:
                        continue
                    next_depth = parent_depth + 1
                    if child not in depths or next_depth < depths[child]:
                        depths[child] = next_depth
                        queue.append(child)

            for pkg in package_rows:
                name = pkg.get("name", "").lower().replace("_", "-")
                if not name:
                    continue
                version = pkg.get("version", "latest")
                depth = depths.get(name, 1 if name not in direct_names else 0)
                parents = sorted(parent_map.get(name, set()))
                deps.append({
                    "name": name,
                    "version": version,
                    "version_spec": f"=={version}",
                    "ecosystem": "PyPI",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": depth,
                    "introduced_by": parents[0] if depth > 0 and parents else None,
                    "parents": parents if depth > 0 else [],
                    "manifest": "pyproject.toml" if name in direct_names else "poetry.lock",
                })
        except Exception as e:
            logger.warning("Error parsing poetry.lock: %s", e)
        return deps

    def _read_pyproject_direct_names(self, filepath):
        try:
            try:
                import tomli as tomllib
            except ImportError:
                import tomllib

            with open(filepath, "rb") as f:
                data = tomllib.load(f)
            names = set()
            project = data.get("project", {})
            for dep_str in project.get("dependencies", []):
                try:
                    req = Requirement(dep_str)
                    names.add(req.name.lower().replace("_", "-"))
                except InvalidRequirement:
                    continue

            poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            for name in poetry_deps:
                if name.lower() != "python":
                    names.add(name.lower().replace("_", "-"))
            return names
        except Exception:
            return set()

    def _poetry_dependency_names(self, dependencies):
        if not dependencies:
            return []
        if isinstance(dependencies, list):
            values = dependencies
        elif isinstance(dependencies, dict):
            values = dependencies.keys()
        else:
            values = []
        out = []
        for name in values:
            normalized = str(name).lower().replace("_", "-")
            if normalized and normalized != "python":
                out.append(normalized)
        return out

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
                version = self._npm_exact_version(ver_spec)
                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": ver_spec,
                    "ecosystem": "npm",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "package.json",
                })

            for name, ver_spec in pkg.get("devDependencies", {}).items():
                version = self._npm_exact_version(ver_spec)
                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": ver_spec,
                    "ecosystem": "npm",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "package.json",
                })
        except Exception as e:
            logger.warning("Error parsing package.json: %s", e)

        return deps

    def _parse_npm_lockfile(self, lock_path, pkg_path):
        try:
            with open(pkg_path, "r", encoding="utf-8") as f:
                pkg = json.load(f)
            with open(lock_path, "r", encoding="utf-8") as f:
                lock = json.load(f)

            if lock.get("packages"):
                return self._parse_npm_lockfile_v2(lock, pkg)
            if lock.get("dependencies"):
                return self._parse_npm_lockfile_v1(lock, pkg)
        except Exception as e:
            logger.warning("Error parsing package-lock.json: %s", e)
        return []

    def _parse_npm_lockfile_v2(self, lock, pkg):
        """Parse package-lock v2/v3 packages into dependency nodes and edges."""
        packages = lock.get("packages", {})
        root_info = packages.get("", {})
        direct_names = {
            n.lower()
            for n in (
                list((root_info.get("dependencies") or pkg.get("dependencies", {})).keys())
                + list((root_info.get("devDependencies") or pkg.get("devDependencies", {})).keys())
            )
        }

        def package_name(path):
            return path.split("node_modules/")[-1].lower()

        def resolve_child_key(parent_key, child_name):
            child_name = child_name.lower()
            current = parent_key
            while True:
                candidate = f"{current}/node_modules/{child_name}" if current else f"node_modules/{child_name}"
                if candidate in packages:
                    return candidate
                if not current or "/node_modules/" not in current:
                    break
                current = current.rsplit("/node_modules/", 1)[0]
            top_level = f"node_modules/{child_name}"
            if top_level in packages:
                return top_level
            suffix = f"/node_modules/{child_name}"
            for key in packages:
                if key.endswith(suffix):
                    return key
            return None

        key_to_name = {key: package_name(key) for key in packages if key}
        parents = {name: set() for name in key_to_name.values()}
        direct_keys = []

        for direct in direct_names:
            dkey = resolve_child_key("", direct)
            if dkey:
                direct_keys.append(dkey)

        for parent_key, info in packages.items():
            if not parent_key:
                continue
            parent_name = key_to_name.get(parent_key)
            for child in (info.get("dependencies") or {}).keys():
                child_key = resolve_child_key(parent_key, child)
                if child_key and child_key in key_to_name and parent_name:
                    parents.setdefault(key_to_name[child_key], set()).add(parent_name)

        depths = {}
        queue = []
        for key in direct_keys:
            name = key_to_name.get(key)
            if name:
                depths[name] = 0
                queue.append(name)

        adjacency = {}
        for child, parent_names in parents.items():
            for parent in parent_names:
                adjacency.setdefault(parent, set()).add(child)

        while queue:
            parent = queue.pop(0)
            for child in adjacency.get(parent, set()):
                next_depth = depths[parent] + 1
                if child not in depths or next_depth < depths[child]:
                    depths[child] = next_depth
                    queue.append(child)

        deps = []
        seen_names = set()
        for key, info in packages.items():
            if not key:
                continue
            name = key_to_name[key]
            if name in seen_names:
                continue
            seen_names.add(name)
            is_direct = name in direct_names
            depth = 0 if is_direct else depths.get(name, 1)
            parent_list = sorted(parents.get(name, set()))
            deps.append({
                "name": name,
                "version": info.get("version", "latest"),
                "version_spec": f"=={info.get('version', 'latest')}",
                "ecosystem": "npm",
                "environment": DEPENDENCY_SCOPE,
                "depth": depth,
                "introduced_by": parent_list[0] if depth > 0 and parent_list else None,
                "parents": parent_list if depth > 0 else [],
                "manifest": "package.json" if is_direct else "package-lock.json",
            })

        return self._dedupe_dependencies(deps)

    def _parse_npm_lockfile_v1(self, lock, pkg):
        """Parse package-lock v1 nested dependencies."""
        direct_names = {n.lower() for n in pkg.get("dependencies", {}).keys()} | {n.lower() for n in pkg.get("devDependencies", {}).keys()}
        deps_by_name = {}

        def upsert(name, info, depth, parent=None):
            name = name.lower()
            dep = deps_by_name.get(name)
            parent_list = [] if parent is None else [parent]
            candidate = {
                "name": name,
                "version": info.get("version", "latest") if isinstance(info, dict) else "latest",
                "version_spec": f"=={info.get('version', 'latest')}" if isinstance(info, dict) else "*",
                "ecosystem": "npm",
                "environment": DEPENDENCY_SCOPE,
                "depth": depth,
                "introduced_by": parent,
                "parents": parent_list,
                "manifest": "package.json" if depth == 0 else "package-lock.json",
            }
            if not dep:
                deps_by_name[name] = candidate
            else:
                if depth < dep["depth"]:
                    dep.update(candidate)
                for p in parent_list:
                    if p not in dep["parents"]:
                        dep["parents"].append(p)

        def walk(items, depth, parent=None):
            for name, info in (items or {}).items():
                lname = name.lower()
                upsert(lname, info, depth, parent)
                child_items = {}
                if isinstance(info, dict):
                    child_items = info.get("dependencies") or {}
                walk(child_items, depth + 1, lname)

        top_level = {}
        for name, info in (lock.get("dependencies") or {}).items():
            lname = name.lower()
            if lname in direct_names:
                top_level[name] = info
        walk(top_level or lock.get("dependencies", {}), 0, None)

        return self._dedupe_dependencies(deps_by_name.values())

    # ---- Java parsing ----

    def _parse_java(self, work_dir):
        deps = []
        pom_path = os.path.join(work_dir, "pom.xml")
        if os.path.isfile(pom_path):
            direct = self._parse_pom(pom_path)
            tree_deps = self._parse_maven_dependency_tree(work_dir)
            deps.extend(tree_deps or direct)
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
                if not artifact_id:
                    continue

                name = f"{group_id}:{artifact_id}" if group_id else artifact_id

                # Skip version placeholders
                if version and version.startswith("${"):
                    version = "latest"

                deps.append({
                    "name": name.lower(),
                    "version": version or "latest",
                    "version_spec": version or "*",
                    "ecosystem": "Maven",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": 0,
                    "introduced_by": None,
                    "manifest": "pom.xml",
                })
        except Exception as e:
            logger.warning("Error parsing pom.xml: %s", e)
        return deps

    def _parse_maven_dependency_tree(self, work_dir):
        """Use Maven's resolver when available to capture transitive dependencies."""
        try:
            result = subprocess.run(
                ["mvn", "-q", "dependency:tree", "-DoutputType=text"],
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if result.returncode != 0:
                return []

            deps = []
            stack = {}
            for raw in result.stdout.splitlines():
                line = raw.replace("[INFO]", "").rstrip()
                if "+-" not in line and "\\-" not in line:
                    continue

                marker = "+-" if "+-" in line else "\\-"
                marker_idx = line.find(marker)
                prefix = line[:marker_idx]
                depth = prefix.count("|  ") + prefix.count("   ")
                coords = line[marker_idx + 2:].strip()
                parts = coords.split(":")
                if len(parts) < 4:
                    continue

                group_id, artifact_id = parts[0], parts[1]
                version = parts[3] if len(parts) >= 4 else "latest"
                name = f"{group_id}:{artifact_id}".lower()
                parent = stack.get(depth - 1) if depth > 0 else None

                deps.append({
                    "name": name,
                    "version": version or "latest",
                    "version_spec": version or "*",
                    "ecosystem": "Maven",
                    "environment": DEPENDENCY_SCOPE,
                    "depth": depth,
                    "introduced_by": parent,
                    "parents": [parent] if parent else [],
                    "manifest": "pom.xml",
                })
                stack[depth] = name

            return self._dedupe_dependencies(deps)
        except Exception as e:
            logger.debug("Maven dependency tree unavailable: %s", e)
            return []

    # ---- Transitive resolution ----

    def _resolve_transitives(self, direct_deps):
        all_deps = self._dedupe_dependencies(direct_deps)
        by_key = {self._dep_key(dep["ecosystem"], dep["name"]): dep for dep in all_deps}

        queue = [d for d in all_deps if d.get("depth", 0) == 0]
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
                child_name = child_name.lower().replace("_", "-") if current["ecosystem"] == "PyPI" else child_name.lower()
                key = self._dep_key(current["ecosystem"], child_name)
                next_depth = current["depth"] + 1
                existing = by_key.get(key)

                if existing:
                    if current["name"] != existing["name"] and current["name"] not in existing["parents"]:
                        existing["parents"].append(current["name"])
                    if next_depth < existing.get("depth", MAX_DEPTH + 1):
                        existing["depth"] = next_depth
                        existing["introduced_by"] = current["name"]
                        existing["manifest"] = current.get("manifest", existing.get("manifest", ""))
                        queue.append(existing)
                    continue

                child = self._normalize_dep({
                    "name": child_name,
                    "version": child_ver or "latest",
                    "version_spec": child_ver or "*",
                    "ecosystem": current["ecosystem"],
                    "environment": DEPENDENCY_SCOPE,
                    "depth": next_depth,
                    "introduced_by": current["name"],
                    "parents": [current["name"]],
                    "manifest": current.get("manifest", ""),
                })
                all_deps.append(child)
                by_key[key] = child
                queue.append(child)

        return self._dedupe_dependencies(all_deps)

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
            return [(n.lower(), self._npm_exact_version(v)) for n, v in dep_map.items()]
        except Exception:
            return []

    # ---- Helpers ----

    def _pinned_version(self, specifier):
        spec_str = str(specifier)
        if not spec_str:
            return None
        lower_bound = None
        for spec in specifier:
            if spec.operator == "==":
                return str(spec.version).rstrip(".*")
            if spec.operator in (">=", "~=") and lower_bound is None:
                lower_bound = str(spec.version).rstrip(".*")
        return lower_bound

    def _pipfile_exact_version(self, spec):
        if not spec or not isinstance(spec, str):
            return None
        value = spec.strip()
        if value.startswith("=="):
            return value[2:].strip()
        if value.startswith(">="):
            return value[2:].split(",", 1)[0].strip()
        if value.startswith("~="):
            return value[2:].split(",", 1)[0].strip()
        return None

    def _npm_exact_version(self, spec):
        if not spec or not isinstance(spec, str):
            return None
        value = spec.strip()
        if not value:
            return None
        if any(value.startswith(prefix) for prefix in ("^", "~", ">", "<", "=", "*", "x", "X")):
            return None
        if any(token in value for token in (" ", "||", "*", "x", "X")):
            return None
        if value.startswith(("git+", "git://", "http://", "https://", "file:")):
            return None
        return value
