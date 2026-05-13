"""
TrustChain - Provenance Engine
Tracks full dependency paths, multiple parents, manifest file and line numbers.
Provides complete provenance data for each dependency in the graph.
"""

import os
import re
import logging

logger = logging.getLogger("trustchain.provenance")
ROOT_NODE = "root"


class ProvenanceEngine:
    """Computes full dependency provenance including paths, parents, and manifest locations."""

    def compute(self, dependencies, repo_dir=None):
        """
        Compute provenance for all dependencies.

        Args:
            dependencies: list of dependency dicts from scanner
            repo_dir: path to cloned repo (for manifest line lookups)

        Returns:
            dict mapping dep_name -> provenance dict
        """
        dep_map = {}
        for dep in dependencies:
            name = dep["name"]
            dep_map[name] = dep

        # Build reverse adjacency: child -> [parents]
        parents_map = {}
        for dep in dependencies:
            name = dep["name"]
            parents = list(dep.get("parents") or [])
            parent = dep.get("introduced_by")
            if parent and parent not in parents:
                parents.append(parent)
            for parent in parents:
                if parent and parent in dep_map and parent != name:
                    parents_map.setdefault(name, [])
                    if parent not in parents_map[name]:
                        parents_map[name].append(parent)

        # Find all direct deps (roots)
        direct_deps = {dep["name"] for dep in dependencies if dep.get("depth", 0) == 0}

        # Compute manifest line numbers if repo_dir provided
        manifest_lines = {}
        if repo_dir:
            manifest_lines = self._find_manifest_lines(dependencies, repo_dir)

        results = {}
        for dep in dependencies:
            name = dep["name"]
            depth = dep.get("depth", 0)
            is_direct = depth == 0

            # Compute all paths from root to this dependency
            all_paths = self._find_all_paths(name, parents_map, direct_deps)

            # Get parent list
            parent_list = parents_map.get(name, [])

            # Manifest info
            manifest = dep.get("manifest", "")
            manifest_line = manifest_lines.get(name)
            if manifest_line is None and all_paths:
                for path in all_paths:
                    root_dep = path[1] if len(path) > 1 and path[0] == ROOT_NODE else None
                    if root_dep and root_dep in manifest_lines:
                        manifest_line = manifest_lines[root_dep]
                        manifest = dep_map.get(root_dep, {}).get("manifest", manifest) or manifest
                        break

            results[name] = {
                "is_direct": is_direct,
                "introduced_by": parent_list if parent_list else ([ROOT_NODE] if is_direct else []),
                "dependency_paths": all_paths if all_paths else [[ROOT_NODE, name]],
                "manifest_file": manifest,
                "manifest_line": manifest_line,
                "depth": depth,
            }

        return results

    def _find_all_paths(self, target, parents_map, direct_deps, max_paths=None):
        """Find all paths from any root (direct dep) down to the target dependency."""
        paths = []

        def backtrack(current, path, visited):
            if max_paths and len(paths) >= max_paths:
                return
            if current in visited:
                return
            next_visited = visited | {current}

            if current in direct_deps:
                full_path = [ROOT_NODE] + list(reversed(path + [current]))
                paths.append(full_path)

            parents = parents_map.get(current, [])
            if not parents:
                if current not in direct_deps:
                    full_path = [ROOT_NODE] + list(reversed(path + [current]))
                    if full_path not in paths:
                        paths.append(full_path)
                return

            for parent in parents:
                backtrack(parent, path + [current], next_visited)

        backtrack(target, [], set())
        deduped = []
        for path in paths:
            if path not in deduped:
                deduped.append(path)
        return deduped if deduped else [[ROOT_NODE, target]]

    def _find_manifest_lines(self, dependencies, repo_dir):
        """Search manifest files for line numbers where dependencies are declared."""
        line_map = {}

        # Group deps by manifest
        by_manifest = {}
        for dep in dependencies:
            manifest = dep.get("manifest", "")
            if manifest and dep.get("depth", 0) == 0:
                by_manifest.setdefault(manifest, []).append(dep["name"])

        for manifest, dep_names in by_manifest.items():
            filepath = os.path.join(repo_dir, manifest)
            if not os.path.isfile(filepath):
                continue

            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()

                for dep_name in dep_names:
                    # Normalize for matching
                    search_names = [
                        dep_name,
                        dep_name.replace("-", "_"),
                        dep_name.replace("_", "-"),
                    ]

                    for line_num, line in enumerate(lines, 1):
                        line_lower = line.lower().strip()
                        for sname in search_names:
                            if sname.lower() in line_lower:
                                line_map[dep_name] = line_num
                                break
                        if dep_name in line_map:
                            break
            except Exception as e:
                logger.debug("Error reading manifest %s: %s", manifest, e)

        return line_map
