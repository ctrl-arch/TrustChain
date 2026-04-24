"""
TrustChain - Provenance Engine
Tracks full dependency paths, multiple parents, manifest file and line numbers.
Provides complete provenance data for each dependency in the graph.
"""

import os
import re
import logging

logger = logging.getLogger("trustchain.provenance")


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
        # Build adjacency: parent -> [children]
        children_map = {}
        dep_map = {}
        for dep in dependencies:
            name = dep["name"]
            dep_map[name] = dep
            parent = dep.get("introduced_by")
            if parent and parent in {d["name"] for d in dependencies}:
                children_map.setdefault(parent, []).append(name)

        # Build reverse adjacency: child -> [parents]
        parents_map = {}
        for dep in dependencies:
            name = dep["name"]
            parent = dep.get("introduced_by")
            if parent and parent in dep_map:
                parents_map.setdefault(name, []).append(parent)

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

            results[name] = {
                "is_direct": is_direct,
                "introduced_by": parent_list if parent_list else (["direct"] if is_direct else []),
                "dependency_paths": all_paths if all_paths else [[name]],
                "manifest_file": manifest,
                "manifest_line": manifest_line,
                "depth": depth,
            }

        return results

    def _find_all_paths(self, target, parents_map, direct_deps, max_paths=5):
        """Find all paths from any root (direct dep) down to the target dependency."""
        if target in direct_deps:
            return [[target]]

        paths = []
        visited = set()

        def backtrack(current, path):
            if len(paths) >= max_paths:
                return
            if current in visited:
                return
            visited.add(current)

            if current in direct_deps:
                # We reached a root
                full_path = list(reversed(path + [current]))
                paths.append(full_path)
                visited.discard(current)
                return

            parents = parents_map.get(current, [])
            if not parents:
                # Orphan node -- just show it
                full_path = list(reversed(path + [current]))
                paths.append(full_path)
                visited.discard(current)
                return

            for parent in parents:
                backtrack(parent, path + [current])

            visited.discard(current)

        backtrack(target, [])
        return paths if paths else [[target]]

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
