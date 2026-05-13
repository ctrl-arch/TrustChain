"""
TrustChain - Reachability Engine
Static import analysis to determine if dependencies are actually used in code.
Scans source files for import/require statements and maps them to dependencies.
"""

import os
import re
import logging

logger = logging.getLogger("trustchain.reachability")

# File extensions to scan per ecosystem
SCAN_EXTENSIONS = {
    "PyPI": {".py"},
    "npm": {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"},
    "Maven": {".java", ".kt", ".scala"},
}

# Directories to skip during scanning
SKIP_DIRS = {
    "node_modules", ".git", "__pycache__", ".tox", ".venv", "venv",
    "env", ".env", "dist", "build", ".eggs", "*.egg-info",
    ".mypy_cache", ".pytest_cache", ".cache", "target", ".gradle",
}

# Max files to scan to avoid extremely long processing
MAX_FILES = 2000

USAGE_LABELS = {
    "runtime_used": "Used in Application",
    "test_only": "Used in Tests",
    "unused": "Not Used",
    "unknown": "Unknown",
}

USAGE_TOOLTIPS = {
    "runtime_used": "Static analysis found imports in application source files.",
    "test_only": "Static analysis found imports only in test files.",
    "unused": "Static analysis did not find imports for this dependency.",
    "unknown": "Static analysis could not determine usage for this dependency.",
}


class ReachabilityEngine:
    """Analyzes source code to determine if dependencies are reachable (actually used)."""

    def analyze(self, repo_dir, dependencies):
        """
        Analyze all dependencies for reachability within a cloned repository.

        Args:
            repo_dir: path to cloned repo root
            dependencies: list of dependency dicts with 'name' and 'ecosystem' keys

        Returns:
            dict mapping dep_name -> {reachable, status, usage: [{file, line}]}
        """
        results = {}

        # Group dependencies by ecosystem
        by_ecosystem = {}
        for dep in dependencies:
            eco = dep.get("ecosystem", "PyPI")
            by_ecosystem.setdefault(eco, []).append(dep)

        # Collect source files grouped by ecosystem
        source_files = self._collect_source_files(repo_dir)

        for eco, deps in by_ecosystem.items():
            extensions = SCAN_EXTENSIONS.get(eco, set())
            relevant_files = []
            for ext in extensions:
                relevant_files.extend(source_files.get(ext, []))

            if not relevant_files:
                for dep in deps:
                    status = "unknown"
                    results[dep["name"]] = {
                        "reachable": None,
                        "status": status,
                        "display_label": USAGE_LABELS[status],
                        "tooltip": USAGE_TOOLTIPS[status],
                        "usage": [],
                        "reason": "No source files found for ecosystem",
                    }
                continue

            # Build import patterns for each dependency
            for dep in deps:
                dep_name = dep["name"]
                try:
                    usage = self._find_usage(dep_name, eco, relevant_files, repo_dir)
                    if usage:
                        status = self._classify_usage(usage)
                        results[dep_name] = {
                            "reachable": status == "runtime_used",
                            "status": status,
                            "display_label": USAGE_LABELS[status],
                            "tooltip": USAGE_TOOLTIPS[status],
                            "usage": usage,
                            "reason": self._usage_reason(status, usage),
                        }
                    else:
                        status = "unused"
                        results[dep_name] = {
                            "reachable": False,
                            "status": status,
                            "display_label": USAGE_LABELS[status],
                            "tooltip": USAGE_TOOLTIPS[status],
                            "usage": [],
                            "reason": "No imports found in source code",
                        }
                except Exception as e:
                    logger.debug("Reachability check failed for %s: %s", dep_name, e)
                    status = "unknown"
                    results[dep_name] = {
                        "reachable": None,
                        "status": status,
                        "display_label": USAGE_LABELS[status],
                        "tooltip": USAGE_TOOLTIPS[status],
                        "usage": [],
                        "reason": f"Analysis error: {str(e)}",
                    }

        return results

    def _collect_source_files(self, repo_dir):
        """Walk repo directory and collect source files grouped by extension."""
        files_by_ext = {}
        file_count = 0

        for root, dirs, files in os.walk(repo_dir):
            # Filter out skip directories
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")]

            for fname in files:
                if file_count >= MAX_FILES:
                    return files_by_ext

                _, ext = os.path.splitext(fname)
                if ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".scala"}:
                    filepath = os.path.join(root, fname)
                    files_by_ext.setdefault(ext, []).append(filepath)
                    file_count += 1

        return files_by_ext

    def _find_usage(self, dep_name, ecosystem, files, repo_dir):
        """Search for import/require statements matching a dependency name."""
        usage = []
        patterns = self._build_patterns(dep_name, ecosystem)

        if not patterns:
            return usage

        for filepath in files:
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_num, line in enumerate(f, 1):
                        for pattern in patterns:
                            if pattern.search(line):
                                # Get relative path from repo root
                                rel_path = os.path.relpath(filepath, repo_dir)
                                rel_path = rel_path.replace("\\", "/")
                                usage.append({
                                    "file": rel_path,
                                    "line": line_num,
                                    "snippet": line.strip()[:120],
                                })
                                break  # Only count once per line
            except Exception:
                continue

            # Limit usage results per dependency
            if len(usage) >= 20:
                break

        return usage

    def _classify_usage(self, usage):
        """Classify usage based on whether imports appear in runtime or test files."""
        if not usage:
            return "unused"
        has_runtime = any(not self._is_test_path(item.get("file", "")) for item in usage)
        return "runtime_used" if has_runtime else "test_only"

    def _usage_reason(self, status, usage):
        count = len(usage or [])
        if status == "runtime_used":
            runtime_count = sum(1 for item in usage if not self._is_test_path(item.get("file", "")))
            return f"Found {runtime_count} runtime import(s) and {count - runtime_count} test import(s)"
        if status == "test_only":
            return f"Found {count} import(s), all in test files"
        if status == "unused":
            return "No imports found in source code"
        return "Usage analysis was inconclusive"

    def _is_test_path(self, rel_path):
        path = (rel_path or "").replace("\\", "/").lower()
        parts = [p for p in path.split("/") if p]
        filename = parts[-1] if parts else path
        if any(part in {"test", "tests", "__tests__", "spec", "specs"} for part in parts):
            return True
        if filename.startswith("test_") or filename.endswith("_test.py"):
            return True
        if any(filename.endswith(suffix) for suffix in (".test.js", ".test.jsx", ".test.ts", ".test.tsx", ".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx")):
            return True
        return False

    def _build_patterns(self, dep_name, ecosystem):
        """Build regex patterns to detect import of a dependency."""
        patterns = []

        if ecosystem == "PyPI":
            # Python import patterns
            # Normalize: requests-toolbelt -> requests_toolbelt
            module_name = dep_name.replace("-", "_").replace(".", "_").lower()

            # Also handle common aliases: python-dateutil -> dateutil
            alt_names = [module_name]
            if module_name.startswith("python_"):
                alt_names.append(module_name[7:])
            if module_name.startswith("py"):
                alt_names.append(module_name[2:])

            # Some well-known package-to-module mappings
            pkg_map = {
                "pillow": "PIL",
                "scikit_learn": "sklearn",
                "pyyaml": "yaml",
                "beautifulsoup4": "bs4",
                "python_dateutil": "dateutil",
                "attrs": "attr",
                "pymysql": "pymysql",
                "opencv_python": "cv2",
                "opencv_python_headless": "cv2",
            }
            mapped = pkg_map.get(module_name)
            if mapped:
                alt_names.append(mapped.lower())

            for name in alt_names:
                # import name / import name.sub
                patterns.append(re.compile(
                    rf'^\s*import\s+{re.escape(name)}(\s|,|\.|\s*$)', re.IGNORECASE
                ))
                # from name import ...
                patterns.append(re.compile(
                    rf'^\s*from\s+{re.escape(name)}(\s|\.|$)', re.IGNORECASE
                ))

        elif ecosystem == "npm":
            # JavaScript/TypeScript import patterns
            # Handle scoped packages: @scope/pkg
            escaped = re.escape(dep_name)

            # require('pkg') or require("pkg")
            patterns.append(re.compile(
                rf"""require\s*\(\s*['"]({escaped})['"/]"""
            ))
            # import ... from 'pkg' or import ... from "pkg"
            patterns.append(re.compile(
                rf"""from\s+['"]({escaped})['"/]"""
            ))
            # import 'pkg' (side-effect import)
            patterns.append(re.compile(
                rf"""import\s+['"]({escaped})['"/]"""
            ))
            # Dynamic import: import('pkg')
            patterns.append(re.compile(
                rf"""import\s*\(\s*['"]({escaped})['"/]"""
            ))

        elif ecosystem == "Maven":
            # Java import patterns
            # Group:artifact -> look for import group.* or import artifact.*
            parts = dep_name.split(":")
            if len(parts) == 2:
                group_id = parts[0]
                # Convert group.id to import pattern
                patterns.append(re.compile(
                    rf'^\s*import\s+{re.escape(group_id)}\.', re.IGNORECASE
                ))
            else:
                patterns.append(re.compile(
                    rf'^\s*import\s+.*{re.escape(dep_name)}', re.IGNORECASE
                ))

        return patterns
