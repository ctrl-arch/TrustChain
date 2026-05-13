"""
TrustChain - Dependency Graph Builder
Constructs directed dependency graphs, computes graph metrics,
and calculates blast radius for each dependency.

Graph Impact formula:
  normalized(0.5 * downstream_count + 0.3 * centrality + 0.2 * depth)
"""

import logging
import networkx as nx

logger = logging.getLogger("trustchain.graph")


class GraphBuilder:
    """Builds dependency graph and computes blast radius metrics."""

    def build(self, dependencies, root_label="root"):
        """
        Build a directed graph from dependency list.
        Returns graph data structure and blast radius for each dependency.
        """
        G = nx.DiGraph()

        # Add root project node
        G.add_node("root", depth=0, type="root", risk_score=0, cve_count=0, vulnerability_count=0, version="", label=root_label)

        # Add all dependency nodes
        dep_map = {}
        for dep in dependencies:
            node_id = dep["name"]
            dep_map[node_id] = dep
            G.add_node(
                node_id,
                depth=dep.get("depth", 0),
                type="dependency",
                risk_score=0,
                priority_score=0,
                cve_count=0,
                vulnerability_count=0,
                version=dep.get("version", ""),
            )

        # Add edges
        for dep in dependencies:
            node_id = dep["name"]
            parents = dep.get("parents") or []
            introduced_by = dep.get("introduced_by")
            if introduced_by and introduced_by not in parents:
                parents.append(introduced_by)

            added_edge = False
            for parent in parents:
                if parent in dep_map and parent != node_id:
                    G.add_edge(parent, node_id)
                    added_edge = True

            if dep.get("depth", 0) == 0 or not added_edge:
                G.add_edge("root", node_id)

        # Compute graph metrics
        nodes = []
        edges = []
        blast_radii = {}

        # Betweenness centrality
        try:
            bc = nx.betweenness_centrality(G)
        except Exception:
            bc = {n: 0 for n in G.nodes()}

        # Compute component values and raw graph impact values for normalization
        max_reach = 1
        reach_map = {}
        for n in G.nodes():
            descendants = len(nx.descendants(G, n))
            reach_map[n] = descendants
            if descendants > max_reach:
                max_reach = descendants

        max_bc = max(bc.values()) if bc and max(bc.values()) > 0 else 1

        # Max depth for depth normalization
        max_depth = max((dep.get("depth", 0) for dep in dependencies), default=1)
        if max_depth <= 0:
            max_depth = 1

        raw_impact = {}
        max_raw = 0
        for node_id in G.nodes():
            if node_id == "root":
                continue
            dep = dep_map.get(node_id, {})
            raw = (
                0.5 * reach_map.get(node_id, 0) +
                0.3 * bc.get(node_id, 0) +
                0.2 * dep.get("depth", 0)
            )
            raw_impact[node_id] = raw
            if raw > max_raw:
                max_raw = raw
        if max_raw <= 0:
            max_raw = 1

        for node_id in G.nodes():
            if node_id == "root":
                continue

            dep = dep_map.get(node_id, {})
            downstream = reach_map.get(node_id, 0)
            centrality = bc.get(node_id, 0)
            depth = dep.get("depth", 0)

            downstream_norm = (downstream / max_reach) * 100 if max_reach > 0 else 0
            centrality_norm = (centrality / max_bc) * 100 if max_bc > 0 else 0
            depth_norm = (depth / max_depth) * 100 if max_depth > 0 else 0
            blast_score = round((raw_impact.get(node_id, 0) / max_raw) * 100, 1)

            blast_level = "Low"
            if blast_score >= 75:
                blast_level = "Critical"
            elif blast_score >= 50:
                blast_level = "High"
            elif blast_score >= 25:
                blast_level = "Medium"

            if blast_level in ("Critical", "High"):
                interpretation = "This dependency has high blast radius because it affects many downstream components or sits on important graph paths."
            elif blast_level == "Medium":
                interpretation = "This dependency has moderate blast radius because it affects multiple downstream components."
            else:
                interpretation = "This dependency has low blast radius because it has limited downstream reach and low graph centrality."
            explanation = (
                f"Downstream reach is {downstream} package(s). "
                f"Centrality is {centrality:.4f}, meaning the dependency "
                "sits on more dependency paths when the value is higher. "
                f"Depth contributes {depth_norm:.1f}% of the normalized depth signal. "
                f"{interpretation}"
            )

            blast_radii[node_id] = {
                "reach": downstream,
                "reach_score": round(downstream_norm, 1),
                "centrality": round(centrality, 4),
                "centrality_score": round(centrality_norm, 1),
                "depth_factor": depth,
                "depth_score": round(depth_norm, 1),
                "score": blast_score,
                "level": blast_level,
                "explanation": explanation,
                "interpretation": interpretation,
            }

            nodes.append({
                "id": node_id,
                "label": node_id,
                "version": dep.get("version", ""),
                "depth": depth,
                "type": "dependency",
                "risk_score": 0,
                "risk_level": "Low",
                "priority_score": 0,
                "effective_priority": 0,
                "priority_cap": 100,
                "priority_reason": "",
                "cve_count": 0,
                "vulnerability_count": 0,
                "blast_radius": blast_score,
                "is_root": False,
            })

        nodes.insert(0, {
            "id": "root",
            "label": root_label or "root",
            "version": "",
            "depth": 0,
            "type": "root",
            "risk_score": 0,
            "risk_level": "Low",
            "priority_score": 0,
            "effective_priority": 0,
            "priority_cap": 100,
            "priority_reason": "",
            "cve_count": 0,
            "vulnerability_count": 0,
            "blast_radius": 0,
            "is_root": True,
        })

        # Build edges list, including the project root.
        for u, v in G.edges():
            edges.append({"source": u, "target": v})

        return {
            "nodes": nodes,
            "edges": edges,
            "blast_radii": blast_radii,
        }

    def update_node_risk(
        self,
        graph_data,
        dep_name,
        risk_score,
        risk_level,
        cve_count,
        vulnerability_count=None,
        priority_score=None,
        priority_cap=100,
        priority_reason="",
    ):
        """Update graph node with risk information after scoring."""
        for node in graph_data["nodes"]:
            if node["id"] == dep_name:
                node["risk_score"] = risk_score
                node["risk_level"] = risk_level
                node["priority_score"] = priority_score if priority_score is not None else risk_score
                node["effective_priority"] = node["priority_score"]
                node["priority_cap"] = priority_cap
                node["priority_reason"] = priority_reason
                node["cve_count"] = cve_count
                node["vulnerability_count"] = vulnerability_count if vulnerability_count is not None else cve_count
                break
