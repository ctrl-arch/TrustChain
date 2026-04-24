"""
TrustChain - Dependency Graph Builder
Constructs directed dependency graphs, computes graph metrics,
and calculates blast radius for each dependency.

Graph Impact formula:
  0.5 * downstream_count + 0.3 * centrality + 0.2 * depth
All values normalized to 0-100.
"""

import logging
import networkx as nx

logger = logging.getLogger("trustchain.graph")


class GraphBuilder:
    """Builds dependency graph and computes blast radius metrics."""

    def build(self, dependencies):
        """
        Build a directed graph from dependency list.
        Returns graph data structure and blast radius for each dependency.
        """
        G = nx.DiGraph()

        # Add root project node
        G.add_node("__ROOT__", depth=0, type="root", risk_score=0, cve_count=0, version="")

        # Add all dependency nodes
        dep_map = {}
        for dep in dependencies:
            node_id = dep["name"]
            dep_map[node_id] = dep
            G.add_node(
                node_id,
                depth=dep.get("depth", 0),
                type=dep.get("environment", "production"),
                risk_score=0,
                cve_count=0,
                version=dep.get("version", ""),
            )

        # Add edges
        for dep in dependencies:
            node_id = dep["name"]
            introduced_by = dep.get("introduced_by")
            if introduced_by and introduced_by in dep_map:
                G.add_edge(introduced_by, node_id)
            elif dep.get("depth", 0) == 0:
                G.add_edge("__ROOT__", node_id)

        # Compute graph metrics
        nodes = []
        edges = []
        blast_radii = {}

        # Betweenness centrality
        try:
            bc = nx.betweenness_centrality(G)
        except Exception:
            bc = {n: 0 for n in G.nodes()}

        # Compute max values for normalization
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
        if max_depth == 0:
            max_depth = 1

        for node_id in G.nodes():
            if node_id == "__ROOT__":
                continue

            dep = dep_map.get(node_id, {})
            downstream = reach_map.get(node_id, 0)
            centrality = bc.get(node_id, 0)
            depth = dep.get("depth", 0)

            # Normalize metrics (0-100)
            # Downstream: linear normalization
            downstream_norm = (downstream / max_reach) * 100 if max_reach > 0 else 0

            # Centrality: linear normalization
            centrality_norm = (centrality / max_bc) * 100 if max_bc > 0 else 0

            # Depth: inverted (shallower = more impact)
            # depth 0 -> 100, depth max -> 0
            depth_norm = max(0, (1.0 - depth / max_depth)) * 100 if max_depth > 0 else 100

            # Graph Impact / Blast Radius:
            # 0.5 * downstream + 0.3 * centrality + 0.2 * depth
            blast_score = round(
                0.5 * downstream_norm + 0.3 * centrality_norm + 0.2 * depth_norm,
                1
            )

            blast_level = "Low"
            if blast_score >= 75:
                blast_level = "Critical"
            elif blast_score >= 50:
                blast_level = "High"
            elif blast_score >= 25:
                blast_level = "Medium"

            blast_radii[node_id] = {
                "reach": downstream,
                "reach_score": round(downstream_norm, 1),
                "centrality": round(centrality, 4),
                "centrality_score": round(centrality_norm, 1),
                "depth_factor": depth,
                "depth_score": round(depth_norm, 1),
                "score": blast_score,
                "level": blast_level,
            }

            nodes.append({
                "id": node_id,
                "label": node_id,
                "version": dep.get("version", ""),
                "depth": depth,
                "type": dep.get("environment", "production"),
                "risk_score": 0,
                "risk_level": "Low",
                "cve_count": 0,
                "blast_radius": blast_score,
                "is_root": depth == 0,
            })

        # Build edges list (excluding ROOT)
        for u, v in G.edges():
            if u == "__ROOT__":
                continue
            edges.append({"source": u, "target": v})

        return {
            "nodes": nodes,
            "edges": edges,
            "blast_radii": blast_radii,
        }

    def update_node_risk(self, graph_data, dep_name, risk_score, risk_level, cve_count):
        """Update graph node with risk information after scoring."""
        for node in graph_data["nodes"]:
            if node["id"] == dep_name:
                node["risk_score"] = risk_score
                node["risk_level"] = risk_level
                node["cve_count"] = cve_count
                break
