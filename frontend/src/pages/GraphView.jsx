import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { getGraph, getResults } from '../api';
import CytoscapeComponent from 'react-cytoscapejs';

export default function GraphView() {
    const [graphData, setGraphData] = useState(null);
    const [results, setResults] = useState(null);
    const [loading, setLoading] = useState(true);
    const [selectedNode, setSelectedNode] = useState(null);
    const [highlightPath, setHighlightPath] = useState([]);
    const [filterRisk, setFilterRisk] = useState('all');
    const cyRef = useRef(null);
    const navigate = useNavigate();

    useEffect(() => {
        Promise.all([getGraph(), getResults()]).then(([g, r]) => {
            setGraphData(g);
            setResults(r);
            setLoading(false);
        }).catch(() => setLoading(false));
    }, []);

    if (loading) return <div style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>Loading graph...</div>;
    if (!graphData || !graphData.nodes || graphData.nodes.length === 0) {
        return <div style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>No graph data available. Run a scan first.</div>;
    }

    const getRiskColor = (level) => {
        if (level === 'Critical') return '#ef4444';
        if (level === 'High') return '#f97316';
        if (level === 'Medium') return '#eab308';
        return '#22c55e';
    };

    const getNodeSize = (node) => {
        if (node.is_root) return 42;
        const base = 24;
        const boost = (node.blast_radius || 0) / 10;
        return Math.max(base, Math.min(base + boost, 50));
    };

    const priorityLevel = (score = 0) => {
        if (score >= 75) return 'Critical';
        if (score >= 50) return 'High';
        if (score >= 25) return 'Medium';
        return 'Low';
    };

    const depByName = new Map((results?.dependencies || []).map(dep => [dep.name, dep]));
    const selectedEdgeIds = new Set();
    const selectedPathNodes = new Set(highlightPath);
    const addPathEdges = (paths) => {
        (paths || []).forEach(path => {
            for (let i = 0; i < path.length - 1; i += 1) {
                selectedEdgeIds.add(`${path[i]}->${path[i + 1]}`);
            }
        });
    };
    if (selectedNode?.paths) addPathEdges(selectedNode.paths);

    // Build Cytoscape elements
    const elements = [];

    // Filter nodes by risk level
    const filteredNodeIds = new Set();
    graphData.nodes.forEach(n => {
        if (filterRisk === 'all' ||
            n.is_root ||
            (filterRisk === 'vulnerable' && (n.vulnerability_count || n.cve_count) > 0) ||
            (filterRisk === 'critical' && (n.priority_score || 0) >= 75) ||
            (filterRisk === 'high' && (n.priority_score || 0) >= 50)) {
            filteredNodeIds.add(n.id);
        }
    });

    graphData.nodes.forEach(n => {
        const isHighlighted = selectedPathNodes.has(n.id);
        const isFiltered = filteredNodeIds.has(n.id);
        const opacity = filterRisk === 'all' ? 1 : (isFiltered ? 1 : 0.15);
        const vulnerabilityCount = n.vulnerability_count || n.cve_count || 0;
        const effectivePriority = n.priority_score ?? n.risk_score ?? 0;
        const effectiveLevel = priorityLevel(effectivePriority);

        elements.push({
            data: {
                id: n.id,
                label: n.label.length > 20 ? n.label.substring(0, 20) + '...' : n.label,
                fullLabel: n.label,
                riskLevel: n.risk_level,
                riskScore: n.risk_score,
                priorityLevel: effectiveLevel,
                priorityScore: effectivePriority,
                priorityReason: n.priority_reason || '',
                cveCount: n.cve_count,
                vulnerabilityCount,
                depth: n.depth,
                blastRadius: n.blast_radius || 0,
                isRoot: n.is_root,
                version: n.version,
                bgColor: n.is_root ? '#818cf8' : getRiskColor(effectiveLevel),
                nodeSize: getNodeSize(n),
                opacity: opacity,
                borderWidth: isHighlighted ? 4 : (vulnerabilityCount > 0 || effectiveLevel === 'High' || effectiveLevel === 'Critical' ? 3 : 1),
                borderColor: isHighlighted ? '#818cf8' : (vulnerabilityCount > 0 ? '#ef4444' : (effectiveLevel === 'High' || effectiveLevel === 'Critical' ? '#f97316' : 'rgba(255,255,255,0.1)')),
            },
        });
    });

    graphData.edges.forEach(e => {
        const isHighlighted = selectedEdgeIds.has(`${e.source}->${e.target}`);
        const sourceVisible = filterRisk === 'all' || filteredNodeIds.has(e.source);
        const targetVisible = filterRisk === 'all' || filteredNodeIds.has(e.target);

        elements.push({
            data: {
                source: e.source,
                target: e.target,
                lineColor: isHighlighted ? '#818cf8' : 'rgba(255,255,255,0.08)',
                width: isHighlighted ? 3 : 1,
                opacity: (sourceVisible || targetVisible) ? 0.7 : 0.05,
            },
        });
    });

    const stylesheet = [
        {
            selector: 'node',
            style: {
                'background-color': 'data(bgColor)',
                'label': 'data(label)',
                'width': 'data(nodeSize)',
                'height': 'data(nodeSize)',
                'font-size': '9px',
                'font-family': 'Inter, sans-serif',
                'color': '#94a3b8',
                'text-outline-width': 1.5,
                'text-outline-color': '#0a0e1a',
                'text-valign': 'bottom',
                'text-margin-y': 6,
                'border-width': 'data(borderWidth)',
                'border-color': 'data(borderColor)',
                'opacity': 'data(opacity)',
                'overlay-opacity': 0,
            },
        },
        {
            selector: 'edge',
            style: {
                'width': 'data(width)',
                'line-color': 'data(lineColor)',
                'target-arrow-color': 'data(lineColor)',
                'target-arrow-shape': 'triangle',
                'arrow-scale': 0.6,
                'curve-style': 'bezier',
                'opacity': 'data(opacity)',
            },
        },
        {
            selector: 'node:selected',
            style: {
                'border-width': 4,
                'border-color': '#818cf8',
                'overlay-opacity': 0,
            },
        },
    ];

    const handleNodeTap = (evt) => {
        const node = evt.target;
        const nodeId = node.data('id');
        const fullLabel = node.data('fullLabel');
        const dep = depByName.get(nodeId);
        const paths = dep?.provenance?.dependency_paths?.length
            ? dep.provenance.dependency_paths
            : [[nodeId]];
        const pathNodes = [...new Set(paths.flat())];

        setSelectedNode({
            id: nodeId,
            label: fullLabel,
            depId: dep?.id,
            riskLevel: node.data('riskLevel'),
            riskScore: node.data('riskScore'),
            priorityLevel: node.data('priorityLevel'),
            priorityScore: node.data('priorityScore'),
            priorityReason: node.data('priorityReason'),
            cveCount: node.data('cveCount'),
            vulnerabilityCount: dep?.vulnerabilities?.length || node.data('vulnerabilityCount') || node.data('cveCount'),
            depth: node.data('depth'),
            blastRadius: node.data('blastRadius'),
            version: node.data('version'),
            paths,
            isRoot: node.data('isRoot'),
        });

        setHighlightPath(pathNodes);
    };

    const handleNodeDblTap = (evt) => {
        const nodeId = evt.target.data('id');
        if (nodeId === 'root') return;
        const dep = depByName.get(nodeId);
        navigate(`/dependency/${encodeURIComponent(dep?.id || nodeId)}`);
    };

    const handleReset = () => {
        setSelectedNode(null);
        setHighlightPath([]);
        if (cyRef.current) {
            cyRef.current.fit(undefined, 50);
        }
    };

    return (
        <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px', flexWrap: 'wrap', gap: '12px' }}>
                <h2 style={{ fontSize: '20px', fontWeight: 700 }}>Dependency Graph</h2>
                <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    {['all', 'vulnerable', 'high', 'critical'].map(f => (
                        <button
                            key={f}
                            className={`filter-btn ${filterRisk === f ? 'active' : ''}`}
                            onClick={() => { setFilterRisk(f); setHighlightPath([]); setSelectedNode(null); }}
                        >
                            {f === 'all' ? 'All' : f.charAt(0).toUpperCase() + f.slice(1)}
                        </button>
                    ))}
                    <button className="btn-secondary" onClick={handleReset}>Reset View</button>
                </div>
            </div>

            <div className="graph-container" style={{ height: '600px' }}>
                <CytoscapeComponent
                    elements={elements}
                    stylesheet={stylesheet}
                    layout={{
                        name: 'breadthfirst',
                        directed: true,
                        padding: 30,
                        spacingFactor: 1.2,
                        avoidOverlap: true,
                        roots: '#root',
                    }}
                    style={{ width: '100%', height: '100%' }}
                    cy={(cy) => {
                        cyRef.current = cy;
                        cy.removeAllListeners();
                        cy.on('tap', 'node', handleNodeTap);
                        cy.on('dbltap', 'node', handleNodeDblTap);
                        cy.on('tap', (e) => {
                            if (e.target === cy) {
                                setSelectedNode(null);
                                setHighlightPath([]);
                            }
                        });
                    }}
                />

                {/* Graph Legend */}
                <div className="graph-legend">
                    <div className="graph-legend-item">
                        <div className="graph-legend-dot" style={{ background: '#ef4444' }}></div>
                        <span>Critical Priority</span>
                    </div>
                    <div className="graph-legend-item">
                        <div className="graph-legend-dot" style={{ background: '#f97316' }}></div>
                        <span>High Priority</span>
                    </div>
                    <div className="graph-legend-item">
                        <div className="graph-legend-dot" style={{ background: '#eab308' }}></div>
                        <span>Medium Priority</span>
                    </div>
                    <div className="graph-legend-item">
                        <div className="graph-legend-dot" style={{ background: '#22c55e' }}></div>
                        <span>Low Priority</span>
                    </div>
                </div>
            </div>

            {/* Node Info Panel */}
            {selectedNode && (
                <div className="card" style={{ marginTop: '16px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                            <span style={{ fontSize: '16px', fontWeight: 700 }}>{selectedNode.label}</span>
                            {!selectedNode.isRoot && <span className="dep-detail-version">{selectedNode.version}</span>}
                            <span className={`badge badge-${selectedNode.riskLevel.toLowerCase()}`}>{selectedNode.riskLevel} intrinsic</span>
                            <span className={`badge badge-${priorityLevel(selectedNode.priorityScore).toLowerCase()}`} title={selectedNode.priorityReason}>
                                Priority {selectedNode.priorityScore}
                            </span>
                            {selectedNode.vulnerabilityCount > 0 && (
                                <span className="badge badge-critical">
                                    {selectedNode.cveCount > 0 ? `${selectedNode.cveCount} CVE(s)` : `${selectedNode.vulnerabilityCount} vulnerability(ies)`}
                                </span>
                            )}
                        </div>
                        {!selectedNode.isRoot && (
                            <button
                                className="btn-secondary"
                                onClick={() => navigate(`/dependency/${encodeURIComponent(selectedNode.depId || selectedNode.id)}`)}
                                style={{ fontSize: '12px' }}
                            >
                                View Details
                            </button>
                        )}
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap: '12px', marginBottom: '12px' }}>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">Intrinsic Risk</span>
                            <span className="sidebar-metric-value">{selectedNode.riskScore}</span>
                        </div>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">Effective Priority</span>
                            <span className="sidebar-metric-value">{selectedNode.priorityScore}</span>
                        </div>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">Depth</span>
                            <span className="sidebar-metric-value">{selectedNode.depth}</span>
                        </div>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">Blast Radius</span>
                            <span className="sidebar-metric-value">{selectedNode.blastRadius}</span>
                        </div>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">CVEs</span>
                            <span className="sidebar-metric-value" style={{ color: selectedNode.cveCount > 0 ? 'var(--danger)' : 'var(--success)' }}>
                                {selectedNode.cveCount}
                            </span>
                        </div>
                        <div className="sidebar-metric">
                            <span className="sidebar-metric-label">Vulnerabilities</span>
                            <span className="sidebar-metric-value" style={{ color: selectedNode.vulnerabilityCount > 0 ? 'var(--danger)' : 'var(--success)' }}>
                                {selectedNode.vulnerabilityCount}
                            </span>
                        </div>
                    </div>

                    <p className="structured-text" style={{ marginBottom: '12px' }}>
                        Blast radius combines downstream count, centrality, and depth. {depByName.get(selectedNode.id)?.blast_radius?.interpretation || ''}
                    </p>

                    {/* Path to root */}
                    {selectedNode.paths && selectedNode.paths.some(path => path.length > 1) && (
                        <div>
                            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
                                Path{selectedNode.paths.length > 1 ? 's' : ''} to Root
                            </div>
                            {selectedNode.paths.map((path, i) => (
                                <div key={i} className="provenance-path">
                                    {path.map((node, j) => (
                                        <React.Fragment key={j}>
                                            <span className={`provenance-node ${node === selectedNode.id ? 'current' : ''}`}>
                                                {node}
                                            </span>
                                            {j < path.length - 1 && (
                                                <span className="provenance-arrow">&#8594;</span>
                                            )}
                                        </React.Fragment>
                                    ))}
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            )}

            {/* Stats */}
            {results && (
                <div style={{ marginTop: '16px', fontSize: '12px', color: 'var(--text-muted)', display: 'flex', gap: '16px' }}>
                    <span>{graphData.nodes.length} nodes</span>
                    <span>{graphData.edges.length} edges</span>
                    <span>{results.vulnerable_dependencies} vulnerable</span>
                    <span>Double-click a node to view details</span>
                </div>
            )}
        </div>
    );
}
