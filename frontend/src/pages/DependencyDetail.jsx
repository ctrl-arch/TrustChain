import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { getDependency } from '../api';
import RiskBreakdownChart from '../components/charts/RiskBreakdownChart';
import CVEListModal from '../components/CVEListModal';
import CVEDetailModal from '../components/CVEDetailModal';

export default function DependencyDetail() {
    const params = useParams();
    const name = params['*'] || params.name || '';
    const [dep, setDep] = useState(null);
    const [loading, setLoading] = useState(true);
    const [showCVEList, setShowCVEList] = useState(false);
    const [showCVEDetail, setShowCVEDetail] = useState(null);

    useEffect(() => {
        setLoading(true);
        getDependency(decodeURIComponent(name)).then(d => {
            setDep(d);
            setLoading(false);
        }).catch(() => setLoading(false));
    }, [name]);

    if (loading) return <div style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>Loading...</div>;
    if (!dep) return <div style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>Dependency not found.</div>;

    const expl = dep.risk_explanation || {};
    const eco = dep.ecosystem_signals || {};
    const blast = dep.blast_radius || {};
    const reach = dep.reachability || {};
    const prov = dep.provenance || {};
    const factors = expl.factors || [];
    const sections = expl.sections || {};
    const vulns = [...(dep.vulnerabilities || [])].sort((a, b) => {
        if (Number(b.is_kev) !== Number(a.is_kev)) return Number(b.is_kev) - Number(a.is_kev);
        if ((b.epss_score || 0) !== (a.epss_score || 0)) return (b.epss_score || 0) - (a.epss_score || 0);
        return (b.cvss_score || 0) - (a.cvss_score || 0);
    });
    const provenanceParents = (prov.introduced_by || []).filter(p => p !== 'root');
    const parentText = provenanceParents.length > 0
        ? provenanceParents.join(', ')
        : (dep.introduced_by || 'Direct');

    const riskClass = (dep.risk_level || 'low').toLowerCase();
    const effectivePriority = dep.priority_score ?? dep.effective_priority ?? dep.risk_score ?? 0;
    const usageSection = sections.usage || sections.reachability;
    const usageLabel = reach.display_label || usageSection?.display_label || ({
        runtime_used: 'Used in Application',
        test_only: 'Used in Tests',
        unused: 'Not Used',
        unknown: 'Unknown',
        reachable: 'Used in Application',
        unreachable: 'Not Used',
    }[reach.status] || 'Unknown');
    const usageTooltip = reach.tooltip || usageSection?.tooltip || reach.reason || '';
    const usageBadgeClass = (status) => {
        if (status === 'runtime_used' || status === 'reachable') return 'badge-critical';
        if (status === 'unused' || status === 'unreachable') return 'badge-low';
        return 'badge-medium';
    };
    const usageDotClass = (status) => {
        if (status === 'runtime_used' || status === 'reachable') return 'red';
        if (status === 'unused' || status === 'unreachable') return 'green';
        return 'yellow';
    };

    const formatNumber = (n) => {
        if (n == null) return '-';
        if (n >= 1000) return (n / 1000).toFixed(1) + 'k';
        return String(n);
    };

    const explanationRows = [
        ['Severity', sections.severity],
        ['Usage', usageSection],
        ['Dependency Path', sections.dependency_context],
        ['Graph Impact', sections.graph_impact],
        ['Context', sections.context],
        ['Final Interpretation', sections.final_interpretation],
    ].filter(([, section]) => section && section.text);

    return (
        <div className="dep-detail">
            <Link to="/" className="back-btn">&#8592; Back to Dashboard</Link>

            {/* Header */}
            <div className="dep-detail-header">
                <div className={`risk-score-circle ${riskClass}`}>{dep.risk_score}</div>
                <div>
                    <h1>{dep.name}</h1>
                    <div style={{ display: 'flex', gap: '8px', alignItems: 'center', marginTop: '4px', flexWrap: 'wrap' }}>
                        <span className="dep-detail-version">{dep.version}</span>
                        <span className={`badge badge-${riskClass}`}>{dep.risk_level}</span>
                        <span className="badge badge-info" title={dep.priority_reason || ''}>
                            Effective Priority {effectivePriority}
                        </span>
                        <span style={{ fontSize: '13px', color: 'var(--text-muted)' }}>{dep.ecosystem}</span>
                        <span className={`badge ${usageBadgeClass(reach.status)}`} title={usageTooltip}>
                            {usageLabel}
                        </span>
                    </div>
                </div>
            </div>

            <div className="dep-detail-grid">
                {/* Main Content */}
                <div className="dep-detail-main">
                    {/* Risk Analysis - New Model */}
                    <div className="card">
                        <div className="card-title">Risk Analysis (6-Factor Model)</div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '12px', marginBottom: '20px' }}>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Technical Risk</div>
                                <div style={{ fontSize: '24px', fontWeight: 700, color: 'var(--danger)' }}>{expl.technical_risk || 0}</div>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Eco Modifier</div>
                                <div style={{ fontSize: '24px', fontWeight: 700, color: 'var(--warning)' }}>{(expl.ecosystem_modifier || 1.0).toFixed(2)}x</div>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Context</div>
                                <div style={{ fontSize: '24px', fontWeight: 700, color: 'var(--accent-primary-hover)' }}>{(expl.context_multiplier || 1.0).toFixed(2)}x</div>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Final Risk</div>
                                <div style={{ fontSize: '24px', fontWeight: 700 }}>{dep.risk_score}</div>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Effective Priority</div>
                                <div style={{ fontSize: '24px', fontWeight: 700 }}>{effectivePriority}</div>
                            </div>
                        </div>
                        {dep.priority_reason && (
                            <div className="narrative-box" style={{ marginBottom: '16px' }}>
                                {dep.priority_reason}
                            </div>
                        )}

                        {factors.length > 0 && <RiskBreakdownChart factors={factors} />}

                        {/* Factor Details */}
                        {factors.length > 0 && (
                            <div style={{ marginTop: '16px' }}>
                                <div className="table-container">
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>Factor</th>
                                                <th>Raw</th>
                                                <th>Weight</th>
                                                <th>Contribution</th>
                                                <th>Detail</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {factors.map((f, i) => (
                                                <tr key={f.key || i} style={{ cursor: 'default' }}>
                                                    <td style={{ fontWeight: 500, color: 'var(--text-primary)' }}>{f.name}</td>
                                                    <td>{(f.raw_score * 100).toFixed(1)}%</td>
                                                    <td>{(f.weight * 100).toFixed(0)}%</td>
                                                    <td style={{ fontWeight: 600 }}>{f.weighted_score.toFixed(1)}</td>
                                                    <td style={{ fontSize: '12px' }}>{f.description}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        )}
                    </div>

                    {/* Structured Explanation */}
                    {explanationRows.length > 0 && (
                        <div className="card">
                            <div className="card-title">Risk Explanation</div>
                            <div className="structured-explanation">
                                {explanationRows.map(([title, section]) => (
                                    <div key={title} className="explanation-section">
                                        <div className="explanation-section-title">{title}</div>
                                        <div className="structured-text">{section.text}</div>
                                        {title === 'Severity' && section.cves?.length > 0 && (
                                            <div className="explanation-tags">
                                                {section.cves.slice(0, 8).map(cve => (
                                                    <span key={cve} className="badge badge-critical">{cve}</span>
                                                ))}
                                            </div>
                                        )}
                                        {title === 'Severity' && section.cve_reference && (
                                            <a
                                                href={section.cve_reference}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                style={{ display: 'inline-block', marginTop: '8px', fontSize: '12px', color: 'var(--accent-primary-hover)' }}
                                            >
                                                View CVE details
                                            </a>
                                        )}
                                        {title === 'Severity' && section.epss_reference && (
                                            <a
                                                href={section.epss_reference}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                style={{ display: 'inline-block', marginTop: '8px', marginLeft: section.cve_reference ? '12px' : 0, fontSize: '12px', color: 'var(--accent-primary-hover)' }}
                                            >
                                                View EPSS signal
                                            </a>
                                        )}
                                        {title === 'Usage' && section.usage?.length > 0 && (
                                            <div className="reachability-usage-list" style={{ marginTop: '8px' }}>
                                                {section.usage.slice(0, 3).map((u, i) => (
                                                    <div key={i} className="reachability-usage-item">
                                                        <span className="reachability-file">{u.file}</span>
                                                        <span className="reachability-line">line {u.line}</span>
                                                    </div>
                                                ))}
                                            </div>
                                        )}
                                        {title === 'Graph Impact' && section.interpretation && (
                                            <div className="structured-text" style={{ marginTop: '6px', color: 'var(--text-primary)' }}>
                                                {section.interpretation}
                                            </div>
                                        )}
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Provenance Section */}
                    <div className="card">
                        <div className="card-title">Dependency Provenance</div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '16px' }}>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Relationship</span>
                                <span className="sidebar-metric-value">
                                    {prov.is_direct ? 'Direct Dependency' : 'Transitive Dependency'}
                                </span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Depth</span>
                                <span className="sidebar-metric-value">{prov.depth ?? dep.depth}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Manifest</span>
                                <span className="sidebar-metric-value" style={{ fontFamily: 'monospace' }}>
                                    {prov.manifest_file || dep.manifest || '-'}
                                    {prov.manifest_line && ` (line ${prov.manifest_line})`}
                                </span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Parent(s)</span>
                                <span className="sidebar-metric-value">
                                    {parentText}
                                </span>
                            </div>
                        </div>

                        {/* Dependency Paths */}
                        {prov.dependency_paths && prov.dependency_paths.length > 0 && (
                            <div>
                                <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '8px' }}>
                                    Dependency Chain{prov.dependency_paths.length > 1 ? 's' : ''}
                                </div>
                                {prov.dependency_paths.map((path, i) => (
                                    <div key={i} className="provenance-path">
                                        {path.map((node, j) => (
                                            <React.Fragment key={j}>
                                                <span className={`provenance-node ${node === dep.name ? 'current' : ''}`}>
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

                    {/* Usage Section */}
                    <div className="card">
                        <div className="card-title">Usage Analysis</div>
                        <div style={{ display: 'flex', gap: '16px', alignItems: 'center', marginBottom: '12px' }}>
                            <div className="sidebar-status">
                                <span className={`status-dot ${usageDotClass(reach.status)}`}></span>
                                <span style={{ fontWeight: 600 }} title={usageTooltip}>
                                    {usageLabel}
                                </span>
                            </div>
                            {reach.reason && (
                                <span style={{ fontSize: '13px', color: 'var(--text-muted)' }}>{reach.reason}</span>
                            )}
                        </div>

                        {reach.usage && reach.usage.length > 0 && (
                            <div>
                                <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '8px' }}>
                                    Usage Locations ({reach.usage.length})
                                </div>
                                <div className="reachability-usage-list">
                                    {reach.usage.slice(0, 10).map((u, i) => (
                                        <div key={i} className="reachability-usage-item">
                                            <span className="reachability-file">{u.file}</span>
                                            <span className="reachability-line">line {u.line}</span>
                                            {u.snippet && (
                                                <code className="reachability-snippet">{u.snippet}</code>
                                            )}
                                        </div>
                                    ))}
                                    {reach.usage.length > 10 && (
                                        <div style={{ fontSize: '12px', color: 'var(--text-muted)', padding: '8px' }}>
                                            ... and {reach.usage.length - 10} more
                                        </div>
                                    )}
                                </div>
                            </div>
                        )}
                    </div>

                    {/* Blast Radius */}
                    <div className="card">
                        <div className="card-title">Graph Impact / Blast Radius</div>
                        <p className="structured-text" style={{ marginBottom: '12px' }}>
                            Blast radius combines downstream count, centrality, and depth.
                        </p>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px' }}>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Score</div>
                                <div style={{ fontSize: '28px', fontWeight: 700 }}>{blast.score || 0}</div>
                                <span className={`badge badge-${(blast.level || 'low').toLowerCase()}`}>{blast.level || 'Low'}</span>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Downstream Reach</div>
                                <div style={{ fontSize: '28px', fontWeight: 700 }}>{blast.reach || 0}</div>
                                <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>packages affected</span>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                                <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Graph Centrality</div>
                                <div style={{ fontSize: '28px', fontWeight: 700 }}>{(blast.centrality || 0).toFixed(3)}</div>
                                <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>betweenness</span>
                            </div>
                        </div>
                    </div>

                    {/* Vulnerabilities */}
                    {dep.upgrade_recommendation && (
                        <div className="card">
                            <div className="card-title">Upgrade Recommendation</div>
                            <div className="upgrade-box">
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Current Version</span>
                                    <span className="sidebar-metric-value">{dep.upgrade_recommendation.current_version}</span>
                                </div>
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Minimum Fix for Highest-Risk CVE</span>
                                    <span className="sidebar-metric-value" style={{ color: 'var(--success)' }}>
                                        {dep.upgrade_recommendation.minimum_fix_version || 'Not derivable'}
                                    </span>
                                </div>
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Recommended Version</span>
                                    <span className="sidebar-metric-value" style={{ color: 'var(--success)' }}>
                                        {dep.upgrade_recommendation.recommended_version || 'latest supported stable version'}
                                    </span>
                                </div>
                                <p className="structured-text" style={{ marginTop: '10px' }}>
                                    {dep.upgrade_recommendation.text}
                                </p>
                            </div>
                        </div>
                    )}

                    {vulns.length > 0 && (
                        <div className="card">
                            <div className="card-title" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                <span>Vulnerabilities ({vulns.length})</span>
                                <button className="btn-secondary" onClick={() => setShowCVEList(true)} style={{ fontSize: '12px' }}>
                                    View All
                                </button>
                            </div>
                            <div className="vuln-list">
                                {vulns.slice(0, 5).map((v, i) => (
                                    <div key={v.id || i} className="vuln-item" onClick={() => setShowCVEDetail(v)}>
                                        <div className="vuln-item-header">
                                            <span className="vuln-id">{v.id}</span>
                                            <div style={{ display: 'flex', gap: '6px' }}>
                                                {v.is_kev && <span className="badge badge-critical">KEV</span>}
                                                <span className={`badge badge-${(v.severity || 'low').toLowerCase() === 'critical' ? 'critical' : (v.severity || 'low').toLowerCase() === 'high' ? 'high' : (v.severity || 'low').toLowerCase().includes('med') ? 'medium' : 'low'}`}>
                                                    {v.severity} {v.cvss_score && `(${v.cvss_score})`}
                                                </span>
                                            </div>
                                        </div>
                                        <p className="vuln-summary">{v.summary || v.details}</p>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Dependency Info */}
                    <div className="card">
                        <div className="card-title">Dependency Information</div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                            {dep.version_warning && (
                                <div className="warning-box" style={{ gridColumn: '1 / -1' }}>
                                    {dep.version_warning}
                                </div>
                            )}
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Depth</span>
                                <span className="sidebar-metric-value">{dep.depth}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Introduced By</span>
                                <span className="sidebar-metric-value">{parentText}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Manifest</span>
                                <span className="sidebar-metric-value">{dep.manifest || '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Version Spec</span>
                                <span className="sidebar-metric-value" style={{ fontFamily: 'monospace' }}>{dep.version_spec || '-'}</span>
                            </div>
                            {dep.recommended_version && (
                                <div className="sidebar-metric" style={{ gridColumn: '1 / -1' }}>
                                    <span className="sidebar-metric-label">Recommended Version</span>
                                    <span className="sidebar-metric-value" style={{ color: 'var(--success)' }}>{dep.recommended_version}</span>
                                </div>
                            )}
                        </div>
                    </div>
                </div>

                {/* Sidebar */}
                <div className="dep-detail-sidebar">
                    {/* Security Panel */}
                    <div className="sidebar-panel">
                        <div className="sidebar-panel-header">
                            <span className="sidebar-panel-icon">&#128274;</span> Security
                        </div>
                        <div className="sidebar-panel-body">
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Known Vulnerabilities</span>
                                <span className="sidebar-metric-value" style={{ color: vulns.length > 0 ? 'var(--danger)' : 'var(--success)' }}>
                                    {vulns.length}
                                </span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">KEV Listed</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${vulns.some(v => v.is_kev) ? 'red' : 'green'}`}></span>
                                    <span>{vulns.some(v => v.is_kev) ? 'Yes' : 'No'}</span>
                                </div>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Exploits Available</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${vulns.some(v => v.has_exploit) ? 'red' : 'green'}`}></span>
                                    <span>{vulns.some(v => v.has_exploit) ? 'Yes' : 'No'}</span>
                                </div>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Usage</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${usageDotClass(reach.status)}`}></span>
                                    <span title={usageTooltip}>{usageLabel}</span>
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* Maintenance Panel */}
                    <div className="sidebar-panel">
                        <div className="sidebar-panel-header">
                            <span className="sidebar-panel-icon">&#128295;</span> Maintenance
                        </div>
                        <div className="sidebar-panel-body">
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Commit Frequency</span>
                                <span className="sidebar-metric-value">{eco.commit_frequency != null ? `${eco.commit_frequency} (90d)` : '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Last Release</span>
                                <span className="sidebar-metric-value">{eco.last_release_days_ago != null ? `${eco.last_release_days_ago} days ago` : '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Total Releases</span>
                                <span className="sidebar-metric-value">{eco.total_releases || '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Maintainers</span>
                                <span className="sidebar-metric-value">{eco.maintainer_count || '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Open Issues</span>
                                <span className="sidebar-metric-value">{formatNumber(eco.open_issues)}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Open PRs</span>
                                <span className="sidebar-metric-value">{formatNumber(eco.open_prs)}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Status</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${eco.is_dormant ? 'red' : 'green'}`}></span>
                                    <span>{eco.is_dormant ? 'Dormant' : 'Active'}</span>
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* Popularity Panel */}
                    <div className="sidebar-panel">
                        <div className="sidebar-panel-header">
                            <span className="sidebar-panel-icon">&#11088;</span> Popularity
                        </div>
                        <div className="sidebar-panel-body">
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Stars</span>
                                <span className="sidebar-metric-value">{formatNumber(eco.stars)}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Forks</span>
                                <span className="sidebar-metric-value">{formatNumber(eco.forks)}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Contributors</span>
                                <span className="sidebar-metric-value">{formatNumber(eco.contributors)}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Adoption</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${eco.low_adoption ? 'red' : 'green'}`}></span>
                                    <span>{eco.low_adoption ? 'Low' : 'Healthy'}</span>
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* Community Panel */}
                    <div className="sidebar-panel">
                        <div className="sidebar-panel-header">
                            <span className="sidebar-panel-icon">&#128101;</span> Community
                        </div>
                        <div className="sidebar-panel-body">
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Package metadata README</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${eco.has_readme ? 'green' : 'red'}`}></span>
                                    <span>{eco.has_readme ? 'Present' : 'Missing'}</span>
                                </div>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">License</span>
                                <span className="sidebar-metric-value">{eco.license || '-'}</span>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Contributing Guide</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${eco.has_contributing ? 'green' : 'yellow'}`}></span>
                                    <span>{eco.has_contributing ? 'Present' : 'Not found'}</span>
                                </div>
                            </div>
                            <div className="sidebar-metric">
                                <span className="sidebar-metric-label">Registry maintainer count</span>
                                <div className="sidebar-status">
                                    <span className={`status-dot ${eco.single_maintainer ? 'yellow' : 'green'}`}></span>
                                    <span>{eco.maintainer_count ? `${eco.maintainer_count} listed` : 'Unknown'}</span>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            {/* Modals */}
            {showCVEList && (
                <CVEListModal
                    dep={dep}
                    onClose={() => setShowCVEList(false)}
                    onViewDetail={(v) => { setShowCVEList(false); setShowCVEDetail(v); }}
                />
            )}
            {showCVEDetail && (
                <CVEDetailModal
                    vuln={showCVEDetail}
                    dep={dep}
                    onClose={() => setShowCVEDetail(null)}
                    onBack={() => { setShowCVEDetail(null); setShowCVEList(true); }}
                />
            )}
        </div>
    );
}
