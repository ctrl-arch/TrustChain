import React from 'react';

export default function CVEDetailModal({ vuln, dep, onClose, onBack }) {
    const metrics = vuln.cvss_metrics || {};
    const primaryReference = vuln.references?.[0]?.url || (vuln.id?.startsWith('CVE-') ? `https://nvd.nist.gov/vuln/detail/${vuln.id}` : '');
    const epssReference = 'https://www.first.org/epss/';
    const usageLabel = dep?.reachability?.display_label || 'Unknown';
    const whyText = (() => {
        const status = dep?.reachability?.status || 'unknown';
        if (status === 'runtime_used') {
            return `${dep.name} is used in application code, so this vulnerability can affect runtime exposure if the vulnerable code path is exercised.`;
        }
        if (status === 'test_only') {
            return `${dep?.name || 'This dependency'} appears only in test code, so runtime priority is reduced unless the package is also shipped or invoked outside tests.`;
        }
        if (status === 'unused') {
            return `${dep?.name || 'This dependency'} was not found in source imports. The vulnerability increases intrinsic risk, but runtime priority is reduced.`;
        }
        return `Usage for ${dep?.name || 'this dependency'} is unknown, so priority is moderated until runtime exposure is confirmed.`;
    })();

    return (
        <div className="modal-overlay" onClick={onClose}>
            <div className="modal-content" onClick={e => e.stopPropagation()} style={{ maxWidth: '700px' }}>
                <div className="modal-header">
                    <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        {onBack && (
                            <button onClick={onBack} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '18px' }}>
                                &#8592;
                            </button>
                        )}
                        <h3 className="modal-title">{vuln.id}</h3>
                    </div>
                    <button className="modal-close" onClick={onClose}>&times;</button>
                </div>
                <div className="modal-body">
                    {/* Severity Row */}
                    <div style={{ display: 'flex', gap: '12px', alignItems: 'center', marginBottom: '20px', flexWrap: 'wrap' }}>
                        <span className={`badge badge-${(vuln.severity || 'low').toLowerCase() === 'critical' ? 'critical' : (vuln.severity || 'low').toLowerCase() === 'high' ? 'high' : (vuln.severity || 'low').toLowerCase() === 'medium' || (vuln.severity || 'low').toLowerCase() === 'moderate' ? 'medium' : 'low'}`}>
                            {vuln.severity}
                        </span>
                        {vuln.cvss_score && (
                            <span style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)' }}>
                                CVSS {vuln.cvss_score}
                            </span>
                        )}
                        {vuln.epss_score != null && (
                            <span style={{ fontSize: '13px', color: 'var(--warning)' }}>
                                EPSS {(vuln.epss_score * 100).toFixed(2)}%
                            </span>
                        )}
                        {vuln.is_kev && <span className="badge badge-critical">CISA KEV</span>}
                        {vuln.has_exploit && <span className="badge badge-high">Exploit Available</span>}
                    </div>

                    {vuln.epss_score != null && (
                        <div className="narrative-box" style={{ marginBottom: '20px' }}>
                            EPSS {(vuln.epss_score * 100).toFixed(2)}% estimates the probability of exploitation in the next 30 days.
                            {' '}
                            <a href={epssReference} target="_blank" rel="noopener noreferrer" style={{ color: 'var(--accent-primary-hover)' }}>
                                View EPSS signal
                            </a>
                        </div>
                    )}

                    <div style={{ marginBottom: '20px' }}>
                        <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px' }}>Why this matters here</h4>
                        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                            {whyText} Usage: {usageLabel}. Effective priority: {dep?.priority_score ?? dep?.risk_score ?? 'unknown'}.
                        </p>
                    </div>

                    {primaryReference && (
                        <div style={{ marginBottom: '20px' }}>
                            <a href={primaryReference} target="_blank" rel="noopener noreferrer" style={{ fontSize: '13px', color: 'var(--accent-primary-hover)' }}>
                                View CVE details
                            </a>
                        </div>
                    )}

                    {/* Description */}
                    <div style={{ marginBottom: '20px' }}>
                        <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px' }}>Description</h4>
                        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                            {vuln.details || vuln.summary || 'No description available.'}
                        </p>
                    </div>

                    {/* CVSS Metrics */}
                    {Object.keys(metrics).length > 0 && (
                        <div style={{ marginBottom: '20px' }}>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '10px' }}>CVSS v3 Metrics</h4>
                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                                {[
                                    ['Attack Vector', metrics.attack_vector],
                                    ['Attack Complexity', metrics.attack_complexity],
                                    ['Privileges Required', metrics.privileges_required],
                                    ['User Interaction', metrics.user_interaction],
                                    ['Scope', metrics.scope],
                                    ['Confidentiality', metrics.confidentiality],
                                    ['Integrity', metrics.integrity],
                                    ['Availability', metrics.availability],
                                ].map(([label, value], i) => value && (
                                    <div key={i} className="sidebar-metric">
                                        <span className="sidebar-metric-label">{label}</span>
                                        <span className="sidebar-metric-value">{value}</span>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* CWE List */}
                    {vuln.cwes && vuln.cwes.length > 0 && (
                        <div style={{ marginBottom: '20px' }}>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px' }}>Related Weaknesses</h4>
                            {vuln.cwes.map((cwe, i) => (
                                <div key={i} style={{ fontSize: '13px', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                                    <span style={{ color: 'var(--accent-primary-hover)', fontWeight: 500 }}>{cwe.id}</span>
                                    {cwe.name && <span> - {cwe.name}</span>}
                                </div>
                            ))}
                        </div>
                    )}

                    {/* Affected / Fixed */}
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginBottom: '20px' }}>
                        {vuln.affected_versions && (
                            <div>
                                <h4 style={{ fontSize: '13px', fontWeight: 600, marginBottom: '6px', color: 'var(--danger)' }}>Affected Versions</h4>
                                <p style={{ fontSize: '13px', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>{vuln.affected_versions}</p>
                            </div>
                        )}
                        {vuln.fixed_in && (
                            <div>
                                <h4 style={{ fontSize: '13px', fontWeight: 600, marginBottom: '6px', color: 'var(--success)' }}>Fixed In</h4>
                                <p style={{ fontSize: '13px', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>{vuln.fixed_in}</p>
                            </div>
                        )}
                    </div>

                    {/* References */}
                    {vuln.references && vuln.references.length > 0 && (
                        <div>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px' }}>References</h4>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                                {vuln.references.slice(0, 10).map((ref, i) => (
                                    <a
                                        key={i}
                                        href={ref.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        style={{ fontSize: '12px', color: 'var(--accent-primary-hover)', textDecoration: 'none', wordBreak: 'break-all' }}
                                    >
                                        [{ref.type}] {ref.url}
                                    </a>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Dates */}
                    <div style={{ display: 'flex', gap: '20px', marginTop: '16px', paddingTop: '16px', borderTop: '1px solid var(--border-color)' }}>
                        {vuln.published && (
                            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                Published: {new Date(vuln.published).toLocaleDateString()}
                            </span>
                        )}
                        {vuln.modified && (
                            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                Modified: {new Date(vuln.modified).toLocaleDateString()}
                            </span>
                        )}
                    </div>
                </div>
            </div>
        </div>
    );
}
