import React from 'react';

export default function CVEListModal({ dep, onClose, onViewDetail }) {
    const vulns = [...(dep.vulnerabilities || [])].sort((a, b) => {
        if (Number(b.is_kev) !== Number(a.is_kev)) return Number(b.is_kev) - Number(a.is_kev);
        if ((b.epss_score || 0) !== (a.epss_score || 0)) return (b.epss_score || 0) - (a.epss_score || 0);
        return (b.cvss_score || 0) - (a.cvss_score || 0);
    });

    const getSeverityClass = (sev) => {
        const s = (sev || '').toLowerCase();
        if (s === 'critical') return 'badge-critical';
        if (s === 'high') return 'badge-high';
        if (s === 'medium' || s === 'moderate') return 'badge-medium';
        return 'badge-low';
    };

    return (
        <div className="modal-overlay" onClick={onClose}>
            <div className="modal-content" onClick={e => e.stopPropagation()} style={{ maxWidth: '600px' }}>
                <div className="modal-header">
                    <div>
                        <h3 className="modal-title">Vulnerabilities in {dep.name}</h3>
                        <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '4px' }}>
                            {vulns.length} vulnerability(ies) found
                        </p>
                    </div>
                    <button className="modal-close" onClick={onClose}>&times;</button>
                </div>
                <div className="modal-body">
                    {vulns.length === 0 ? (
                        <p style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '20px' }}>
                            No vulnerabilities found for this dependency.
                        </p>
                    ) : (
                        <div className="vuln-list">
                            {vulns.map((vuln, i) => (
                                <div key={i} className="vuln-item" onClick={() => onViewDetail(vuln)}>
                                    <div className="vuln-item-header">
                                        <span className="vuln-id">{vuln.id}</span>
                                        <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                                            {vuln.is_kev && <span className="badge badge-critical">KEV</span>}
                                            {vuln.has_exploit && <span className="badge badge-high">PoC</span>}
                                            <span className={`badge ${getSeverityClass(vuln.severity)}`}>
                                                {vuln.severity}
                                            </span>
                                            {vuln.cvss_score && (
                                                <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)' }}>
                                                    {vuln.cvss_score}
                                                </span>
                                            )}
                                        </div>
                                    </div>
                                    <p className="vuln-summary">{vuln.summary || vuln.details || 'No description available'}</p>
                                    {vuln.fixed_in && (
                                        <p style={{ fontSize: '12px', color: 'var(--success)', marginTop: '6px' }}>
                                            Fixed in: {vuln.fixed_in}
                                        </p>
                                    )}
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}
