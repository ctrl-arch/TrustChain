import React, { useState, useMemo } from 'react';

export default function DependencyTable({ dependencies, onDepClick, onCVEClick, onRiskClick }) {
    const [search, setSearch] = useState('');
    const [sortKey, setSortKey] = useState('priority_score');
    const [sortDir, setSortDir] = useState('desc');

    const handleSort = (key) => {
        if (sortKey === key) {
            setSortDir(d => d === 'asc' ? 'desc' : 'asc');
        } else {
            setSortKey(key);
            setSortDir('desc');
        }
    };

    const filtered = useMemo(() => {
        let list = [...dependencies];

        if (search) {
            const q = search.toLowerCase();
            list = list.filter(d => d.name.toLowerCase().includes(q));
        }

        list.sort((a, b) => {
            let av = a[sortKey] ?? 0;
            let bv = b[sortKey] ?? 0;
            if (typeof av === 'string') av = av.toLowerCase();
            if (typeof bv === 'string') bv = bv.toLowerCase();
            if (av < bv) return sortDir === 'asc' ? -1 : 1;
            if (av > bv) return sortDir === 'asc' ? 1 : -1;
            return 0;
        });

        return list;
    }, [dependencies, search, sortKey, sortDir]);

    const arrow = (key) => sortKey === key ? (sortDir === 'asc' ? ' \u2191' : ' \u2193') : '';

    const badgeClass = (level) => {
        const l = (level || '').toLowerCase();
        if (l === 'critical') return 'badge-critical';
        if (l === 'high') return 'badge-high';
        if (l === 'medium') return 'badge-medium';
        return 'badge-low';
    };

    const severityText = (breakdown = {}) => {
        const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
        const parts = order
            .filter(k => (breakdown[k] || 0) > 0)
            .map(k => `${k[0]}:${breakdown[k]}`);
        return parts.length ? parts.join(' ') : '-';
    };

    const usageBadgeClass = (status) => {
        if (status === 'runtime_used') return 'badge-critical';
        if (status === 'test_only') return 'badge-medium';
        if (status === 'unused') return 'badge-low';
        return 'badge-medium';
    };

    const usageFallback = (status) => ({
        runtime_used: 'Used in Application',
        test_only: 'Used in Tests',
        unused: 'Not Used',
        unknown: 'Unknown',
        reachable: 'Used in Application',
        unreachable: 'Not Used',
    }[status] || 'Unknown');

    return (
        <div>
            <div className="table-controls">
                <input
                    id="dep-search-input"
                    className="search-input"
                    type="text"
                    placeholder="Search dependencies..."
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                />
            </div>

            <div className="table-container">
                <table className="data-table" id="dependency-table">
                    <thead>
                        <tr>
                            <th className={sortKey === 'name' ? 'sorted' : ''} onClick={() => handleSort('name')}>
                                Name{arrow('name')}
                            </th>
                            <th className={sortKey === 'version' ? 'sorted' : ''} onClick={() => handleSort('version')}>
                                Version{arrow('version')}
                            </th>
                            <th className={sortKey === 'depth' ? 'sorted' : ''} onClick={() => handleSort('depth')}>
                                Depth{arrow('depth')}
                            </th>
                            <th>Introduced By</th>
                            <th>Manifest</th>
                            <th>Usage</th>
                            <th className={sortKey === 'risk_score' ? 'sorted' : ''} onClick={() => handleSort('risk_score')}>
                                Intrinsic Risk{arrow('risk_score')}
                            </th>
                            <th className={sortKey === 'cve_count' ? 'sorted' : ''} onClick={() => handleSort('cve_count')}>
                                CVEs{arrow('cve_count')}
                            </th>
                            <th>Severity</th>
                            <th className={sortKey === 'priority_score' ? 'sorted' : ''} onClick={() => handleSort('priority_score')}>
                                Effective Priority{arrow('priority_score')}
                            </th>
                            <th>Blast Radius</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filtered.map(dep => {
                            const parents = dep.provenance?.introduced_by || dep.parents || [];
                            const displayParents = parents.filter(p => p !== 'root').join(', ') || dep.introduced_by || 'direct';
                            const reachStatus = dep.reachability?.status || 'unknown';
                            const usageLabel = dep.reachability?.display_label || usageFallback(reachStatus);
                            const usageTooltip = dep.reachability?.tooltip || dep.reachability?.reason || '';
                            return (
                            <tr key={dep.id || dep.name} onClick={() => onDepClick(dep)}>
                                <td>
                                    <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{dep.name}</span>
                                    <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginLeft: '6px' }}>
                                        {dep.ecosystem}
                                    </span>
                                </td>
                                <td style={{ fontFamily: 'monospace', fontSize: '12px' }}>
                                    {dep.version}
                                    {dep.version_warning && (
                                        <div style={{ color: 'var(--warning)', fontFamily: 'var(--font)', marginTop: '4px' }}>
                                            {dep.version_warning}
                                        </div>
                                    )}
                                </td>
                                <td>{dep.depth}</td>
                                <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                    {displayParents}
                                </td>
                                <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                    {dep.provenance?.manifest_file || dep.manifest || '-'}
                                    {dep.provenance?.manifest_line ? `:${dep.provenance.manifest_line}` : ''}
                                </td>
                                <td>
                                    <span className={`badge ${usageBadgeClass(reachStatus)}`} title={usageTooltip}>
                                        {usageLabel}
                                    </span>
                                </td>
                                <td>
                                    <span
                                        className={`badge ${badgeClass(dep.risk_level)}`}
                                        style={{ cursor: 'pointer' }}
                                        onClick={(e) => { e.stopPropagation(); onRiskClick(dep); }}
                                    >
                                        {dep.risk_score}
                                    </span>
                                </td>
                                <td>
                                    {dep.cve_count > 0 ? (
                                        <span
                                            style={{ color: 'var(--danger)', cursor: 'pointer', fontWeight: 600 }}
                                            onClick={(e) => { e.stopPropagation(); onCVEClick(dep); }}
                                        >
                                            {dep.cve_count}
                                        </span>
                                    ) : (
                                        <span style={{ color: 'var(--text-muted)' }}>0</span>
                                    )}
                                </td>
                                <td style={{ fontSize: '12px', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                                    {severityText(dep.severity_breakdown)}
                                </td>
                                <td style={{ fontWeight: 600 }} title={dep.priority_reason || ''}>{dep.priority_score || 0}</td>
                                <td>
                                    <span className={`badge ${badgeClass(dep.blast_radius?.level || 'Low')}`}>
                                        {dep.blast_radius?.score || 0}
                                    </span>
                                </td>
                            </tr>
                            );
                        })}
                    </tbody>
                </table>
            </div>

            <div style={{ marginTop: '12px', fontSize: '12px', color: 'var(--text-muted)' }}>
                Showing {filtered.length} of {dependencies.length} dependencies
            </div>
        </div>
    );
}
