import React, { useState, useMemo } from 'react';

export default function DependencyTable({ dependencies, onDepClick, onCVEClick, onRiskClick }) {
    const [search, setSearch] = useState('');
    const [sortKey, setSortKey] = useState('priority_score');
    const [sortDir, setSortDir] = useState('desc');
    const [typeFilter, setTypeFilter] = useState('all');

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

        if (typeFilter !== 'all') {
            list = list.filter(d => d.type === typeFilter);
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
    }, [dependencies, search, sortKey, sortDir, typeFilter]);

    const arrow = (key) => sortKey === key ? (sortDir === 'asc' ? ' \u2191' : ' \u2193') : '';

    const badgeClass = (level) => {
        const l = (level || '').toLowerCase();
        if (l === 'critical') return 'badge-critical';
        if (l === 'high') return 'badge-high';
        if (l === 'medium') return 'badge-medium';
        return 'badge-low';
    };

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
                <div className="filter-group">
                    {['all', 'production', 'development'].map(f => (
                        <button
                            key={f}
                            className={`filter-btn ${typeFilter === f ? 'active' : ''}`}
                            onClick={() => setTypeFilter(f)}
                        >
                            {f === 'all' ? 'All' : f.charAt(0).toUpperCase() + f.slice(1)}
                        </button>
                    ))}
                </div>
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
                            <th className={sortKey === 'type' ? 'sorted' : ''} onClick={() => handleSort('type')}>
                                Type{arrow('type')}
                            </th>
                            <th className={sortKey === 'depth' ? 'sorted' : ''} onClick={() => handleSort('depth')}>
                                Depth{arrow('depth')}
                            </th>
                            <th>Introduced By</th>
                            <th className={sortKey === 'risk_score' ? 'sorted' : ''} onClick={() => handleSort('risk_score')}>
                                Risk{arrow('risk_score')}
                            </th>
                            <th className={sortKey === 'cve_count' ? 'sorted' : ''} onClick={() => handleSort('cve_count')}>
                                CVEs{arrow('cve_count')}
                            </th>
                            <th className={sortKey === 'priority_score' ? 'sorted' : ''} onClick={() => handleSort('priority_score')}>
                                Priority{arrow('priority_score')}
                            </th>
                            <th>Blast Radius</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filtered.map(dep => (
                            <tr key={dep.name} onClick={() => onDepClick(dep)}>
                                <td>
                                    <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{dep.name}</span>
                                    <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginLeft: '6px' }}>
                                        {dep.ecosystem}
                                    </span>
                                </td>
                                <td style={{ fontFamily: 'monospace', fontSize: '12px' }}>{dep.version}</td>
                                <td>
                                    <span className={`badge ${dep.type === 'production' ? 'badge-info' : 'badge-low'}`}>
                                        {dep.type === 'production' ? 'prod' : 'dev'}
                                    </span>
                                </td>
                                <td>{dep.depth}</td>
                                <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                    {dep.introduced_by || 'direct'}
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
                                <td style={{ fontWeight: 600 }}>{dep.priority_score || 0}</td>
                                <td>
                                    <span className={`badge ${badgeClass(dep.blast_radius?.level || 'Low')}`}>
                                        {dep.blast_radius?.score || 0}
                                    </span>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>

            <div style={{ marginTop: '12px', fontSize: '12px', color: 'var(--text-muted)' }}>
                Showing {filtered.length} of {dependencies.length} dependencies
            </div>
        </div>
    );
}
