import React from 'react';
import RiskBreakdownChart from './charts/RiskBreakdownChart';

export default function RiskBreakdownModal({ dep, onClose }) {
    const expl = dep.risk_explanation || {};
    const factors = expl.factors || [];

    return (
        <div className="modal-overlay" onClick={onClose}>
            <div className="modal-content" onClick={e => e.stopPropagation()} style={{ maxWidth: '700px' }}>
                <div className="modal-header">
                    <h3 className="modal-title">Risk Breakdown - {dep.name}</h3>
                    <button className="modal-close" onClick={onClose}>&times;</button>
                </div>
                <div className="modal-body">
                    {/* Score Summary - New Model */}
                    <div style={{ display: 'flex', gap: '12px', marginBottom: '24px', flexWrap: 'wrap' }}>
                        <div className="card" style={{ flex: '1', minWidth: '100px', textAlign: 'center' }}>
                            <div className="card-title">Technical Risk</div>
                            <div className="card-value" style={{ color: 'var(--danger)' }}>{expl.technical_risk || 0}</div>
                        </div>
                        <div className="card" style={{ flex: '1', minWidth: '100px', textAlign: 'center' }}>
                            <div className="card-title">Eco Modifier</div>
                            <div className="card-value" style={{ color: 'var(--warning)' }}>{(expl.ecosystem_modifier || 1.0).toFixed(2)}x</div>
                        </div>
                        <div className="card" style={{ flex: '1', minWidth: '100px', textAlign: 'center' }}>
                            <div className="card-title">Context</div>
                            <div className="card-value" style={{ color: 'var(--accent-primary-hover)' }}>{(expl.context_multiplier || 1.0).toFixed(2)}x</div>
                        </div>
                        <div className="card" style={{ flex: '1', minWidth: '100px', textAlign: 'center' }}>
                            <div className="card-title">Final Risk</div>
                            <div className="card-value">{dep.risk_score}</div>
                        </div>
                    </div>

                    {/* Formula display */}
                    <div style={{ marginBottom: '20px', padding: '12px 16px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-color)' }}>
                        <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px' }}>Formula</div>
                        <div style={{ fontSize: '13px', color: 'var(--text-primary)', fontFamily: 'monospace' }}>
                            Final = Technical({expl.technical_risk || 0}) x EcoMod({(expl.ecosystem_modifier || 1).toFixed(2)}) x Context({(expl.context_multiplier || 1).toFixed(2)}) = <strong>{dep.risk_score}</strong>
                        </div>
                    </div>

                    {/* Factor Contributions Chart */}
                    {factors.length > 0 && (
                        <div style={{ marginBottom: '24px' }}>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '12px' }}>Factor Contributions</h4>
                            <RiskBreakdownChart factors={factors} />
                        </div>
                    )}

                    {/* Factor Details Table */}
                    {factors.length > 0 && (
                        <div style={{ marginBottom: '24px' }}>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '12px' }}>Factor Details</h4>
                            <div className="table-container">
                                <table className="data-table">
                                    <thead>
                                        <tr>
                                            <th>Factor</th>
                                            <th>Raw Score</th>
                                            <th>Weight</th>
                                            <th>Contribution</th>
                                            <th>Description</th>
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

                    {/* Narrative */}
                    {expl.narrative && (
                        <div>
                            <h4 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px' }}>Risk Explanation</h4>
                            <div className="narrative-box">{expl.narrative}</div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}
