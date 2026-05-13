import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { scanRepo, getProgress, getResults } from '../api';
import RiskGauge from '../components/charts/RiskGauge';
import SeverityChart from '../components/charts/SeverityChart';
import RiskHeatmap from '../components/charts/RiskHeatmap';
import TopRiskyChart from '../components/charts/TopRiskyChart';
import DependencyTable from '../components/DependencyTable';
import CVEListModal from '../components/CVEListModal';
import CVEDetailModal from '../components/CVEDetailModal';
import RiskBreakdownModal from '../components/RiskBreakdownModal';

const APP_TYPES = [
    'Financial System', 'Healthcare', 'SaaS', 'Internal Tool',
    'Marketplace', 'Identity and Authentication', 'AI/ML System', 'Critical Infrastructure',
];

const EXPOSURES = ['Internal', 'Customer Facing', 'Public API', 'Internet Facing'];

const DATA_SENSITIVITIES = ['PII', 'Financial Data', 'Credentials'];

const ENVIRONMENTS = ['Production', 'Staging', 'Development'];

export default function Dashboard() {
    // Wizard step: 'context' or 'scan' or 'results'
    const [step, setStep] = useState('context');
    const [url, setUrl] = useState('');
    const [token, setToken] = useState('');
    const [showToken, setShowToken] = useState(false);
    const [scanning, setScanning] = useState(false);
    const [progress, setProgress] = useState({ status: 'idle', step: '', progress: 0 });
    const [data, setData] = useState(null);
    const [error, setError] = useState('');
    const [selectedDep, setSelectedDep] = useState(null);
    const [showCVEList, setShowCVEList] = useState(false);
    const [showCVEDetail, setShowCVEDetail] = useState(null);
    const [showRiskBreakdown, setShowRiskBreakdown] = useState(null);
    const navigate = useNavigate();
    const pollRef = useRef(null);

    // Context state
    const [selectedAppTypes, setSelectedAppTypes] = useState([]);
    const [selectedExposure, setSelectedExposure] = useState('Internal');
    const [selectedDataSensitivity, setSelectedDataSensitivity] = useState([]);
    const [selectedEnvironment, setSelectedEnvironment] = useState('Production');

    useEffect(() => {
        getResults().then(d => {
            if (d) {
                setData(d);
                setStep('results');
            }
        }).catch(() => { });
        return () => { if (pollRef.current) clearInterval(pollRef.current); };
    }, []);

    const toggleMultiSelect = (list, setList, value) => {
        if (list.includes(value)) {
            setList(list.filter(v => v !== value));
        } else {
            setList([...list, value]);
        }
    };

    const handleProceedToScan = () => {
        setStep('scan');
    };

    const handleBackToContext = () => {
        setStep('context');
    };

    const handleScan = async () => {
        if (!url) return;
        setScanning(true);
        setError('');
        setProgress({ status: 'running', step: 'Starting scan...', progress: 0 });

        pollRef.current = setInterval(async () => {
            try {
                const p = await getProgress();
                setProgress(p);
            } catch (e) { }
        }, 1000);

        try {
            const context = {
                exposure: selectedExposure,
                data_sensitivity: selectedDataSensitivity,
                app_types: selectedAppTypes,
                environment: selectedEnvironment,
            };
            const result = await scanRepo(url, token, context);
            setData(result);
            setStep('results');
            setProgress({ status: 'done', step: 'Scan complete', progress: 100 });
        } catch (e) {
            setError(e.message);
            setProgress({ status: 'error', step: e.message, progress: 0 });
        } finally {
            setScanning(false);
            if (pollRef.current) clearInterval(pollRef.current);
        }
    };

    const handleNewScan = () => {
        setData(null);
        setUrl('');
        setError('');
        setStep('context');
    };

    const handleDepClick = (dep) => {
        navigate(`/dependency/${encodeURIComponent(dep.id || dep.name)}`);
    };

    const handleCVEClick = (dep) => {
        setSelectedDep(dep);
        setShowCVEList(true);
    };

    const handleRiskClick = (dep) => {
        setShowRiskBreakdown(dep);
    };

    // ---- Context Step ----
    if (step === 'context') {
        return (
            <div className="context-wizard">
                <div className="wizard-header">
                    <div className="wizard-step-indicator">
                        <div className="wizard-step active">
                            <span className="wizard-step-num">1</span>
                            <span className="wizard-step-label">Application Context</span>
                        </div>
                        <div className="wizard-step-line"></div>
                        <div className="wizard-step">
                            <span className="wizard-step-num">2</span>
                            <span className="wizard-step-label">Configure Repository</span>
                        </div>
                        <div className="wizard-step-line"></div>
                        <div className="wizard-step">
                            <span className="wizard-step-num">3</span>
                            <span className="wizard-step-label">Results</span>
                        </div>
                    </div>
                </div>

                <div className="context-card">
                    <h2 className="context-title">Application Context</h2>
                    <p className="context-subtitle">
                        Define your application's context to calibrate risk scoring. Higher exposure
                        and sensitivity increase the importance of discovered vulnerabilities.
                    </p>

                    {/* Application Type */}
                    <div className="context-section">
                        <label className="context-label">Application Type <span className="context-hint">(select all that apply)</span></label>
                        <div className="context-chips">
                            {APP_TYPES.map(t => (
                                <button
                                    key={t}
                                    className={`context-chip ${selectedAppTypes.includes(t) ? 'selected' : ''}`}
                                    onClick={() => toggleMultiSelect(selectedAppTypes, setSelectedAppTypes, t)}
                                >
                                    {t}
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Exposure */}
                    <div className="context-section">
                        <label className="context-label">Exposure <span className="context-hint">(select one)</span></label>
                        <div className="context-chips">
                            {EXPOSURES.map(e => (
                                <button
                                    key={e}
                                    className={`context-chip ${selectedExposure === e ? 'selected' : ''}`}
                                    onClick={() => setSelectedExposure(e)}
                                >
                                    {e}
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Data Sensitivity */}
                    <div className="context-section">
                        <label className="context-label">Data Sensitivity <span className="context-hint">(select all that apply)</span></label>
                        <div className="context-chips">
                            {DATA_SENSITIVITIES.map(d => (
                                <button
                                    key={d}
                                    className={`context-chip ${selectedDataSensitivity.includes(d) ? 'selected' : ''}`}
                                    onClick={() => toggleMultiSelect(selectedDataSensitivity, setSelectedDataSensitivity, d)}
                                >
                                    {d}
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Environment */}
                    <div className="context-section">
                        <label className="context-label">Environment <span className="context-hint">(select one)</span></label>
                        <div className="context-chips">
                            {ENVIRONMENTS.map(e => (
                                <button
                                    key={e}
                                    className={`context-chip ${selectedEnvironment === e ? 'selected' : ''}`}
                                    onClick={() => setSelectedEnvironment(e)}
                                >
                                    {e}
                                </button>
                            ))}
                        </div>
                    </div>

                    <div className="context-actions">
                        <button className="btn-primary" onClick={handleProceedToScan}>
                            Continue to Repository
                        </button>
                    </div>
                </div>
            </div>
        );
    }

    // ---- Scan Step ----
    if (step === 'scan') {
        return (
            <div className="context-wizard">
                <div className="wizard-header">
                    <div className="wizard-step-indicator">
                        <div className="wizard-step completed">
                            <span className="wizard-step-num">&#10003;</span>
                            <span className="wizard-step-label">Application Context</span>
                        </div>
                        <div className="wizard-step-line active"></div>
                        <div className="wizard-step active">
                            <span className="wizard-step-num">2</span>
                            <span className="wizard-step-label">Configure Repository</span>
                        </div>
                        <div className="wizard-step-line"></div>
                        <div className="wizard-step">
                            <span className="wizard-step-num">3</span>
                            <span className="wizard-step-label">Results</span>
                        </div>
                    </div>
                </div>

                <div className="context-card">
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '20px' }}>
                        <h2 className="context-title" style={{ marginBottom: 0 }}>Configure Repository</h2>
                        <button className="btn-secondary" onClick={handleBackToContext} style={{ fontSize: '12px' }}>
                            &#8592; Back to Context
                        </button>
                    </div>

                    {/* Context summary pill */}
                    <div className="context-summary-bar">
                        <span className="context-summary-pill">
                            Exposure: <strong>{selectedExposure}</strong>
                        </span>
                        {selectedAppTypes.length > 0 && (
                            <span className="context-summary-pill">
                                App: <strong>{selectedAppTypes.join(', ')}</strong>
                            </span>
                        )}
                        {selectedDataSensitivity.length > 0 && (
                            <span className="context-summary-pill">
                                Data: <strong>{selectedDataSensitivity.join(', ')}</strong>
                            </span>
                        )}
                        <span className="context-summary-pill">
                            Environment: <strong>{selectedEnvironment}</strong>
                        </span>
                    </div>

                    <div className="scan-form" style={{ flexDirection: 'column' }}>
                        <input
                            id="repo-url-input"
                            className="scan-input"
                            type="text"
                            placeholder="Enter GitHub repository URL (e.g., https://github.com/psf/requests)"
                            value={url}
                            onChange={e => setUrl(e.target.value)}
                            onKeyDown={e => e.key === 'Enter' && handleScan()}
                            disabled={scanning}
                        />
                        {showToken && (
                            <input
                                id="pat-token-input"
                                className="scan-input"
                                type="password"
                                placeholder="GitHub Personal Access Token (for private repos)"
                                value={token}
                                onChange={e => setToken(e.target.value)}
                                disabled={scanning}
                            />
                        )}
                        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                            <button
                                className="btn-secondary"
                                onClick={() => setShowToken(!showToken)}
                                style={{ fontSize: '12px' }}
                            >
                                {showToken ? 'Hide Token' : 'Private Repo?'}
                            </button>
                            <div style={{ flex: 1 }}></div>
                            <button
                                id="scan-button"
                                className="btn-primary"
                                onClick={handleScan}
                                disabled={scanning || !url}
                            >
                                {scanning ? 'Scanning...' : 'Scan Repository'}
                            </button>
                        </div>
                    </div>

                    {scanning && (
                        <div className="progress-container">
                            <div className="progress-bar-bg">
                                <div className="progress-bar-fill" style={{ width: `${progress.progress}%` }} />
                            </div>
                            <p className="progress-text">{progress.step}</p>
                        </div>
                    )}

                    {error && (
                        <div style={{ marginTop: '12px', padding: '12px 16px', background: 'var(--danger-bg)', borderRadius: 'var(--radius-md)', color: 'var(--danger)', fontSize: '13px' }}>
                            {error}
                        </div>
                    )}
                </div>
            </div>
        );
    }

    // ---- Results Step ----
    return (
        <div>
            {data && (
                <>
                    {/* Repository Info */}
                    <div style={{ marginBottom: '20px', display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
                        <h2 style={{ fontSize: '22px', fontWeight: 700 }}>
                            {data.repo_metadata?.full_name || data.repo_metadata?.name}
                        </h2>
                        <span className={`badge badge-${data.repository_risk_level?.toLowerCase()}`}>
                            {data.repository_risk_level}
                        </span>
                        <div style={{ flex: 1 }}></div>
                        <button className="btn-secondary" onClick={handleNewScan} style={{ fontSize: '12px' }}>
                            New Scan
                        </button>
                    </div>

                    {/* Context indicator */}
                    {data.context && (
                        <div className="context-summary-bar" style={{ marginBottom: '16px' }}>
                            <span className="context-summary-pill highlight">
                                Context Multiplier: <strong>{data.context.value}x</strong>
                            </span>
                            {data.context.environment_label && (
                                <span className="context-summary-pill">
                                    Environment: <strong>{data.context.environment_label}</strong>
                                </span>
                            )}
                            {data.context.exposure_label && data.context.exposure_label !== 'Internal' && (
                                <span className="context-summary-pill">
                                    {data.context.exposure_label}
                                </span>
                            )}
                            {data.context.data_sensitivity_labels?.map(d => (
                                <span key={d} className="context-summary-pill">{d}</span>
                            ))}
                            {data.context.app_type_labels?.map(a => (
                                <span key={a} className="context-summary-pill">{a}</span>
                            ))}
                        </div>
                    )}

                    {/* Summary Cards */}
                    <div className="summary-grid">
                        <div className="summary-card info">
                            <div className="card-title">Repository Priority</div>
                            <div className="card-value">{data.repository_risk_score}</div>
                            <div className="card-subtitle">out of 100</div>
                        </div>
                        <div className="summary-card info">
                            <div className="card-title">Dependencies</div>
                            <div className="card-value">{data.total_dependencies}</div>
                            <div className="card-subtitle">{data.vulnerable_dependencies} vulnerable</div>
                        </div>
                        <div className="summary-card critical">
                            <div className="card-title">Critical</div>
                            <div className="card-value" style={{ color: 'var(--critical)' }}>{data.critical_count}</div>
                            <div className="card-subtitle">critical priority</div>
                        </div>
                        <div className="summary-card high">
                            <div className="card-title">High</div>
                            <div className="card-value" style={{ color: 'var(--high)' }}>{data.high_count}</div>
                            <div className="card-subtitle">high priority</div>
                        </div>
                        <div className="summary-card medium">
                            <div className="card-title">Medium</div>
                            <div className="card-value" style={{ color: 'var(--medium)' }}>{data.medium_count}</div>
                            <div className="card-subtitle">medium priority</div>
                        </div>
                    </div>

                    {/* Repository Score Explanation */}
                    {data.repository_explanation && (
                        <div className="card" style={{ marginBottom: '24px' }}>
                            <div className="card-title">Repository Score Explanation</div>
                            <div className="repo-explanation-grid">
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Dependencies</span>
                                    <span className="sidebar-metric-value">{data.repository_explanation.dependency_count ?? data.total_dependencies}</span>
                                </div>
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Vulnerable Packages</span>
                                    <span className="sidebar-metric-value">{data.repository_explanation.vulnerable_packages ?? data.vulnerable_dependencies}</span>
                                </div>
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">High-Priority Packages</span>
                                    <span className="sidebar-metric-value">{data.repository_explanation.high_priority_dependencies ?? data.repository_explanation.high_risk_dependencies ?? 0}</span>
                                </div>
                                <div className="sidebar-metric">
                                    <span className="sidebar-metric-label">Context Effect</span>
                                    <span className="sidebar-metric-value">{Number(data.repository_explanation.context_multiplier || 1).toFixed(2)}x</span>
                                </div>
                            </div>
                            <p className="structured-text" style={{ marginTop: '12px' }}>
                                {data.repository_explanation.context_effect}
                            </p>
                            <p className="structured-text" style={{ marginTop: '8px' }}>
                                {data.repository_explanation.summary}
                            </p>
                            {data.repository_explanation.top_priority_dependencies?.length > 0 && (
                                <p className="structured-text" style={{ marginTop: '8px' }}>
                                    Top priority dependencies: {data.repository_explanation.top_priority_dependencies.map(d => d.name).join(', ')}
                                </p>
                            )}
                        </div>
                    )}

                    {/* Charts Grid */}
                    <div className="charts-grid">
                        <div className="chart-card">
                            <div className="chart-header">
                                <span className="chart-title">Repository Priority Score</span>
                            </div>
                            <RiskGauge score={data.repository_risk_score} level={data.repository_risk_level} />
                        </div>

                        <div className="chart-card">
                            <div className="chart-header">
                                <span className="chart-title">Priority Distribution</span>
                            </div>
                            <SeverityChart data={data} />
                        </div>

                        <div className="chart-card">
                            <div className="chart-header">
                                <span className="chart-title">Top Priority Dependencies</span>
                            </div>
                            <TopRiskyChart dependencies={data.dependencies} />
                        </div>

                        <div className="chart-card">
                            <div className="chart-header">
                                <span className="chart-title">Priority Heatmap (Effective Priority vs Blast Radius)</span>
                            </div>
                            <RiskHeatmap dependencies={data.dependencies} />
                        </div>
                    </div>

                    {/* Risk Summary */}
                    <div className="card" style={{ marginBottom: '24px' }}>
                        <div className="card-title">Risk Summary</div>
                        <p style={{ fontSize: '14px', color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                            {data.risk_summary}
                        </p>
                    </div>

                    {/* Export Buttons */}
                    <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
                        <a href="/api/export/json" target="_blank" rel="noopener noreferrer" className="btn-secondary" style={{ textDecoration: 'none' }}>
                            Export JSON
                        </a>
                        <a href="/api/export/csv" target="_blank" rel="noopener noreferrer" className="btn-secondary" style={{ textDecoration: 'none' }}>
                            Export CSV
                        </a>
                    </div>

                    {/* Dependency Table */}
                    <DependencyTable
                        dependencies={data.dependencies}
                        onDepClick={handleDepClick}
                        onCVEClick={handleCVEClick}
                        onRiskClick={handleRiskClick}
                    />
                </>
            )}

            {!data && !scanning && (
                <div style={{ textAlign: 'center', padding: '80px 20px' }}>
                    <div style={{ fontSize: '48px', marginBottom: '16px', opacity: 0.3 }}>&#9741;</div>
                    <h2 style={{ fontSize: '24px', fontWeight: 700, marginBottom: '8px', color: 'var(--text-primary)' }}>
                        TrustChain
                    </h2>
                    <p style={{ fontSize: '15px', color: 'var(--text-secondary)', maxWidth: '500px', margin: '0 auto' }}>
                        Enter a GitHub repository URL to analyze its dependency supply chain risk.
                        Supports Python, Node.js, and Java ecosystems.
                    </p>
                </div>
            )}

            {/* Modals */}
            {showCVEList && selectedDep && (
                <CVEListModal
                    dep={selectedDep}
                    onClose={() => { setShowCVEList(false); setSelectedDep(null); }}
                    onViewDetail={(vuln) => { setShowCVEList(false); setShowCVEDetail(vuln); }}
                />
            )}

            {showCVEDetail && (
                <CVEDetailModal
                    vuln={showCVEDetail}
                    dep={selectedDep}
                    onClose={() => setShowCVEDetail(null)}
                    onBack={() => { setShowCVEDetail(null); setShowCVEList(true); }}
                />
            )}

            {showRiskBreakdown && (
                <RiskBreakdownModal
                    dep={showRiskBreakdown}
                    onClose={() => setShowRiskBreakdown(null)}
                />
            )}
        </div>
    );
}
