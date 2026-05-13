const API_BASE = '/api';

export async function scanRepo(url, token, context) {
    const body = { url, token: token || null };
    if (context) {
        body.context = context;
    }
    const resp = await fetch(`${API_BASE}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
    if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.detail || `Scan failed with status ${resp.status}`);
    }
    return resp.json();
}

export async function computeContext(context) {
    const resp = await fetch(`${API_BASE}/context`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(context),
    });
    if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.detail || `Context calculation failed with status ${resp.status}`);
    }
    return resp.json();
}

export async function getProgress() {
    const resp = await fetch(`${API_BASE}/progress`);
    return resp.json();
}

export async function getResults() {
    const resp = await fetch(`${API_BASE}/results`);
    if (!resp.ok) return null;
    return resp.json();
}

export async function getDependency(name) {
    const resp = await fetch(`${API_BASE}/dependency/${encodeURIComponent(name)}`);
    if (!resp.ok) return null;
    return resp.json();
}

export async function getGraph() {
    const resp = await fetch(`${API_BASE}/graph`);
    if (!resp.ok) return null;
    return resp.json();
}

export function getExportUrl(format) {
    return `${API_BASE}/export/${format}`;
}
