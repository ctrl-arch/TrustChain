import React from 'react';
import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import DependencyDetail from './pages/DependencyDetail';
import GraphView from './pages/GraphView';

export default function App() {
    return (
        <BrowserRouter>
            <div className="app-shell">
                <header className="topbar">
                    <div className="topbar-inner">
                        <NavLink to="/" className="logo-link">
                            <span className="logo-icon">&#9741;</span>
                            <span className="logo-text">TrustChain</span>
                        </NavLink>
                        <nav className="topbar-nav">
                            <NavLink to="/" end className={({ isActive }) => isActive ? 'nav-item active' : 'nav-item'}>
                                Dashboard
                            </NavLink>
                            <NavLink to="/graph" className={({ isActive }) => isActive ? 'nav-item active' : 'nav-item'}>
                                Dependency Graph
                            </NavLink>
                        </nav>
                    </div>
                </header>
                <main className="main-content">
                    <Routes>
                        <Route path="/" element={<Dashboard />} />
                        <Route path="/dependency/:name" element={<DependencyDetail />} />
                        <Route path="/graph" element={<GraphView />} />
                    </Routes>
                </main>
                <footer className="app-footer">
                    <p>TrustChain v2.0 | Dependency Risk Intelligence Platform</p>
                </footer>
            </div>
        </BrowserRouter>
    );
}
