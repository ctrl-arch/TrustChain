import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function TopRiskyChart({ dependencies }) {
    // Sort by effective priority and take top 8 - use a COPY to avoid mutating
    const top = [...dependencies]
        .sort((a, b) => (b.priority_score ?? b.risk_score ?? 0) - (a.priority_score ?? a.risk_score ?? 0))
        .slice(0, 8);

    // Build arrays in display order (reversed for horizontal bar chart)
    // IMPORTANT: Use key-based mapping, not index-based
    const displayData = [...top].reverse();

    const option = {
        tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            backgroundColor: '#1a1f2e',
            borderColor: 'rgba(255,255,255,0.1)',
            textStyle: { color: '#f1f5f9', fontFamily: 'Inter', fontSize: 13 },
            formatter: (params) => {
                const d = params[0];
                const dep = d.data;
                if (!dep) return d.name;
                return `<strong>${dep.fullName}</strong><br/>Effective Priority: ${dep.priorityScore}<br/>Intrinsic Risk: ${dep.riskScore}<br/>CVEs: ${dep.cveCount}`;
            },
        },
        grid: { left: '3%', right: '8%', bottom: '3%', top: '8%', containLabel: true },
        xAxis: {
            type: 'value',
            max: 100,
            axisLine: { lineStyle: { color: 'rgba(255,255,255,0.06)' } },
            axisLabel: { color: '#64748b', fontFamily: 'Inter', fontSize: 11 },
            splitLine: { lineStyle: { color: 'rgba(255,255,255,0.04)' } },
        },
        yAxis: {
            type: 'category',
            data: displayData.map(d => d.name),
            axisLine: { show: false },
            axisTick: { show: false },
            axisLabel: {
                color: '#94a3b8',
                fontFamily: 'Inter',
                fontSize: 11,
                formatter: (v) => v.length > 18 ? v.substring(0, 18) + '...' : v,
            },
        },
        series: [{
            type: 'bar',
            barWidth: '55%',
            data: displayData.map(d => ({
                value: d.priority_score ?? d.risk_score ?? 0,
                name: d.name,
                fullName: d.name,
                riskScore: d.risk_score,
                priorityScore: d.priority_score,
                cveCount: d.cve_count,
                itemStyle: {
                    color: (d.priority_score ?? d.risk_score ?? 0) >= 75 ? '#ef4444' :
                        (d.priority_score ?? d.risk_score ?? 0) >= 50 ? '#f97316' :
                            (d.priority_score ?? d.risk_score ?? 0) >= 25 ? '#eab308' : '#22c55e',
                    borderRadius: [0, 4, 4, 0],
                },
            })),
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: '260px' }} />;
}
