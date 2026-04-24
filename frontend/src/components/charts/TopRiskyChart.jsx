import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function TopRiskyChart({ dependencies }) {
    // Sort by priority/risk and take top 8 - use a COPY to avoid mutating
    const top = [...dependencies]
        .sort((a, b) => (b.priority_score || b.risk_score) - (a.priority_score || a.risk_score))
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
                // Use key-based lookup: match by name, not by index
                const dep = dependencies.find(dep => dep.name === d.name);
                if (!dep) return d.name;
                return `<strong>${dep.name}</strong><br/>Risk Score: ${dep.risk_score}<br/>Priority: ${dep.priority_score || 'N/A'}<br/>CVEs: ${dep.cve_count}`;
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
                value: d.risk_score,
                name: d.name,
                itemStyle: {
                    color: d.risk_level === 'Critical' ? '#ef4444' :
                        d.risk_level === 'High' ? '#f97316' :
                            d.risk_level === 'Medium' ? '#eab308' : '#22c55e',
                    borderRadius: [0, 4, 4, 0],
                },
            })),
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: '260px' }} />;
}
