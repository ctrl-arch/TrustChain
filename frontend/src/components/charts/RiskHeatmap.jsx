import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function RiskHeatmap({ dependencies }) {
    const points = dependencies.map(d => ({
        name: d.name,
        value: [
            d.blast_radius?.score || 0,
            d.risk_score || 0,
            d.cve_count || 0,
        ],
        risk_level: d.risk_level,
    }));

    const option = {
        tooltip: {
            backgroundColor: '#1a1f2e',
            borderColor: 'rgba(255,255,255,0.1)',
            textStyle: { color: '#f1f5f9', fontFamily: 'Inter', fontSize: 13 },
            formatter: (p) => {
                return `<strong>${p.data.name}</strong><br/>Blast Radius: ${p.data.value[0]}<br/>Risk Score: ${p.data.value[1]}<br/>CVEs: ${p.data.value[2]}`;
            },
        },
        grid: { left: '10%', right: '8%', bottom: '12%', top: '8%' },
        xAxis: {
            name: 'Blast Radius',
            nameLocation: 'center',
            nameGap: 30,
            nameTextStyle: { color: '#94a3b8', fontFamily: 'Inter', fontSize: 12 },
            min: 0,
            max: 100,
            axisLine: { lineStyle: { color: 'rgba(255,255,255,0.06)' } },
            axisLabel: { color: '#64748b', fontFamily: 'Inter', fontSize: 11 },
            splitLine: { lineStyle: { color: 'rgba(255,255,255,0.04)' } },
        },
        yAxis: {
            name: 'Dependency Risk',
            nameLocation: 'center',
            nameGap: 40,
            nameTextStyle: { color: '#94a3b8', fontFamily: 'Inter', fontSize: 12 },
            min: 0,
            max: 100,
            axisLine: { lineStyle: { color: 'rgba(255,255,255,0.06)' } },
            axisLabel: { color: '#64748b', fontFamily: 'Inter', fontSize: 11 },
            splitLine: { lineStyle: { color: 'rgba(255,255,255,0.04)' } },
        },
        // Quadrant marking areas
        markArea: {
            silent: true,
            data: [[
                { xAxis: 50, yAxis: 50, itemStyle: { color: 'rgba(239, 68, 68, 0.05)' } },
                { xAxis: 100, yAxis: 100 },
            ]],
        },
        series: [{
            type: 'scatter',
            symbolSize: (val) => Math.max(8, Math.min(val[2] * 6 + 8, 30)),
            data: points,
            itemStyle: {
                color: (p) => {
                    const rl = p.data.risk_level;
                    if (rl === 'Critical') return '#ef4444';
                    if (rl === 'High') return '#f97316';
                    if (rl === 'Medium') return '#eab308';
                    return '#22c55e';
                },
                shadowBlur: 6,
                shadowColor: 'rgba(0,0,0,0.2)',
            },
            emphasis: {
                itemStyle: { shadowBlur: 12 },
            },
            markArea: {
                silent: true,
                data: [[
                    { xAxis: 50, yAxis: 50, itemStyle: { color: 'rgba(239, 68, 68, 0.04)' } },
                    { xAxis: 100, yAxis: 100 },
                ]],
            },
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: '260px' }} />;
}
