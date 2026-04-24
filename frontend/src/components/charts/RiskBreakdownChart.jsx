import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function RiskBreakdownChart({ factors }) {
    if (!factors || factors.length === 0) return null;

    // Build display arrays from copies (never mutate original)
    const displayFactors = [...factors].reverse();
    const names = displayFactors.map(f => f.name);
    const scores = displayFactors.map(f => f.raw_score);

    const option = {
        tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            backgroundColor: '#1a1f2e',
            borderColor: 'rgba(255,255,255,0.1)',
            textStyle: { color: '#f1f5f9', fontFamily: 'Inter', fontSize: 12 },
            formatter: (params) => {
                const idx = params[0].dataIndex;
                // Use key-based lookup: match the displayed factor by its position in the reversed list
                const f = displayFactors[idx];
                if (!f) return '';
                const rawPct = (f.raw_score * 100).toFixed(1);
                return `<strong>${f.name}</strong><br/>Raw: ${rawPct}%<br/>Weighted: ${f.weighted_score.toFixed(1)}<br/>Weight: ${(f.weight * 100).toFixed(0)}%<br/>${f.description}`;
            },
        },
        grid: { left: '3%', right: '6%', bottom: '3%', top: '3%', containLabel: true },
        xAxis: {
            type: 'value',
            max: 1,
            axisLine: { lineStyle: { color: 'rgba(255,255,255,0.06)' } },
            axisLabel: {
                color: '#64748b', fontFamily: 'Inter', fontSize: 10,
                formatter: (v) => (v * 100).toFixed(0) + '%',
            },
            splitLine: { lineStyle: { color: 'rgba(255,255,255,0.04)' } },
        },
        yAxis: {
            type: 'category',
            data: names,
            axisLine: { show: false },
            axisTick: { show: false },
            axisLabel: {
                color: '#94a3b8',
                fontFamily: 'Inter',
                fontSize: 10,
                formatter: (v) => v.length > 22 ? v.substring(0, 22) + '...' : v,
            },
        },
        series: [{
            name: 'Score',
            type: 'bar',
            barWidth: '50%',
            data: scores.map((v, i) => ({
                value: v,
                itemStyle: {
                    color: v >= 0.7 ? '#ef4444' : v >= 0.4 ? '#f97316' : v >= 0.2 ? '#eab308' : '#22c55e',
                    borderRadius: [0, 3, 3, 0],
                },
            })),
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: `${Math.max(factors.length * 36, 200)}px` }} />;
}
