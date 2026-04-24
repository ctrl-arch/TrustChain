import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function SeverityChart({ data }) {
    const option = {
        tooltip: {
            trigger: 'item',
            backgroundColor: '#1a1f2e',
            borderColor: 'rgba(255,255,255,0.1)',
            textStyle: { color: '#f1f5f9', fontFamily: 'Inter', fontSize: 13 },
        },
        legend: {
            bottom: 0,
            textStyle: { color: '#94a3b8', fontFamily: 'Inter', fontSize: 12 },
            itemWidth: 10,
            itemHeight: 10,
            itemGap: 16,
        },
        series: [{
            type: 'pie',
            radius: ['45%', '70%'],
            center: ['50%', '45%'],
            avoidLabelOverlap: true,
            itemStyle: {
                borderRadius: 6,
                borderColor: '#1a1f2e',
                borderWidth: 3,
            },
            label: {
                show: true,
                fontSize: 12,
                color: '#94a3b8',
                fontFamily: 'Inter',
                formatter: '{b}\n{c}',
            },
            emphasis: {
                label: { fontSize: 14, fontWeight: 600 },
                itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.3)' },
            },
            data: [
                { value: data.critical_count, name: 'Critical', itemStyle: { color: '#ef4444' } },
                { value: data.high_count, name: 'High', itemStyle: { color: '#f97316' } },
                { value: data.medium_count, name: 'Medium', itemStyle: { color: '#eab308' } },
                { value: data.low_count, name: 'Low', itemStyle: { color: '#22c55e' } },
            ].filter(d => d.value > 0),
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: '260px' }} />;
}
