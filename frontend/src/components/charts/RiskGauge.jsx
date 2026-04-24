import React from 'react';
import ReactECharts from 'echarts-for-react';

export default function RiskGauge({ score, level }) {
    const color = level === 'Critical' ? '#ef4444' : level === 'High' ? '#f97316' : level === 'Medium' ? '#eab308' : '#22c55e';

    const option = {
        series: [{
            type: 'gauge',
            startAngle: 200,
            endAngle: -20,
            min: 0,
            max: 100,
            splitNumber: 10,
            itemStyle: { color },
            progress: {
                show: true,
                width: 22,
                roundCap: true,
            },
            pointer: { show: false },
            axisLine: {
                lineStyle: {
                    width: 22,
                    color: [[1, 'rgba(255,255,255,0.06)']],
                },
                roundCap: true,
            },
            axisTick: { show: false },
            splitLine: { show: false },
            axisLabel: { show: false },
            detail: {
                valueAnimation: true,
                fontSize: 32,
                fontWeight: 700,
                fontFamily: 'Inter',
                color: '#f1f5f9',
                offsetCenter: [0, '0%'],
                formatter: '{value}',
            },
            title: {
                fontSize: 14,
                color: '#94a3b8',
                offsetCenter: [0, '30%'],
            },
            data: [{ value: score, name: level }],
        }],
        backgroundColor: 'transparent',
    };

    return <ReactECharts option={option} style={{ height: '260px' }} />;
}
