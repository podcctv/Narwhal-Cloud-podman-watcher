import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts/core';
import { LineChart } from 'echarts/charts';
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import { HistoryPoint } from '../../api/types';

echarts.use([LineChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

function toMbps(bps?: number): number {
  const n = Number(bps);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number(((n * 8) / 1_000_000).toFixed(4));
}

interface NetworkChartProps {
  history: HistoryPoint[];
}

export const NetworkChart: React.FC<NetworkChartProps> = ({ history }) => {
  const chartRef = useRef<HTMLDivElement>(null);
  const chartInstance = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return;

    const instance = echarts.init(el);
    chartInstance.current = instance;

    const resizeChart = () => {
      if (!instance.isDisposed() && el.clientWidth > 0 && el.clientHeight > 0) {
        instance.resize();
      }
    };

    window.addEventListener('resize', resizeChart);

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(resizeChart);
      resizeObserver.observe(el);
    }

    return () => {
      window.removeEventListener('resize', resizeChart);
      resizeObserver?.disconnect();
      instance.dispose();
      if (chartInstance.current === instance) {
        chartInstance.current = null;
      }
    };
  }, []);

  useEffect(() => {
    const instance = chartInstance.current;
    if (!instance || instance.isDisposed()) return;

    const timestamps = history.map((h) => h.timestamp_iso_utc8?.split(' ')[1] || '');
    const rxSeries = history.map((h) => toMbps(h.net_rx_bps));
    const txSeries = history.map((h) => toMbps(h.net_tx_bps));

    const option: echarts.EChartsCoreOption = {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#ffffff',
        borderColor: '#cedae7',
        borderWidth: 1,
        textStyle: {
          color: '#0b1636',
          fontSize: 12,
          fontFamily: "'Plus Jakarta Sans', 'Segoe UI', sans-serif",
        },
        extraCssText: 'box-shadow: 0 8px 24px -10px rgba(7, 51, 101, 0.22); border-radius: 10px;',
        formatter: (params: any) => {
          if (!Array.isArray(params) || params.length === 0) return '';
          const time = params[0].name;
          let html = `<div style="font-family:Inconsolata,'Fira Code',monospace;font-weight:700;font-size:12px;margin-bottom:4px;color:#31485e">${time}</div>`;
          params.forEach((p: any) => {
            html += `<div style="display:flex;align-items:center;justify-content:space-between;gap:16px;font-size:12px;color:#0b1636">
              <span style="color:${p.color};font-weight:600">● ${p.seriesName}</span>
              <span style="font-family:Inconsolata,'Fira Code',monospace;font-weight:700;color:#0b1636">${p.value} Mbps</span>
            </div>`;
          });
          return html;
        },
      },
      legend: {
        data: ['下行 RX', '上行 TX'],
        textStyle: { color: '#475569', fontSize: 11 },
        top: 0,
        right: 10,
      },
      grid: {
        top: 30,
        left: 45,
        right: 15,
        bottom: 25,
      },
      xAxis: {
        type: 'category',
        data: timestamps,
        boundaryGap: false,
        axisLine: { lineStyle: { color: '#cedae7' } },
        axisLabel: { color: '#475569', fontSize: 10, fontFamily: "Inconsolata, 'Fira Code', monospace" },
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#e1ebf4' } },
        axisLabel: {
          color: '#475569',
          fontSize: 10,
          fontFamily: "Inconsolata, 'Fira Code', monospace",
          formatter: '{value} M',
        },
      },
      series: [
        {
          name: '下行 RX',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: rxSeries,
          itemStyle: { color: '#147468' },
          lineStyle: { width: 2 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(20, 116, 104, 0.22)' },
              { offset: 1, color: 'rgba(20, 116, 104, 0.0)' },
            ]),
          },
        },
        {
          name: '上行 TX',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: txSeries,
          itemStyle: { color: '#087bff' },
          lineStyle: { width: 2 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(8, 123, 255, 0.22)' },
              { offset: 1, color: 'rgba(8, 123, 255, 0.0)' },
            ]),
          },
        },
      ],
    };

    instance.setOption(option);
  }, [history]);

  return <div ref={chartRef} className="h-56 w-full" />;
};
