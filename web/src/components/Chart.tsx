import * as echarts from "echarts/core";
import { LineChart, BarChart } from "echarts/charts";
import { GridComponent, LegendComponent, TooltipComponent, DataZoomComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { useEffect, useRef } from "react";

echarts.use([LineChart, BarChart, GridComponent, LegendComponent, TooltipComponent, DataZoomComponent, CanvasRenderer]);

export interface Series { name: string; data: [number, number | null][]; color: string; yAxis?: number; type?: "line" | "bar"; area?: boolean }

export function TimeChart({ series, height = 260, yNames = ["", ""] }: { series: Series[]; height?: number; yNames?: [string, string] | string[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const chart = useRef<echarts.ECharts | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    chart.current = echarts.init(ref.current, undefined, { renderer: "canvas" });
    const ro = new ResizeObserver(() => chart.current?.resize());
    ro.observe(ref.current);
    return () => { ro.disconnect(); chart.current?.dispose(); };
  }, []);
  useEffect(() => {
    const dark = document.documentElement.classList.contains("dark");
    const text = dark ? "#8a99ad" : "#64748b";
    const grid = dark ? "#253040" : "#e3e6eb";
    chart.current?.setOption({
      animation: false,
      grid: { left: 48, right: 48, top: 28, bottom: 28 },
      tooltip: { trigger: "axis", backgroundColor: dark ? "#121820" : "#fff", borderColor: grid, textStyle: { color: dark ? "#e6edf5" : "#0f172a", fontSize: 12 } },
      legend: { top: 0, right: 0, textStyle: { color: text, fontSize: 12 }, itemWidth: 12, itemHeight: 8 },
      xAxis: { type: "time", axisLine: { lineStyle: { color: grid } }, axisLabel: { color: text, fontSize: 11 }, splitLine: { show: false } },
      yAxis: [0, 1].map((i) => ({ type: "value", name: yNames[i], nameTextStyle: { color: text, fontSize: 11 }, axisLabel: { color: text, fontSize: 11 },
        splitLine: { show: i === 0, lineStyle: { color: grid } } })),
      series: series.map((s) => ({
        name: s.name, type: s.type ?? "line", data: s.data, yAxisIndex: s.yAxis ?? 0, showSymbol: false, smooth: 0.2,
        lineStyle: { width: 2, color: s.color }, itemStyle: { color: s.color }, areaStyle: s.area ? { opacity: 0.12, color: s.color } : undefined,
        barMaxWidth: 8,
      })),
    }, true);
  }, [series, yNames]);
  return <div ref={ref} style={{ height }} className="w-full" />;
}
