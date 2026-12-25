"use client";

import React, { useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertOctagon,
  Cpu,
  Pause,
  Play,
  Radar,
  ShieldAlert,
  Square,
  Upload,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { FlowInspectorDrawer } from "@/components/FlowInspectorDrawer";
import { TopNav } from "@/components/TopNav";
import { aegisApi } from "@/lib/api";
import type { FlowEvent } from "@/lib/types";
import { useTrafficStream } from "@/lib/useTrafficStream";
import { cn, formatNumber, getThreatBadgeClasses } from "@/lib/utils";

const CLASS_COLORS: Record<string, string> = {
  BENIGN: "#10b981",
  DDoS: "#f43f5e",
  PortScan: "#f59e0b",
  BruteForce: "#fb923c",
  Botnet: "#a855f7",
  WebAttack: "#ec4899",
  "Zero-Day Anomaly": "#d946ef",
};

export default function SocCommandCenterPage() {
  const {
    connected,
    streamMode,
    flows,
    status,
    setStatus,
    timeline,
    resetLocalStream,
  } = useTrafficStream(100);
  const [selectedFlow, setSelectedFlow] = useState<FlowEvent | null>(null);
  const [labelFilter, setLabelFilter] = useState<string>("ALL");
  const [uploading, setUploading] = useState(false);
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleControl = async (payload: {
    action?: "start" | "pause" | "stop";
    speed?: number;
    scenario?: string;
  }) => {
    try {
      const next = await aegisApi.controlStream(payload);
      setStatus(next);
      if (payload.action === "stop") {
        resetLocalStream();
      }
    } catch (err) {
      console.error("Stream control failed:", err);
    }
  };

  const handleCsvUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setUploadMsg(null);
    try {
      const res = await aegisApi.uploadCsvStream(file);
      setStatus(res.status);
      setUploadMsg(res.message);
    } catch (err) {
      setUploadMsg(
        `Upload failed: ${err instanceof Error ? err.message : "Invalid CSV"}`
      );
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const donutData = useMemo(() => {
    return Object.entries(status.class_counts || {})
      .filter(([, value]) => value > 0)
      .map(([name, value]) => ({
        name,
        value,
        color: CLASS_COLORS[name] || "#64748b",
      }));
  }, [status.class_counts]);

  const highSeverityTicker = useMemo(
    () =>
      flows
        .filter((f) => f.predicted_label !== "BENIGN" || f.is_zero_day)
        .slice(0, 6),
    [flows]
  );

  const filteredFlows = useMemo(() => {
    if (labelFilter === "ALL") return flows;
    if (labelFilter === "THREATS") {
      return flows.filter((f) => f.predicted_label !== "BENIGN" || f.is_zero_day);
    }
    return flows.filter((f) => f.predicted_label === labelFilter);
  }, [flows, labelFilter]);

  const kpis = status.kpis;

  return (
    <div className="min-h-screen bg-background text-foreground">
      <TopNav wsConnected={connected} streamMode={streamMode} />

      <main className="mx-auto max-w-[1600px] space-y-5 px-4 py-5 sm:px-6">
        {/* Live Alert Ticker */}
        <div className="flex items-center gap-3 overflow-hidden rounded-xl border bg-card/80 px-4 py-2.5 shadow-sm">
          <span className="flex shrink-0 items-center gap-1.5 rounded-md bg-rose-500/15 px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider text-rose-400">
            <Radar className="h-3.5 w-3.5 animate-spin" />
            Live Threat Ticker
          </span>
          <div className="flex flex-1 items-center gap-4 overflow-x-auto text-xs">
            {highSeverityTicker.length === 0 ? (
              <span className="text-muted-foreground">
                Monitoring perimeter flows — no active intrusion alerts in current buffer.
              </span>
            ) : (
              highSeverityTicker.map((alert) => (
                <button
                  key={alert.flow_id}
                  type="button"
                  onClick={() => setSelectedFlow(alert)}
                  className="flex shrink-0 items-center gap-2 rounded-md border bg-background/70 px-2.5 py-1 transition-colors hover:border-primary/50"
                >
                  <span
                    className={cn(
                      "rounded px-1.5 py-0.5 text-[10px] font-bold",
                      getThreatBadgeClasses(alert.predicted_label)
                    )}
                  >
                    {alert.predicted_label}
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {alert.src_ip} → {alert.dst_ip}:{alert.dst_port}
                  </span>
                  <span className="font-mono text-[11px] font-semibold text-foreground">
                    {(alert.confidence * 100).toFixed(0)}%
                  </span>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Stream Control Bar */}
        <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-card p-4 shadow-sm">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleControl({ action: "start" })}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                status.state === "RUNNING"
                  ? "bg-primary text-primary-foreground"
                  : "border bg-background hover:bg-muted"
              )}
            >
              <Play className="h-3.5 w-3.5" />
              Start
            </button>
            <button
              type="button"
              onClick={() => handleControl({ action: "pause" })}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                status.state === "PAUSED"
                  ? "bg-amber-500 text-black"
                  : "border bg-background hover:bg-muted"
              )}
            >
              <Pause className="h-3.5 w-3.5" />
              Pause
            </button>
            <button
              type="button"
              onClick={() => handleControl({ action: "stop" })}
              className="flex items-center gap-1.5 rounded-lg border bg-background px-3 py-1.5 text-xs font-semibold hover:bg-muted"
            >
              <Square className="h-3.5 w-3.5" />
              Reset
            </button>

            <div className="mx-1 h-5 w-px bg-border" />

            <span className="text-xs font-medium text-muted-foreground">Speed:</span>
            {[1, 2, 5].map((spd) => (
              <button
                key={spd}
                type="button"
                onClick={() => handleControl({ speed: spd })}
                className={cn(
                  "rounded-md px-2.5 py-1 font-mono text-xs font-semibold transition-colors",
                  status.speed === spd
                    ? "bg-primary/20 text-primary ring-1 ring-primary/40"
                    : "border bg-background text-muted-foreground hover:text-foreground"
                )}
              >
                {spd}x
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label className="text-xs font-medium text-muted-foreground">
              Scenario:
            </label>
            <select
              value={status.scenario}
              onChange={(e) => handleControl({ scenario: e.target.value })}
              className="rounded-lg border bg-background px-3 py-1.5 text-xs font-medium outline-none focus:ring-1 focus:ring-primary"
            >
              {status.available_scenarios.map((sc) => (
                <option key={sc} value={sc}>
                  {sc}
                </option>
              ))}
            </select>

            <input
              ref={fileInputRef}
              type="file"
              accept=".csv"
              onChange={handleCsvUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={uploading}
              className="flex items-center gap-1.5 rounded-lg border bg-background px-3 py-1.5 text-xs font-semibold hover:bg-muted disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5 text-primary" />
              {uploading ? "Uploading CSV..." : "Upload CSV Replay"}
            </button>
          </div>
        </section>

        {uploadMsg && (
          <div className="rounded-lg border border-primary/30 bg-primary/10 px-4 py-2 text-xs font-medium text-primary">
            {uploadMsg}
          </div>
        )}

        {/* Top Telemetry KPIs */}
        <section className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          {[
            {
              label: "Flows Analyzed",
              value: formatNumber(kpis.flows_analyzed, 0),
              sub: `${status.state} • ${status.speed}x replay`,
              icon: Activity,
              accent: "text-primary",
            },
            {
              label: "Malicious Ratio",
              value: `${kpis.malicious_ratio.toFixed(1)}%`,
              sub: `${formatNumber(kpis.malicious_count, 0)} flagged flows`,
              icon: ShieldAlert,
              accent: "text-rose-400",
            },
            {
              label: "Active Threats",
              value: formatNumber(kpis.active_threats, 0),
              sub: "Tier-1 + Tier-2 detections",
              icon: AlertOctagon,
              accent: "text-orange-400",
            },
            {
              label: "Avg Inference Latency",
              value: `${kpis.avg_inference_ms.toFixed(2)} ms`,
              sub: "XGBoost + TreeSHAP (<10ms)",
              icon: Zap,
              accent: "text-emerald-400",
            },
            {
              label: "Zero-Day Anomalies",
              value: formatNumber(kpis.zero_day_count, 0),
              sub: "Isolation Forest Guard",
              icon: Cpu,
              accent: "text-fuchsia-400",
            },
          ].map((kpi) => {
            const Icon = kpi.icon;
            return (
              <div
                key={kpi.label}
                className="rounded-xl border bg-card p-4 shadow-sm"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-muted-foreground">
                    {kpi.label}
                  </span>
                  <Icon className={cn("h-4 w-4", kpi.accent)} />
                </div>
                <div className="mt-2 font-mono text-2xl font-bold tracking-tight">
                  {kpi.value}
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground">{kpi.sub}</p>
              </div>
            );
          })}
        </section>

        {/* Charts Row */}
        <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {/* Real-Time Traffic Area Chart */}
          <div className="rounded-xl border bg-card p-5 shadow-sm lg:col-span-2">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold">
                  Real-Time Network Traffic Telemetry
                </h2>
                <p className="text-xs text-muted-foreground">
                  Per-second Benign, Known Intrusion, and Zero-Day Anomaly stream
                </p>
              </div>
              <div className="flex items-center gap-3 text-[11px]">
                <span className="flex items-center gap-1 text-emerald-400">
                  <span className="h-2 w-2 rounded-full bg-emerald-500" />
                  Benign
                </span>
                <span className="flex items-center gap-1 text-rose-400">
                  <span className="h-2 w-2 rounded-full bg-rose-500" />
                  Attack
                </span>
                <span className="flex items-center gap-1 text-fuchsia-400">
                  <span className="h-2 w-2 rounded-full bg-fuchsia-500" />
                  Zero-Day
                </span>
              </div>
            </div>

            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline}>
                  <defs>
                    <linearGradient id="gBenign" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gAttack" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gZero" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#d946ef" stopOpacity={0.5} />
                      <stop offset="95%" stopColor="#d946ef" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis dataKey="time" tick={{ fontSize: 11 }} stroke="#64748b" />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} stroke="#64748b" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "hsl(var(--popover))",
                      borderColor: "hsl(var(--border))",
                      borderRadius: "0.5rem",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="benign"
                    name="Benign"
                    stroke="#10b981"
                    fill="url(#gBenign)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="attack"
                    name="Known Attack"
                    stroke="#f43f5e"
                    fill="url(#gAttack)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="zeroDay"
                    name="Zero-Day"
                    stroke="#d946ef"
                    fill="url(#gZero)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Attack Distribution Donut */}
          <div className="rounded-xl border bg-card p-5 shadow-sm">
            <h2 className="text-sm font-semibold">Attack Class Distribution</h2>
            <p className="mb-2 text-xs text-muted-foreground">
              Cumulative Tier-1 & Tier-2 verdicts
            </p>
            <div className="h-52 w-full">
              {donutData.length === 0 ? (
                <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                  Waiting for incoming flows...
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={donutData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={48}
                      outerRadius={78}
                      paddingAngle={3}
                    >
                      {donutData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "hsl(var(--popover))",
                        borderColor: "hsl(var(--border))",
                        borderRadius: "0.5rem",
                        fontSize: "12px",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>
            <div className="mt-2 flex flex-wrap gap-2">
              {donutData.map((d) => (
                <span
                  key={d.name}
                  className="flex items-center gap-1.5 rounded-md border bg-background/60 px-2 py-0.5 text-[11px]"
                >
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: d.color }}
                  />
                  <span>{d.name}</span>
                  <span className="font-mono font-bold">{d.value}</span>
                </span>
              ))}
            </div>
          </div>
        </section>

        {/* Live Scrolling Flow Table */}
        <section className="rounded-xl border bg-card shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold">
                Live Packet Flow Stream & Dual-XAI Inspector
              </h2>
              <p className="text-xs text-muted-foreground">
                Click any flow row to inspect TreeSHAP attributions, LIME rule bounds, and
                auto-mitigation rules
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                "ALL",
                "THREATS",
                "BENIGN",
                "DDoS",
                "PortScan",
                "BruteForce",
                "Botnet",
                "WebAttack",
                "Zero-Day Anomaly",
              ].map((flt) => (
                <button
                  key={flt}
                  type="button"
                  onClick={() => setLabelFilter(flt)}
                  className={cn(
                    "rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors",
                    labelFilter === flt
                      ? "bg-primary/20 text-primary ring-1 ring-primary/40"
                      : "border bg-background text-muted-foreground hover:text-foreground"
                  )}
                >
                  {flt}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-[460px] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 z-10 border-b bg-muted/80 text-[11px] uppercase tracking-wider text-muted-foreground backdrop-blur">
                <tr>
                  <th className="px-4 py-2.5">Time</th>
                  <th className="px-4 py-2.5">Flow Tuple</th>
                  <th className="px-4 py-2.5">Proto</th>
                  <th className="px-4 py-2.5">Verdict</th>
                  <th className="px-4 py-2.5">Confidence</th>
                  <th className="px-4 py-2.5">Zero-Day Score</th>
                  <th className="px-4 py-2.5">Top TreeSHAP Driver</th>
                  <th className="px-4 py-2.5 text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {filteredFlows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-4 py-10 text-center text-muted-foreground"
                    >
                      No flows match the selected filter yet.
                    </td>
                  </tr>
                ) : (
                  filteredFlows.map((flow) => {
                    const topShap = flow.shap?.attributions?.[0];
                    return (
                      <tr
                        key={flow.flow_id}
                        onClick={() => setSelectedFlow(flow)}
                        className="cursor-pointer transition-colors hover:bg-muted/50"
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-muted-foreground">
                          {new Date(flow.timestamp).toLocaleTimeString([], {
                            hour12: false,
                          })}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                          {flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-muted-foreground">
                          {flow.protocol}
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={cn(
                              "inline-flex rounded-md border px-2 py-0.5 text-[11px] font-bold",
                              getThreatBadgeClasses(flow.predicted_label)
                            )}
                          >
                            {flow.predicted_label}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono font-semibold">
                          {(flow.confidence * 100).toFixed(1)}%
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
                              <div
                                className={cn(
                                  "h-full rounded-full",
                                  flow.anomaly_score >= 0.55
                                    ? "bg-fuchsia-500"
                                    : "bg-emerald-500"
                                )}
                                style={{
                                  width: `${Math.round(flow.anomaly_score * 100)}%`,
                                }}
                              />
                            </div>
                            <span className="font-mono text-[11px]">
                              {(flow.anomaly_score * 100).toFixed(0)}%
                            </span>
                          </div>
                        </td>
                        <td className="max-w-[260px] truncate px-4 py-2.5 text-[11px]">
                          {topShap ? (
                            <span>
                              <span className="font-medium text-foreground">
                                {topShap.feature}
                              </span>{" "}
                              <span
                                className={cn(
                                  "font-mono font-semibold",
                                  topShap.shap_value >= 0
                                    ? "text-rose-400"
                                    : "text-emerald-400"
                                )}
                              >
                                ({topShap.shap_value >= 0 ? "+" : ""}
                                {topShap.shap_value.toFixed(3)})
                              </span>
                            </span>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11px] text-primary">
                          {flow.inference_ms.toFixed(2)} ms
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      </main>

      <FlowInspectorDrawer
        flow={selectedFlow}
        onClose={() => setSelectedFlow(null)}
      />
    </div>
  );
}
