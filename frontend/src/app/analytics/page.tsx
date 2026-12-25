"use client";

import React, { useEffect, useState } from "react";
import {
  BarChart3,
  CheckCircle2,
  Cpu,
  Layers,
  Loader2,
  Scale,
  Sparkles,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { TopNav } from "@/components/TopNav";
import { aegisApi } from "@/lib/api";
import type { MetricsReport } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function AnalyticsPage() {
  const [report, setReport] = useState<MetricsReport | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    aegisApi
      .getMetrics()
      .then((res) => setReport(res))
      .catch((err) => console.error("Failed to fetch metrics:", err))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <TopNav />
        <div className="flex h-[70vh] items-center justify-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin text-primary" />
          Loading model & XAI benchmark report...
        </div>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <TopNav />
        <div className="mx-auto max-w-2xl p-10 text-center text-sm text-muted-foreground">
          Unable to load benchmark report. Ensure the FastAPI backend is running on port 8000.
        </div>
      </div>
    );
  }

  const modelChartData = report.model_benchmarks.map((m) => ({
    model: m.model,
    Accuracy: Number((m.accuracy * 100).toFixed(2)),
    "Macro-F1": Number((m.macro_f1 * 100).toFixed(2)),
    Recall: Number((m.recall * 100).toFixed(2)),
    "FPR (%)": Number((m.fpr * 100).toFixed(2)),
    latencyMs: m.inference_ms,
  }));

  const shapM = report.xai_comparison.SHAP;
  const limeM = report.xai_comparison.LIME;

  const radarData = [
    {
      metric: "Fidelity",
      SHAP: Number((shapM.fidelity * 100).toFixed(1)),
      LIME: Number((limeM.fidelity * 100).toFixed(1)),
    },
    {
      metric: "Stability",
      SHAP: Number((shapM.stability * 100).toFixed(1)),
      LIME: Number((limeM.stability * 100).toFixed(1)),
    },
    {
      metric: "Sparsity",
      SHAP: Number((shapM.sparsity * 100).toFixed(1)),
      LIME: Number((limeM.sparsity * 100).toFixed(1)),
    },
    {
      metric: "Speed Score",
      SHAP: Number(Math.max(0, 100 - shapM.latency_ms * 4).toFixed(1)),
      LIME: Number(Math.max(5, 100 - limeM.latency_ms * 4).toFixed(1)),
    },
  ];

  const xaiBarData = [
    {
      metric: "Fidelity",
      SHAP: Number((shapM.fidelity * 100).toFixed(1)),
      LIME: Number((limeM.fidelity * 100).toFixed(1)),
    },
    {
      metric: "Stability",
      SHAP: Number((shapM.stability * 100).toFixed(1)),
      LIME: Number((limeM.stability * 100).toFixed(1)),
    },
    {
      metric: "Sparsity",
      SHAP: Number((shapM.sparsity * 100).toFixed(1)),
      LIME: Number((limeM.sparsity * 100).toFixed(1)),
    },
  ];

  const cm = report.confusion_matrix;
  const maxCell = Math.max(1, ...cm.matrix.flat());

  return (
    <div className="min-h-screen bg-background text-foreground">
      <TopNav activeClassifier={`${report.active_model} + IsoForest`} />

      <main className="mx-auto max-w-[1600px] space-y-6 px-4 py-6 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold tracking-tight">
              Model & Quantitative XAI Benchmark Analytics
            </h1>
            <p className="text-sm text-muted-foreground">
              Section 5.4 evaluation comparing Tier-1 classifiers (XGBoost vs LightGBM vs
              Random Forest) and Dual-XAI quality (TreeSHAP vs LIME).
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="rounded-lg border bg-card px-3 py-1.5 font-mono">
              Samples: {report.total_samples.toLocaleString()}
            </span>
            <span className="rounded-lg border bg-card px-3 py-1.5 font-mono">
              Features: {report.selected_features.length} selected /{" "}
              {report.removed_low_variance_features.length} pruned
            </span>
            <span className="rounded-lg border bg-card px-3 py-1.5 font-mono text-primary">
              Retrains: {report.retrain_count}
            </span>
          </div>
        </div>

        {/* Tier-1 Benchmark Summary Cards */}
        <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {report.model_benchmarks.map((m) => (
            <div
              key={m.model}
              className={cn(
                "rounded-xl border bg-card p-5 shadow-sm",
                m.model === report.active_model && "ring-1 ring-primary/50"
              )}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-primary" />
                  <h2 className="text-base font-bold">{m.model}</h2>
                </div>
                {m.model === report.active_model && (
                  <span className="rounded-full bg-primary/15 px-2.5 py-0.5 text-[10px] font-bold uppercase text-primary">
                    Active Tier-1
                  </span>
                )}
              </div>
              <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
                <div className="rounded-lg bg-muted/40 p-2.5">
                  <span className="text-muted-foreground">Accuracy</span>
                  <div className="mt-0.5 font-mono text-lg font-bold">
                    {(m.accuracy * 100).toFixed(2)}%
                  </div>
                </div>
                <div className="rounded-lg bg-muted/40 p-2.5">
                  <span className="text-muted-foreground">Macro-F1</span>
                  <div className="mt-0.5 font-mono text-lg font-bold text-primary">
                    {(m.macro_f1 * 100).toFixed(2)}%
                  </div>
                </div>
                <div className="rounded-lg bg-muted/40 p-2.5">
                  <span className="text-muted-foreground">False Positive Rate</span>
                  <div className="mt-0.5 font-mono text-base font-bold">
                    {(m.fpr * 100).toFixed(2)}%
                  </div>
                </div>
                <div className="rounded-lg bg-muted/40 p-2.5">
                  <span className="text-muted-foreground">Inference Latency</span>
                  <div className="mt-0.5 font-mono text-base font-bold">
                    {m.inference_ms.toFixed(3)} ms
                  </div>
                </div>
              </div>
            </div>
          ))}
        </section>

        {/* Tier-1 Comparison Bar Chart + SHAP vs LIME Radar */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="rounded-xl border bg-card p-5 shadow-sm">
            <div className="mb-4 flex items-center gap-2">
              <BarChart3 className="h-4 w-4 text-primary" />
              <div>
                <h2 className="text-sm font-semibold">
                  Tier-1 Classifier Comparison (%)
                </h2>
                <p className="text-xs text-muted-foreground">
                  Accuracy, Macro-F1, and Macro Recall across held-out test flows
                </p>
              </div>
            </div>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={modelChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis dataKey="model" tick={{ fontSize: 12 }} stroke="#64748b" />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} stroke="#64748b" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "hsl(var(--popover))",
                      borderColor: "hsl(var(--border))",
                      borderRadius: "0.5rem",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Bar dataKey="Accuracy" fill="#10b981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Macro-F1" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Recall" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border bg-card p-5 shadow-sm">
            <div className="mb-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Scale className="h-4 w-4 text-primary" />
                <div>
                  <h2 className="text-sm font-semibold">
                    SHAP vs. LIME Quantitative Quality (Section 5.4)
                  </h2>
                  <p className="text-xs text-muted-foreground">
                    Fidelity, Stability, Sparsity & Speed Score
                  </p>
                </div>
              </div>
              <div className="text-right font-mono text-[11px]">
                <div className="text-emerald-400">
                  SHAP: {shapM.latency_ms.toFixed(2)} ms
                </div>
                <div className="text-amber-400">
                  LIME: {limeM.latency_ms.toFixed(2)} ms
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart data={radarData}>
                    <PolarGrid stroke="rgba(148,163,184,0.25)" />
                    <PolarAngleAxis dataKey="metric" tick={{ fontSize: 11 }} />
                    <PolarRadiusAxis domain={[0, 100]} tick={{ fontSize: 9 }} />
                    <Radar
                      name="TreeSHAP"
                      dataKey="SHAP"
                      stroke="#10b981"
                      fill="#10b981"
                      fillOpacity={0.3}
                    />
                    <Radar
                      name="LIME"
                      dataKey="LIME"
                      stroke="#f59e0b"
                      fill="#f59e0b"
                      fillOpacity={0.25}
                    />
                    <Legend wrapperStyle={{ fontSize: "12px" }} />
                  </RadarChart>
                </ResponsiveContainer>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={xaiBarData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis dataKey="metric" tick={{ fontSize: 11 }} stroke="#64748b" />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} stroke="#64748b" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "hsl(var(--popover))",
                        borderColor: "hsl(var(--border))",
                        borderRadius: "0.5rem",
                        fontSize: "12px",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "12px" }} />
                    <Bar dataKey="SHAP" name="TreeSHAP (%)" fill="#10b981" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="LIME" name="LIME (%)" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </section>

        {/* Global Top-15 Feature Importance + Confusion Matrix */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="rounded-xl border bg-card p-5 shadow-sm lg:col-span-6">
            <div className="mb-4 flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-primary" />
              <div>
                <h2 className="text-sm font-semibold">
                  Global Top-15 Feature Importance (Mean |TreeSHAP|)
                </h2>
                <p className="text-xs text-muted-foreground">
                  Ranked across held-out CIC-IDS2017 / UNSW-NB15 flows
                </p>
              </div>
            </div>

            <div className="h-96 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={[...report.global_feature_importance].reverse()}
                  layout="vertical"
                  margin={{ left: 30, right: 16 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis type="number" tick={{ fontSize: 11 }} stroke="#64748b" />
                  <YAxis
                    type="category"
                    dataKey="feature"
                    width={165}
                    tick={{ fontSize: 11 }}
                    stroke="#64748b"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "hsl(var(--popover))",
                      borderColor: "hsl(var(--border))",
                      borderRadius: "0.5rem",
                      fontSize: "12px",
                    }}
                  />
                  <Bar
                    dataKey="mean_abs_shap"
                    name="Mean |SHAP|"
                    fill="#10b981"
                    radius={[0, 4, 4, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border bg-card p-5 shadow-sm lg:col-span-6">
            <div className="mb-4 flex items-center gap-2">
              <Layers className="h-4 w-4 text-primary" />
              <div>
                <h2 className="text-sm font-semibold">
                  Multi-Class Confusion Matrix ({report.active_model})
                </h2>
                <p className="text-xs text-muted-foreground">
                  Rows = Ground Truth • Columns = Predicted Class
                </p>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-center text-xs">
                <thead>
                  <tr>
                    <th className="p-2 text-left text-[11px] text-muted-foreground">
                      True \ Pred
                    </th>
                    {cm.labels.map((lbl) => (
                      <th
                        key={lbl}
                        className="p-2 font-mono text-[11px] text-muted-foreground"
                      >
                        {lbl}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {cm.matrix.map((row, rIdx) => (
                    <tr key={cm.labels[rIdx]}>
                      <td className="p-2 text-left font-mono text-[11px] font-semibold">
                        {cm.labels[rIdx]}
                      </td>
                      {row.map((val, cIdx) => {
                        const isDiag = rIdx === cIdx;
                        const intensity = Math.min(0.85, Math.max(0.08, val / maxCell));
                        return (
                          <td
                            key={`${rIdx}-${cIdx}`}
                            className="border p-2 font-mono text-xs font-bold"
                            style={{
                              backgroundColor:
                                val === 0
                                  ? "transparent"
                                  : isDiag
                                  ? `rgba(16, 185, 129, ${intensity})`
                                  : `rgba(244, 63, 94, ${Math.max(0.2, intensity)})`,
                            }}
                          >
                            {val}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Preprocessing & Retrain audit */}
            <div className="mt-5 rounded-lg border bg-muted/30 p-4 text-xs">
              <div className="mb-1.5 flex items-center gap-1.5 font-semibold">
                <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                Preprocessing Pipeline Audit (Section 4.2)
              </div>
              <p className="text-muted-foreground">
                Min-Max scaled to [0, 1] • Median Imputation • Inf/NaN Sanitization •
                Near-Zero Variance Pruned (&lt;0.001):{" "}
                <span className="font-mono text-foreground">
                  {report.removed_low_variance_features.join(", ") || "None"}
                </span>
              </p>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
