"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import { FlowInspectorDrawer } from "@/components/FlowInspectorDrawer";
import { TopNav } from "@/components/TopNav";
import { aegisApi } from "@/lib/api";
import type { AlertItem, FlowEvent } from "@/lib/types";
import { cn, getSeverityBadgeClasses, getThreatBadgeClasses } from "@/lib/utils";

function alertToFlowEvent(a: AlertItem): FlowEvent {
  return {
    flow_id: a.flow_id,
    alert_id: a.id,
    timestamp: a.timestamp,
    src_ip: a.src_ip,
    dst_ip: a.dst_ip,
    src_port: a.src_port,
    dst_port: a.dst_port,
    protocol: a.protocol,
    scenario: a.scenario || "Persisted Alert",
    predicted_label: a.predicted_label,
    tier1_label: a.tier1_label,
    confidence: a.confidence,
    anomaly_score: a.anomaly_score,
    is_zero_day: a.is_zero_day,
    severity: a.severity,
    inference_ms: a.inference_ms,
    features: a.features,
    shap: a.shap,
    lime: a.lime,
    mitigation: a.mitigation,
  };
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [labelFilter, setLabelFilter] = useState("ALL");
  const [feedbackFilter, setFeedbackFilter] = useState("ALL");
  const [pendingRetrain, setPendingRetrain] = useState(0);
  const [confirmedCount, setConfirmedCount] = useState(0);
  const [fpCount, setFpCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [retrainBanner, setRetrainBanner] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowEvent | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await aegisApi.getAlerts({
        page,
        page_size: 20,
        label: labelFilter,
        feedback_status: feedbackFilter,
      });
      setAlerts(res.items);
      setTotal(res.total);
      setPendingRetrain(res.pending_retrain_count);
      setConfirmedCount(res.confirmed_count);
      setFpCount(res.false_positive_count);
    } catch (err) {
      console.error("Failed to fetch alerts:", err);
    } finally {
      setLoading(false);
    }
  }, [page, labelFilter, feedbackFilter]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  const handleQuickFeedback = async (
    e: React.MouseEvent,
    alertId: number,
    status: "confirmed_attack" | "false_positive"
  ) => {
    e.stopPropagation();
    try {
      await aegisApi.submitFeedback(alertId, { status });
      await loadAlerts();
    } catch (err) {
      console.error("Feedback submit failed:", err);
    }
  };

  const handleRetrain = async () => {
    setRetraining(true);
    setRetrainBanner(null);
    try {
      const res = await aegisApi.retrainModel();
      setRetrainBanner(
        `Model recalibrated (#${res.retrain_count}) with ${res.samples_incorporated} analyst samples (${res.confirmed_attacks} confirmed, ${res.false_positives} false positives). XGBoost Macro-F1: ${(res.xgboost_metrics.macro_f1 * 100).toFixed(2)}%`
      );
      await loadAlerts();
    } catch (err) {
      setRetrainBanner(
        `Retrain failed: ${err instanceof Error ? err.message : "Unknown error"}`
      );
    } finally {
      setRetraining(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / 20));

  return (
    <div className="min-h-screen bg-background text-foreground">
      <TopNav />

      <main className="mx-auto max-w-[1600px] space-y-5 px-4 py-6 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight">
              Persistent Alert History & Analyst Feedback Loop
            </h1>
            <p className="text-sm text-muted-foreground">
              Review SQLite-persisted detections, label True vs False Positives, and trigger
              one-click incremental XGBoost + Isolation Forest recalibration.
            </p>
          </div>

          <button
            type="button"
            onClick={handleRetrain}
            disabled={retraining}
            className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-xs font-bold text-primary-foreground shadow transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {retraining ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4" />
            )}
            {retraining
              ? "Recalibrating Models..."
              : `One-Click Model Retrain (${pendingRetrain} new)`}
          </button>
        </div>

        {retrainBanner && (
          <div className="flex items-center gap-2 rounded-xl border border-primary/40 bg-primary/10 px-4 py-3 text-xs font-medium text-primary">
            <Sparkles className="h-4 w-4 shrink-0" />
            <span>{retrainBanner}</span>
          </div>
        )}

        {/* Summary KPIs */}
        <section className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div className="rounded-xl border bg-card p-4">
            <span className="text-xs text-muted-foreground">Persisted Alerts</span>
            <div className="mt-1 font-mono text-2xl font-bold">{total}</div>
          </div>
          <div className="rounded-xl border bg-card p-4">
            <span className="text-xs text-muted-foreground">Confirmed Attacks (TP)</span>
            <div className="mt-1 font-mono text-2xl font-bold text-rose-400">
              {confirmedCount}
            </div>
          </div>
          <div className="rounded-xl border bg-card p-4">
            <span className="text-xs text-muted-foreground">False Positives (Benign)</span>
            <div className="mt-1 font-mono text-2xl font-bold text-emerald-400">
              {fpCount}
            </div>
          </div>
          <div className="rounded-xl border bg-card p-4">
            <span className="text-xs text-muted-foreground">Pending Retrain Buffer</span>
            <div className="mt-1 font-mono text-2xl font-bold text-primary">
              {pendingRetrain}
            </div>
          </div>
        </section>

        {/* Filters */}
        <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-card p-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-muted-foreground">Threat Class:</span>
            <select
              value={labelFilter}
              onChange={(e) => {
                setLabelFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-md border bg-background px-2.5 py-1.5 text-xs"
            >
              {[
                "ALL",
                "DDoS",
                "PortScan",
                "BruteForce",
                "Botnet",
                "WebAttack",
                "Zero-Day Anomaly",
              ].map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>

            <span className="ml-2 text-xs font-medium text-muted-foreground">
              Analyst Status:
            </span>
            <select
              value={feedbackFilter}
              onChange={(e) => {
                setFeedbackFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-md border bg-background px-2.5 py-1.5 text-xs"
            >
              <option value="ALL">ALL</option>
              <option value="pending">Pending Review</option>
              <option value="confirmed_attack">Confirmed Attack</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>

          <button
            type="button"
            onClick={() => void loadAlerts()}
            className="flex items-center gap-1.5 rounded-md border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </section>

        {/* Alerts Table */}
        <section className="rounded-xl border bg-card shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b bg-muted/60 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Source → Destination</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Conf / Anomaly</th>
                  <th className="px-4 py-3">Analyst Status</th>
                  <th className="px-4 py-3 text-right">Quick Validation</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {loading ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center text-muted-foreground">
                      <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-primary" />
                      Loading persisted alerts...
                    </td>
                  </tr>
                ) : alerts.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center text-muted-foreground">
                      No persisted alerts yet. Start the live stream on the SOC Command page to
                      capture intrusion events.
                    </td>
                  </tr>
                ) : (
                  alerts.map((a) => (
                    <tr
                      key={a.id}
                      onClick={() => setSelectedFlow(alertToFlowEvent(a))}
                      className="cursor-pointer transition-colors hover:bg-muted/40"
                    >
                      <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                        #{a.id}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px]">
                        {new Date(a.timestamp).toLocaleString()}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px]">
                        {a.src_ip}:{a.src_port} → {a.dst_ip}:{a.dst_port}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={cn(
                            "rounded-md border px-2 py-0.5 text-[11px] font-bold",
                            getThreatBadgeClasses(a.predicted_label)
                          )}
                        >
                          {a.predicted_label}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={cn(
                            "rounded border px-2 py-0.5 text-[10px] font-semibold",
                            getSeverityBadgeClasses(a.severity)
                          )}
                        >
                          {a.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        {(a.confidence * 100).toFixed(1)}% /{" "}
                        <span className="text-fuchsia-400">
                          {(a.anomaly_score * 100).toFixed(0)}%
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        {a.feedback_status === "confirmed_attack" ? (
                          <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            Confirmed {a.used_for_retrain ? "(Trained)" : "(Queued)"}
                          </span>
                        ) : a.feedback_status === "false_positive" ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            False Positive {a.used_for_retrain ? "(Trained)" : "(Queued)"}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">Pending Review</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={(e) =>
                              handleQuickFeedback(e, a.id, "confirmed_attack")
                            }
                            title="Confirm True Positive"
                            className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-semibold text-rose-400 hover:bg-rose-500/20"
                          >
                            <CheckCircle2 className="h-3 w-3" />
                            TP
                          </button>
                          <button
                            type="button"
                            onClick={(e) =>
                              handleQuickFeedback(e, a.id, "false_positive")
                            }
                            title="Mark False Positive (Override to Benign)"
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] font-semibold text-emerald-400 hover:bg-emerald-500/20"
                          >
                            <XCircle className="h-3 w-3" />
                            FP
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
            <span>
              Page {page} of {totalPages} ({total} alerts)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded border px-3 py-1 hover:bg-muted disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="rounded border px-3 py-1 hover:bg-muted disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </section>
      </main>

      <FlowInspectorDrawer
        flow={selectedFlow}
        onClose={() => setSelectedFlow(null)}
        onFeedbackSubmitted={() => void loadAlerts()}
      />
    </div>
  );
}
