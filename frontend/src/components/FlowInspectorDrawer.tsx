"use client";

import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Check,
  Loader2,
  Shield,
  Sparkles,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import { aegisApi } from "@/lib/api";
import type { FlowEvent, LimeResult } from "@/lib/types";
import { cn, getSeverityBadgeClasses, getThreatBadgeClasses } from "@/lib/utils";

interface FlowInspectorDrawerProps {
  flow: FlowEvent | null;
  onClose: () => void;
  onFeedbackSubmitted?: (alertId: number, status: string) => void;
}

export function FlowInspectorDrawer({
  flow,
  onClose,
  onFeedbackSubmitted,
}: FlowInspectorDrawerProps) {
  const [tab, setTab] = useState<"shap" | "lime" | "mitigation">("shap");
  const [limeData, setLimeData] = useState<LimeResult | null>(null);
  const [loadingLime, setLoadingLime] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [analystNote, setAnalystNote] = useState("");
  const [submittingFeedback, setSubmittingFeedback] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  useEffect(() => {
    setTab("shap");
    setLimeData(flow?.lime || null);
    setFeedbackMsg(null);
    setAnalystNote("");
  }, [flow?.flow_id, flow?.lime]);

  const computeLime = async () => {
    if (!flow) return;
    setLoadingLime(true);
    try {
      const res = await aegisApi.explainLime({
        features: flow.features,
        tier1_label: flow.tier1_label,
        is_zero_day: flow.is_zero_day,
        flow_id: flow.flow_id,
      });
      setLimeData(res.lime);
    } catch (err) {
      console.error("LIME explanation failed:", err);
    } finally {
      setLoadingLime(false);
    }
  };

  useEffect(() => {
    if (tab === "lime" && flow && !limeData && !loadingLime) {
      void computeLime();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, flow?.flow_id]);

  if (!flow) return null;

  const shapAttrs = flow.shap?.attributions || [];
  const maxAbsShap = Math.max(
    0.001,
    ...shapAttrs.map((a) => Math.abs(a.shap_value))
  );

  const limeConditions = limeData?.conditions || [];
  const maxAbsLime = Math.max(
    0.001,
    ...limeConditions.map((c) => Math.abs(c.weight))
  );

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // ignore clipboard block
    }
  };

  const handleFeedback = async (status: "confirmed_attack" | "false_positive") => {
    if (!flow.alert_id) return;
    setSubmittingFeedback(true);
    setFeedbackMsg(null);
    try {
      await aegisApi.submitFeedback(flow.alert_id, {
        status,
        analyst_note: analystNote || undefined,
      });
      setFeedbackMsg(
        status === "confirmed_attack"
          ? "Confirmed as True Positive & queued for model recalibration."
          : "Marked False Positive (BENIGN override) & queued for recalibration."
      );
      onFeedbackSubmitted?.(flow.alert_id, status);
    } catch (err) {
      setFeedbackMsg(`Failed: ${err instanceof Error ? err.message : "Unknown error"}`);
    } finally {
      setSubmittingFeedback(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-2xl flex-col border-l bg-card text-card-foreground shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between border-b px-6 py-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={cn(
                  "rounded-md border px-2.5 py-0.5 text-xs font-bold",
                  getThreatBadgeClasses(flow.predicted_label)
                )}
              >
                {flow.predicted_label}
              </span>
              <span
                className={cn(
                  "rounded-md border px-2 py-0.5 text-[11px] font-semibold",
                  getSeverityBadgeClasses(flow.severity)
                )}
              >
                {flow.severity}
              </span>
              <span className="font-mono text-xs text-muted-foreground">
                {flow.flow_id}
              </span>
            </div>
            <div className="font-mono text-sm font-medium">
              {flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}{" "}
              <span className="text-muted-foreground">({flow.protocol})</span>
            </div>
            <div className="flex flex-wrap gap-4 text-xs text-muted-foreground">
              <span>
                Confidence:{" "}
                <strong className="text-foreground">
                  {(flow.confidence * 100).toFixed(1)}%
                </strong>
              </span>
              <span>
                Zero-Day Anomaly:{" "}
                <strong
                  className={cn(
                    flow.anomaly_score >= 0.55 ? "text-fuchsia-400" : "text-foreground"
                  )}
                >
                  {(flow.anomaly_score * 100).toFixed(1)}%
                </strong>
              </span>
              <span>
                Inference:{" "}
                <strong className="text-primary">{flow.inference_ms.toFixed(2)} ms</strong>
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex border-b px-6">
          {[
            { id: "shap", label: "1. TreeSHAP Attribution" },
            { id: "lime", label: "2. LIME Rule Conditions" },
            { id: "mitigation", label: "3. Auto-Mitigation & Feedback" },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id as "shap" | "lime" | "mitigation")}
              className={cn(
                "border-b-2 px-4 py-3 text-xs font-semibold transition-colors sm:text-sm",
                tab === t.id
                  ? "border-primary text-primary"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Tab Body */}
        <div className="flex-1 overflow-y-auto p-6">
          {tab === "shap" && (
            <div className="space-y-5">
              <div className="rounded-lg border bg-muted/40 p-4">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-primary">
                    <Sparkles className="h-3.5 w-3.5" />
                    Automated Analyst Narrative
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    TreeSHAP computed in {flow.shap?.latency_ms?.toFixed(2)} ms
                  </span>
                </div>
                <p className="text-sm leading-relaxed text-foreground/90">
                  {flow.mitigation.narrative}
                </p>
              </div>

              <div>
                <div className="mb-3 flex items-center justify-between text-xs text-muted-foreground">
                  <span className="font-semibold uppercase tracking-wider">
                    Feature Attributions (Attack vs. Benign Push)
                  </span>
                  <div className="flex items-center gap-3">
                    <span className="flex items-center gap-1 text-rose-400">
                      <span className="h-2 w-2 rounded-full bg-rose-500" />
                      Pushes Attack (+)
                    </span>
                    <span className="flex items-center gap-1 text-emerald-400">
                      <span className="h-2 w-2 rounded-full bg-emerald-500" />
                      Pushes Benign (-)
                    </span>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {shapAttrs.map((item) => {
                    const isAttack = item.shap_value >= 0;
                    const pct = Math.min(100, (Math.abs(item.shap_value) / maxAbsShap) * 100);
                    return (
                      <div
                        key={item.feature}
                        className="rounded-lg border bg-background/60 p-2.5"
                      >
                        <div className="mb-1.5 flex items-center justify-between text-xs">
                          <div>
                            <span className="font-medium text-foreground">
                              {item.feature}
                            </span>
                            <span className="ml-2 font-mono text-[11px] text-muted-foreground">
                              [{item.raw_display}]
                            </span>
                          </div>
                          <span
                            className={cn(
                              "font-mono font-semibold",
                              isAttack ? "text-rose-400" : "text-emerald-400"
                            )}
                          >
                            {item.shap_value >= 0 ? "+" : ""}
                            {item.shap_value.toFixed(4)}
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                          <div
                            className={cn(
                              "h-full rounded-full transition-all",
                              isAttack ? "bg-rose-500" : "bg-emerald-500"
                            )}
                            style={{ width: `${Math.max(4, pct)}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {tab === "lime" && (
            <div className="space-y-5">
              <div className="flex items-center justify-between rounded-lg border bg-muted/40 p-4">
                <div>
                  <h4 className="text-sm font-semibold">
                    LIME Sparse Conditional Rule Bounds
                  </h4>
                  <p className="text-xs text-muted-foreground">
                    Local linear surrogate evaluated in physical packet/time units for{" "}
                    <span className="font-semibold text-foreground">
                      {limeData?.target_class || flow.tier1_label}
                    </span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={computeLime}
                  disabled={loadingLime}
                  className="flex items-center gap-1.5 rounded-md border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50"
                >
                  {loadingLime ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5 text-primary" />
                  )}
                  {loadingLime ? "Computing..." : "Recompute LIME"}
                </button>
              </div>

              {loadingLime && !limeData ? (
                <div className="flex flex-col items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
                  <Loader2 className="h-6 w-6 animate-spin text-primary" />
                  Generating LIME local perturbations...
                </div>
              ) : limeData ? (
                <>
                  <div className="grid grid-cols-3 gap-3">
                    <div className="rounded-lg border bg-background/60 p-3">
                      <span className="text-[11px] text-muted-foreground">
                        Local Surrogate Pred
                      </span>
                      <div className="mt-0.5 font-mono text-base font-bold">
                        {(limeData.local_prediction * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="rounded-lg border bg-background/60 p-3">
                      <span className="text-[11px] text-muted-foreground">
                        Local Fidelity (R²)
                      </span>
                      <div className="mt-0.5 font-mono text-base font-bold text-primary">
                        {limeData.local_fidelity_r2.toFixed(3)}
                      </div>
                    </div>
                    <div className="rounded-lg border bg-background/60 p-3">
                      <span className="text-[11px] text-muted-foreground">
                        LIME Latency
                      </span>
                      <div className="mt-0.5 font-mono text-base font-bold">
                        {limeData.latency_ms.toFixed(1)} ms
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {limeConditions.map((cond, idx) => {
                      const affirmative = cond.weight >= 0;
                      const pct = Math.min(100, (Math.abs(cond.weight) / maxAbsLime) * 100);
                      return (
                        <div
                          key={`${cond.condition}-${idx}`}
                          className="rounded-lg border bg-background/60 p-3"
                        >
                          <div className="mb-1.5 flex items-center justify-between gap-2 text-xs">
                            <code className="rounded bg-muted px-2 py-0.5 font-mono text-foreground">
                              {cond.condition}
                            </code>
                            <span
                              className={cn(
                                "shrink-0 font-mono font-bold",
                                affirmative ? "text-emerald-400" : "text-rose-400"
                              )}
                            >
                              {cond.weight >= 0 ? "+" : ""}
                              {cond.weight.toFixed(4)}
                            </span>
                          </div>
                          <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                            <span>Observed: {cond.raw_display}</span>
                            <span>
                              {affirmative ? "Affirmative Evidence" : "Contradictory Evidence"}
                            </span>
                          </div>
                          <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-muted">
                            <div
                              className={cn(
                                "h-full rounded-full",
                                affirmative ? "bg-emerald-500" : "bg-rose-500"
                              )}
                              style={{ width: `${Math.max(5, pct)}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              ) : (
                <div className="py-8 text-center text-sm text-muted-foreground">
                  Click &ldquo;Recompute LIME&rdquo; to inspect conditional rule bounds.
                </div>
              )}
            </div>
          )}

          {tab === "mitigation" && (
            <div className="space-y-5">
              <div className="rounded-lg border bg-muted/40 p-4">
                <div className="mb-1 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-primary">
                  <Shield className="h-4 w-4" />
                  Recommended Response: {flow.mitigation.action}
                </div>
                <p className="text-xs text-muted-foreground">
                  Generated automatically from top TreeSHAP attributions and flow tuple.
                </p>
              </div>

              {[
                { key: "iptables", label: "Linux iptables / Netfilter", code: flow.mitigation.iptables },
                { key: "suricata", label: "Suricata / Snort IDS Rule", code: flow.mitigation.suricata },
                { key: "cloudflare", label: "Cloudflare WAF Expression", code: flow.mitigation.cloudflare_waf },
              ].map((rule) => (
                <div key={rule.key} className="rounded-lg border bg-background/70">
                  <div className="flex items-center justify-between border-b px-3.5 py-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold">
                      <Terminal className="h-3.5 w-3.5 text-primary" />
                      {rule.label}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy(rule.key, rule.code)}
                      className="flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-muted-foreground hover:bg-muted hover:text-foreground"
                    >
                      {copiedKey === rule.key ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-500" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto p-3.5 font-mono text-xs text-foreground/90">
                    {rule.code}
                  </pre>
                </div>
              ))}

              {/* Human-in-the-loop Analyst Feedback */}
              <div className="rounded-lg border bg-muted/30 p-4">
                <h4 className="mb-1 flex items-center gap-1.5 text-sm font-semibold">
                  <AlertTriangle className="h-4 w-4 text-amber-500" />
                  Analyst Feedback & Incremental Retraining
                </h4>
                <p className="mb-3 text-xs text-muted-foreground">
                  Validate this classification to feed directly into the SQLite feedback buffer
                  and recalibrate XGBoost + Isolation Forest.
                </p>

                {flow.alert_id ? (
                  <div className="space-y-3">
                    <input
                      type="text"
                      value={analystNote}
                      onChange={(e) => setAnalystNote(e.target.value)}
                      placeholder="Optional analyst note (e.g., confirmed SYN flood from ASN)..."
                      className="w-full rounded-md border bg-background px-3 py-2 text-xs outline-none focus:ring-1 focus:ring-primary"
                    />
                    <div className="flex flex-wrap gap-2.5">
                      <button
                        type="button"
                        disabled={submittingFeedback}
                        onClick={() => handleFeedback("confirmed_attack")}
                        className="flex items-center gap-1.5 rounded-md bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-4 w-4" />
                        Confirm Threat (True Positive)
                      </button>
                      <button
                        type="button"
                        disabled={submittingFeedback}
                        onClick={() => handleFeedback("false_positive")}
                        className="flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25 disabled:opacity-50"
                      >
                        <XCircle className="h-4 w-4" />
                        Mark False Positive (Benign)
                      </button>
                    </div>
                    {feedbackMsg && (
                      <p className="text-xs font-medium text-primary">{feedbackMsg}</p>
                    )}
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    Benign baseline or ad-hoc simulation flows are not queued as persisted SOC alerts.
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
