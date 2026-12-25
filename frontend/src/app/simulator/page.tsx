"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Flame,
  Gauge,
  Loader2,
  Shield,
  Sliders,
  Sparkles,
  Terminal,
} from "lucide-react";
import { TopNav } from "@/components/TopNav";
import { aegisApi } from "@/lib/api";
import type { FeatureMetaItem, FlowEvent } from "@/lib/types";
import { cn, getThreatBadgeClasses } from "@/lib/utils";

const PRESETS: Record<
  string,
  {
    label: string;
    description: string;
    features: Record<string, number>;
  }
> = {
  "Normal HTTPS": {
    label: "Normal HTTPS",
    description: "Standard TLS web session with balanced bidirectional packets",
    features: {
      "Destination Port": 443,
      "Flow Duration": 240000,
      "Total Fwd Packets": 14,
      "Total Backward Packets": 12,
      "Total Length of Fwd Packets": 3800,
      "Fwd Packet Length Max": 540,
      "Fwd Packet Length Mean": 270,
      "Bwd Packet Length Max": 1120,
      "Bwd Packet Length Mean": 520,
      "Flow Bytes/s": 42000,
      "Flow Packets/s": 110,
      "Flow IAT Mean": 32,
      "Flow IAT Std": 14,
      "Fwd IAT Mean": 35,
      "SYN Flag Count": 1,
      "ACK Flag Count": 22,
      "PSH Flag Count": 5,
      "RST Flag Count": 0,
      Init_Win_bytes_forward: 29200,
      "Active Mean": 48,
    },
  },
  "Volumetric DDoS": {
    label: "Volumetric DDoS",
    description: "High-pps HTTP flood with sub-millisecond IAT and SYN surge",
    features: {
      "Destination Port": 80,
      "Flow Duration": 12500,
      "Total Fwd Packets": 1150,
      "Total Backward Packets": 2,
      "Total Length of Fwd Packets": 1480000,
      "Fwd Packet Length Max": 1450,
      "Fwd Packet Length Mean": 1290,
      "Bwd Packet Length Max": 64,
      "Bwd Packet Length Mean": 32,
      "Flow Bytes/s": 4500000,
      "Flow Packets/s": 145000,
      "Flow IAT Mean": 0.002,
      "Flow IAT Std": 0.001,
      "Fwd IAT Mean": 0.002,
      "SYN Flag Count": 210,
      "ACK Flag Count": 2,
      "PSH Flag Count": 0,
      "RST Flag Count": 1,
      Init_Win_bytes_forward: 512,
      "Active Mean": 4,
    },
  },
  "Stealth PortScan": {
    label: "Stealth PortScan",
    description: "Rapid SYN reconnaissance probe with tiny payloads and RST replies",
    features: {
      "Destination Port": 22,
      "Flow Duration": 420,
      "Total Fwd Packets": 2,
      "Total Backward Packets": 1,
      "Total Length of Fwd Packets": 40,
      "Fwd Packet Length Max": 40,
      "Fwd Packet Length Mean": 20,
      "Bwd Packet Length Max": 40,
      "Bwd Packet Length Mean": 40,
      "Flow Bytes/s": 190000,
      "Flow Packets/s": 38000,
      "Flow IAT Mean": 0.08,
      "Flow IAT Std": 0.02,
      "Fwd IAT Mean": 0.09,
      "SYN Flag Count": 2,
      "ACK Flag Count": 0,
      "PSH Flag Count": 0,
      "RST Flag Count": 2,
      Init_Win_bytes_forward: 1024,
      "Active Mean": 1,
    },
  },
  "Zero-Day Unknown Pattern": {
    label: "Zero-Day Unknown Pattern",
    description: "Out-of-distribution covert tunnel triggering Isolation Forest Guard",
    features: {
      "Destination Port": 31337,
      "Flow Duration": 60000000,
      "Total Fwd Packets": 42,
      "Total Backward Packets": 5,
      "Total Length of Fwd Packets": 38000,
      "Fwd Packet Length Max": 860,
      "Fwd Packet Length Mean": 710,
      "Bwd Packet Length Max": 1380,
      "Bwd Packet Length Mean": 1020,
      "Flow Bytes/s": 14500,
      "Flow Packets/s": 2800,
      "Flow IAT Mean": 240,
      "Flow IAT Std": 2400,
      "Fwd IAT Mean": 320,
      "SYN Flag Count": 6,
      "ACK Flag Count": 10,
      "PSH Flag Count": 70,
      "RST Flag Count": 35,
      Init_Win_bytes_forward: 384,
      "Active Mean": 2200,
    },
  },
};

const PRIMARY_SLIDERS = [
  "Fwd Packet Length Max",
  "Flow IAT Mean",
  "Flow Packets/s",
  "SYN Flag Count",
  "Total Fwd Packets",
  "Destination Port",
  "Init_Win_bytes_forward",
];

export default function SimulatorPage() {
  const [featureMeta, setFeatureMeta] = useState<Record<string, FeatureMetaItem>>({});
  const [features, setFeatures] = useState<Record<string, number>>(
    PRESETS["Volumetric DDoS"].features
  );
  const [activePreset, setActivePreset] = useState<string>("Volumetric DDoS");
  const [confidenceThreshold, setConfidenceThreshold] = useState<number>(0.75);
  const [includeLime, setIncludeLime] = useState<boolean>(true);
  const [result, setResult] = useState<FlowEvent | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [copiedRule, setCopiedRule] = useState<string | null>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    aegisApi
      .getFeatureMetadata()
      .then((res) => setFeatureMeta(res.features))
      .catch((err) => console.error("Failed to fetch feature metadata:", err));
  }, []);

  const runSimulation = useCallback(
    async (
      featValues: Record<string, number>,
      presetName: string,
      thresh: number,
      withLime: boolean
    ) => {
      setLoading(true);
      try {
        const res = await aegisApi.simulateFlow({
          features: featValues,
          preset_name: presetName,
          dst_port: Math.round(featValues["Destination Port"] || 443),
          include_lime: withLime,
          confidence_threshold: thresh,
        });
        setResult(res);
      } catch (err) {
        console.error("Simulation failed:", err);
      } finally {
        setLoading(false);
      }
    },
    []
  );

  // Run initial simulation
  useEffect(() => {
    void runSimulation(features, activePreset, confidenceThreshold, includeLime);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const scheduleSimulation = (
    nextFeats: Record<string, number>,
    presetName: string,
    thresh: number,
    withLime: boolean
  ) => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      void runSimulation(nextFeats, presetName, thresh, withLime);
    }, 200);
  };

  const handleSliderChange = (key: string, val: number) => {
    const next = { ...features, [key]: val };
    setFeatures(next);
    setActivePreset("Custom Perturbation");
    scheduleSimulation(next, "Custom Perturbation", confidenceThreshold, includeLime);
  };

  const selectPreset = (name: string) => {
    const preset = PRESETS[name];
    if (!preset) return;
    setActivePreset(name);
    setFeatures({ ...preset.features });
    void runSimulation(preset.features, name, confidenceThreshold, includeLime);
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedRule(key);
      setTimeout(() => setCopiedRule(null), 1500);
    } catch {
      // ignore
    }
  };

  const shapAttrs = result?.shap?.attributions || [];
  const maxAbsShap = Math.max(0.001, ...shapAttrs.map((s) => Math.abs(s.shap_value)));

  return (
    <div className="min-h-screen bg-background text-foreground">
      <TopNav />

      <main className="mx-auto max-w-[1600px] space-y-5 px-4 py-6 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight">
              Interactive &ldquo;What-If&rdquo; & Adversarial Evasion Simulator
            </h1>
            <p className="text-sm text-muted-foreground">
              Perturb packet sizes, inter-arrival timing, and TCP flags in real time to observe
              Tier-1 confidence shifts, Tier-2 Zero-Day triggers, and live TreeSHAP/LIME drift.
            </p>
          </div>
          <label className="flex items-center gap-2 rounded-lg border bg-card px-3 py-2 text-xs font-medium">
            <input
              type="checkbox"
              checked={includeLime}
              onChange={(e) => {
                setIncludeLime(e.target.checked);
                void runSimulation(
                  features,
                  activePreset,
                  confidenceThreshold,
                  e.target.checked
                );
              }}
              className="accent-primary"
            />
            Include LIME Rules on Perturbation
          </label>
        </div>

        {/* Presets */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {Object.entries(PRESETS).map(([key, p]) => (
            <button
              key={key}
              type="button"
              onClick={() => selectPreset(key)}
              className={cn(
                "rounded-xl border p-4 text-left transition-all",
                activePreset === key
                  ? "border-primary bg-primary/10 ring-1 ring-primary/40"
                  : "bg-card hover:border-primary/40"
              )}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">{p.label}</span>
                {activePreset === key && (
                  <span className="rounded bg-primary/20 px-1.5 py-0.5 text-[10px] font-bold text-primary">
                    ACTIVE
                  </span>
                )}
              </div>
              <p className="mt-1 text-xs text-muted-foreground">{p.description}</p>
            </button>
          ))}
        </div>

        {/* Main 2-column grid */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Left: Feature Sliders */}
          <section className="space-y-4 rounded-xl border bg-card p-5 shadow-sm lg:col-span-5">
            <div className="flex items-center justify-between border-b pb-3">
              <div className="flex items-center gap-2">
                <Sliders className="h-4 w-4 text-primary" />
                <h2 className="text-sm font-semibold">Network Flow Parameters</h2>
              </div>
              <span className="font-mono text-[11px] text-muted-foreground">
                Live Slider Inference
              </span>
            </div>

            {/* Confidence Threshold Slider */}
            <div className="rounded-lg border bg-muted/40 p-3">
              <div className="mb-1.5 flex items-center justify-between text-xs">
                <span className="font-semibold text-fuchsia-400">
                  Zero-Day Confidence Threshold
                </span>
                <span className="font-mono font-bold">
                  {(confidenceThreshold * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min={0.4}
                max={0.95}
                step={0.05}
                value={confidenceThreshold}
                onChange={(e) => {
                  const t = Number(e.target.value);
                  setConfidenceThreshold(t);
                  scheduleSimulation(features, activePreset, t, includeLime);
                }}
                className="w-full accent-fuchsia-500"
              />
              <p className="mt-1 text-[11px] text-muted-foreground">
                If Tier-1 max probability falls below threshold & Isolation Forest detects
                outlier behavior, flow is escalated to Zero-Day Anomaly.
              </p>
            </div>

            <div className="space-y-3.5">
              {PRIMARY_SLIDERS.map((fname) => {
                const meta = featureMeta[fname] || {
                  min: 0,
                  max: 65535,
                  step: 1,
                  unit: "",
                  description: "",
                };
                const val = features[fname] ?? 0;
                return (
                  <div key={fname} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium">{fname}</span>
                      <span className="font-mono font-bold text-primary">
                        {val.toLocaleString(undefined, { maximumFractionDigits: 4 })}{" "}
                        <span className="text-muted-foreground">{meta.unit}</span>
                      </span>
                    </div>
                    <input
                      type="range"
                      min={meta.min}
                      max={meta.max}
                      step={fname === "Flow IAT Mean" ? 0.05 : meta.step}
                      value={Math.min(meta.max, Math.max(meta.min, val))}
                      onChange={(e) => handleSliderChange(fname, Number(e.target.value))}
                      className="w-full accent-primary"
                    />
                    {meta.description && (
                      <p className="text-[10px] text-muted-foreground">{meta.description}</p>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          {/* Right: Live Verdict + Gauges + Dual-XAI + Mitigation */}
          <section className="space-y-5 lg:col-span-7">
            {/* Verdict & Meters */}
            <div className="rounded-xl border bg-card p-5 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-4">
                <div>
                  <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    Live Dual-Tier Classification Verdict
                  </span>
                  <div className="mt-1.5 flex items-center gap-2.5">
                    {result ? (
                      <span
                        className={cn(
                          "rounded-lg border px-3 py-1 text-sm font-bold",
                          getThreatBadgeClasses(result.predicted_label)
                        )}
                      >
                        {result.predicted_label}
                      </span>
                    ) : (
                      <span className="text-sm text-muted-foreground">Waiting...</span>
                    )}
                    {result?.is_zero_day && (
                      <span className="flex items-center gap-1 rounded-md bg-fuchsia-500/15 px-2 py-0.5 text-xs font-semibold text-fuchsia-400">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        Tier-2 Escalation (Tier-1: {result.tier1_label})
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  {loading && <Loader2 className="h-4 w-4 animate-spin text-primary" />}
                  <span className="font-mono">
                    {result ? `${result.inference_ms.toFixed(2)} ms` : "—"}
                  </span>
                </div>
              </div>

              {result && (
                <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
                  {/* Confidence Gauge */}
                  <div className="rounded-lg border bg-background/60 p-4">
                    <div className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-1.5 font-medium text-muted-foreground">
                        <Gauge className="h-4 w-4 text-primary" />
                        Tier-1 Classifier Confidence
                      </span>
                      <span className="font-mono text-base font-bold">
                        {(result.confidence * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn(
                          "h-full rounded-full transition-all",
                          result.confidence < confidenceThreshold
                            ? "bg-amber-500"
                            : "bg-primary"
                        )}
                        style={{ width: `${Math.round(result.confidence * 100)}%` }}
                      />
                    </div>
                    <p className="mt-1.5 text-[11px] text-muted-foreground">
                      Threshold: {(confidenceThreshold * 100).toFixed(0)}% • Tier-1:{" "}
                      {result.tier1_label}
                    </p>
                  </div>

                  {/* Zero-Day Anomaly Meter */}
                  <div className="rounded-lg border bg-background/60 p-4">
                    <div className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-1.5 font-medium text-muted-foreground">
                        <Flame className="h-4 w-4 text-fuchsia-400" />
                        Tier-2 Zero-Day Anomaly Meter
                      </span>
                      <span className="font-mono text-base font-bold text-fuchsia-400">
                        {(result.anomaly_score * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn(
                          "h-full rounded-full transition-all",
                          result.anomaly_score >= 0.52
                            ? "bg-fuchsia-500"
                            : "bg-emerald-500"
                        )}
                        style={{ width: `${Math.round(result.anomaly_score * 100)}%` }}
                      />
                    </div>
                    <p className="mt-1.5 text-[11px] text-muted-foreground">
                      Benign-Only Isolation Forest novelty distance
                    </p>
                  </div>
                </div>
              )}
            </div>

            {/* Real-Time SHAP Shift */}
            {result && (
              <div className="rounded-xl border bg-card p-5 shadow-sm">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="flex items-center gap-1.5 text-sm font-semibold">
                    <Sparkles className="h-4 w-4 text-primary" />
                    Real-Time TreeSHAP Attribution Shift
                  </h3>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {result.shap.latency_ms.toFixed(2)} ms
                  </span>
                </div>

                <div className="space-y-2">
                  {shapAttrs.slice(0, 7).map((item) => {
                    const isAttack = item.shap_value >= 0;
                    const pct = Math.min(100, (Math.abs(item.shap_value) / maxAbsShap) * 100);
                    return (
                      <div key={item.feature} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span>
                            <span className="font-medium">{item.feature}</span>{" "}
                            <span className="font-mono text-[11px] text-muted-foreground">
                              ({item.raw_display})
                            </span>
                          </span>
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
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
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
            )}

            {/* LIME Rules + Auto-Mitigation */}
            {result?.lime && (
              <div className="rounded-xl border bg-card p-5 shadow-sm">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold">
                    LIME Sparse Conditional Rules (Fidelity R²:{" "}
                    {result.lime.local_fidelity_r2.toFixed(3)})
                  </h3>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {result.lime.latency_ms.toFixed(1)} ms
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {result.lime.conditions.slice(0, 6).map((c, idx) => (
                    <div
                      key={`${c.condition}-${idx}`}
                      className="flex items-center justify-between rounded-lg border bg-background/60 px-3 py-2 text-xs"
                    >
                      <code className="truncate font-mono text-[11px]">{c.condition}</code>
                      <span
                        className={cn(
                          "ml-2 shrink-0 font-mono font-bold",
                          c.weight >= 0 ? "text-emerald-400" : "text-rose-400"
                        )}
                      >
                        {c.weight >= 0 ? "+" : ""}
                        {c.weight.toFixed(3)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result && (
              <div className="rounded-xl border bg-card p-5 shadow-sm">
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="flex items-center gap-1.5 text-sm font-semibold">
                    <Shield className="h-4 w-4 text-primary" />
                    Auto-Generated Firewall Rule ({result.mitigation.action})
                  </h3>
                  <button
                    type="button"
                    onClick={() => handleCopy("sim-ipt", result.mitigation.iptables)}
                    className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] hover:bg-muted"
                  >
                    {copiedRule === "sim-ipt" ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-500" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy iptables
                      </>
                    )}
                  </button>
                </div>
                <p className="mb-3 text-xs text-muted-foreground">
                  {result.mitigation.narrative}
                </p>
                <div className="rounded-lg border bg-background/70 p-3 font-mono text-xs">
                  <div className="mb-1 flex items-center gap-1 text-[10px] uppercase text-muted-foreground">
                    <Terminal className="h-3 w-3" /> iptables
                  </div>
                  <div className="overflow-x-auto">{result.mitigation.iptables}</div>
                </div>
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
