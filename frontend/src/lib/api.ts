import type {
  AlertItem,
  AlertsListResponse,
  FeatureMetadataResponse,
  FlowEvent,
  HealthResponse,
  LimeResult,
  MetricsReport,
  ShapResult,
  StreamStatus,
} from "./types";

const EXPLICIT_API_URL = process.env.NEXT_PUBLIC_API_URL?.trim().replace(/\/$/, "") || "";
const FORCE_STANDALONE = process.env.NEXT_PUBLIC_STANDALONE === "true";

export function isServerlessMode(): boolean {
  if (FORCE_STANDALONE) return true;
  if (EXPLICIT_API_URL) return false;
  if (typeof window === "undefined") return true;
  const host = window.location.hostname;
  return host !== "localhost" && host !== "127.0.0.1";
}

export function getApiBaseUrl(): string {
  if (FORCE_STANDALONE) return "";
  if (EXPLICIT_API_URL) return EXPLICIT_API_URL;
  if (typeof window === "undefined") return "";
  const host = window.location.hostname;
  if (host === "localhost" || host === "127.0.0.1") {
    return "http://127.0.0.1:8000";
  }
  return "";
}

export function getWsBaseUrl(): string {
  const explicitWs = process.env.NEXT_PUBLIC_WS_URL?.trim().replace(/\/$/, "");
  if (explicitWs) return explicitWs;
  const base = getApiBaseUrl();
  if (!base) return "";
  return base.replace(/^http/, "ws");
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => res.statusText);
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const aegisApi = {
  getHealth: () => apiFetch<HealthResponse>("/api/health"),

  getMetrics: () => apiFetch<MetricsReport>("/api/metrics"),

  getFeatureMetadata: () => apiFetch<FeatureMetadataResponse>("/api/features/metadata"),

  streamTick: () =>
    apiFetch<{ flow: FlowEvent | null; status: StreamStatus }>("/api/stream/tick"),

  controlStream: (payload: {
    action?: "start" | "pause" | "stop";
    speed?: number;
    scenario?: string;
  }) =>
    apiFetch<StreamStatus>("/api/stream/control", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  uploadCsvStream: async (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return apiFetch<{ message: string; queued_rows: number; status: StreamStatus }>(
      "/api/stream/upload",
      {
        method: "POST",
        body: fd,
      }
    );
  },

  explainLime: (payload: {
    features: Record<string, number>;
    tier1_label?: string;
    is_zero_day?: boolean;
    flow_id?: string;
  }) =>
    apiFetch<{
      tier1_label: string;
      confidence: number;
      shap: ShapResult;
      lime: LimeResult;
    }>("/api/explain/lime", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  simulateFlow: (payload: {
    features: Record<string, number>;
    preset_name?: string;
    src_ip?: string;
    dst_ip?: string;
    src_port?: number;
    dst_port?: number;
    protocol?: string;
    include_lime?: boolean;
    confidence_threshold?: number;
  }) =>
    apiFetch<FlowEvent>("/api/predict/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getAlerts: (params?: {
    page?: number;
    page_size?: number;
    label?: string;
    severity?: string;
    feedback_status?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.page_size) qs.set("page_size", String(params.page_size));
    if (params?.label && params.label !== "ALL") qs.set("label", params.label);
    if (params?.severity && params.severity !== "ALL") qs.set("severity", params.severity);
    if (params?.feedback_status && params.feedback_status !== "ALL")
      qs.set("feedback_status", params.feedback_status);
    const queryStr = qs.toString();
    return apiFetch<AlertsListResponse>(`/api/alerts${queryStr ? `?${queryStr}` : ""}`);
  },

  submitFeedback: (
    alertId: number,
    payload: {
      status: "confirmed_attack" | "false_positive";
      corrected_label?: string;
      analyst_note?: string;
    }
  ) =>
    apiFetch<AlertItem>(`/api/alerts/${alertId}/feedback`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  retrainModel: () =>
    apiFetch<{
      status: string;
      samples_incorporated: number;
      confirmed_attacks: number;
      false_positives: number;
      retrain_count: number;
      xgboost_metrics: {
        model: string;
        accuracy: number;
        macro_f1: number;
        recall: number;
        fpr: number;
        inference_ms: number;
      };
    }>("/api/model/retrain", {
      method: "POST",
    }),
};
