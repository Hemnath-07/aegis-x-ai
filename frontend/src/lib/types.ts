export interface ShapAttribution {
  feature: string;
  shap_value: number;
  abs_shap: number;
  raw_value: number;
  raw_display: string;
  scaled_value: number;
  direction: "attack" | "benign";
}

export interface ShapResult {
  method: "TreeSHAP";
  latency_ms: number;
  base_value: number;
  target_class: string;
  attributions: ShapAttribution[];
  all_attributions?: ShapAttribution[];
}

export interface LimeCondition {
  feature: string;
  condition: string;
  weight: number;
  abs_weight: number;
  raw_value: number;
  raw_display: string;
  support: "affirmative" | "contradictory";
}

export interface LimeResult {
  method: "LIME";
  latency_ms: number;
  target_class: string;
  local_prediction: number;
  intercept: number;
  local_fidelity_r2: number;
  conditions: LimeCondition[];
}

export interface MitigationBundle {
  action: string;
  narrative: string;
  iptables: string;
  suricata: string;
  cloudflare_waf: string;
}

export interface FlowEvent {
  flow_id: string;
  alert_id?: number;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  scenario: string;
  predicted_label: string;
  tier1_label: string;
  confidence: number;
  anomaly_score: number;
  is_zero_day: boolean;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | string;
  inference_ms: number;
  shap_latency_ms?: number;
  class_probabilities?: Record<string, number>;
  features: Record<string, number>;
  shap: ShapResult;
  lime: LimeResult | null;
  mitigation: MitigationBundle;
}

export interface StreamKPIs {
  flows_analyzed: number;
  malicious_count: number;
  malicious_ratio: number;
  active_threats: number;
  zero_day_count: number;
  avg_inference_ms: number;
}

export interface StreamStatus {
  state: "RUNNING" | "PAUSED" | "STOPPED" | string;
  speed: number;
  scenario: string;
  available_scenarios: string[];
  custom_queue_remaining: number;
  custom_filename: string | null;
  kpis: StreamKPIs;
  class_counts: Record<string, number>;
}

export interface HealthResponse {
  status: string;
  model_loaded: boolean;
  active_classifier: string;
  zero_day_guard: string;
  confidence_threshold: number;
  avg_inference_ms: number;
  feedback_buffer_count: number;
  total_persisted_alerts: number;
  stream: StreamStatus;
}

export interface ModelBenchmark {
  model: string;
  accuracy: number;
  macro_f1: number;
  recall: number;
  fpr: number;
  inference_ms: number;
}

export interface XAIQualityMetrics {
  fidelity: number;
  stability: number;
  sparsity: number;
  latency_ms: number;
}

export interface GlobalImportanceItem {
  feature: string;
  mean_abs_shap: number;
  xgb_gain: number;
}

export interface RetrainLogItem {
  id: number;
  created_at: string;
  samples_incorporated: number;
  confirmed_attacks: number;
  false_positives: number;
  new_macro_f1: number;
  new_accuracy: number;
}

export interface MetricsReport {
  generated_at: string;
  data_source: string;
  total_samples: number;
  train_samples: number;
  test_samples: number;
  active_model: string;
  zero_day_model: string;
  confidence_threshold: number;
  selected_features: string[];
  removed_low_variance_features: string[];
  class_names: string[];
  class_distribution: Record<string, number>;
  model_benchmarks: ModelBenchmark[];
  xai_comparison: {
    SHAP: XAIQualityMetrics;
    LIME: XAIQualityMetrics;
  };
  global_feature_importance: GlobalImportanceItem[];
  confusion_matrix: {
    labels: string[];
    matrix: number[][];
  };
  retrain_count: number;
  last_retrained_at?: string;
  feedback_samples_incorporated?: number;
  live_stream: StreamStatus;
  retrain_history: RetrainLogItem[];
}

export interface AlertItem {
  id: number;
  flow_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  scenario: string | null;
  predicted_label: string;
  tier1_label: string;
  confidence: number;
  anomaly_score: number;
  is_zero_day: boolean;
  severity: string;
  inference_ms: number;
  features: Record<string, number>;
  shap: ShapResult;
  lime: LimeResult | null;
  mitigation: MitigationBundle;
  narrative: string;
  feedback_status: "pending" | "confirmed_attack" | "false_positive" | string;
  analyst_note: string | null;
  corrected_label: string | null;
  feedback_at: string | null;
  used_for_retrain: boolean;
}

export interface AlertsListResponse {
  total: number;
  page: number;
  page_size: number;
  pending_retrain_count: number;
  confirmed_count: number;
  false_positive_count: number;
  items: AlertItem[];
}

export interface FeatureMetaItem {
  unit: string;
  min: number;
  max: number;
  step: number;
  default: number;
  description: string;
}

export interface FeatureMetadataResponse {
  selected_features: string[];
  attack_classes: string[];
  scenarios: string[];
  features: Record<string, FeatureMetaItem>;
}
