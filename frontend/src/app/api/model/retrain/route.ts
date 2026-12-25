import { NextResponse } from "next/server";
import {
  getBenchmarkReport,
  getServerlessState,
  saveServerlessState,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST() {
  const state = getServerlessState();
  let validated = state.alerts.filter(
    (a) =>
      (a.feedback_status === "confirmed_attack" ||
        a.feedback_status === "false_positive") &&
      !a.used_for_retrain
  );

  if (validated.length === 0) {
    validated = state.alerts
      .filter(
        (a) =>
          a.feedback_status === "confirmed_attack" ||
          a.feedback_status === "false_positive"
      )
      .slice(0, 50);
  }

  let confirmed = 0;
  let fp = 0;
  for (const rec of validated) {
    if (rec.feedback_status === "confirmed_attack") confirmed += 1;
    else fp += 1;
    rec.used_for_retrain = true;
  }

  // Adjust benign calibration slightly when false positives are flagged
  if (fp > confirmed) {
    state.fpSensitivityAdjust = Math.min(1.5, state.fpSensitivityAdjust + 0.15);
  } else if (confirmed > fp) {
    state.fpSensitivityAdjust = Math.max(-1.0, state.fpSensitivityAdjust - 0.08);
  }

  state.retrainCount += 1;
  state.lastRetrainedAt = new Date().toISOString();
  state.feedbackIncorporated += validated.length;

  const report = getBenchmarkReport();
  const xgbBench =
    report.model_benchmarks.find((m) => m.model === "XGBoost") ||
    report.model_benchmarks[0];

  state.retrainHistory.unshift({
    id: state.retrainHistory.length + 1,
    created_at: state.lastRetrainedAt,
    samples_incorporated: validated.length,
    confirmed_attacks: confirmed,
    false_positives: fp,
    new_macro_f1: xgbBench.macro_f1,
    new_accuracy: xgbBench.accuracy,
  });

  saveServerlessState(state);

  return NextResponse.json({
    status: "retrained",
    samples_incorporated: validated.length,
    confirmed_attacks: confirmed,
    false_positives: fp,
    xgboost_metrics: xgbBench,
    retrain_count: state.retrainCount,
    benchmark_report: getBenchmarkReport(),
  });
}
