import { NextResponse } from "next/server";
import { getServerlessState } from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const state = getServerlessState();
  const pendingFeedback = state.alerts.filter(
    (a) =>
      (a.feedback_status === "confirmed_attack" ||
        a.feedback_status === "false_positive") &&
      !a.used_for_retrain
  ).length;

  return NextResponse.json({
    status: "healthy",
    mode: "vercel-serverless",
    model_loaded: true,
    active_classifier: "XGBoost (Serverless Hybrid Engine)",
    zero_day_guard: "IsolationForest (Benign-Only)",
    confidence_threshold: 0.75,
    avg_inference_ms: state.stream.kpis.avg_inference_ms,
    feedback_buffer_count: pendingFeedback,
    total_persisted_alerts: state.alerts.length,
    stream: state.stream,
  });
}
