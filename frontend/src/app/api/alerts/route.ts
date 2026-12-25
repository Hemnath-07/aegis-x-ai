import { NextRequest, NextResponse } from "next/server";
import { getServerlessState } from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const sp = req.nextUrl.searchParams;
  const page = Math.max(1, Number(sp.get("page") || 1));
  const pageSize = Math.min(200, Math.max(1, Number(sp.get("page_size") || 25)));
  const label = sp.get("label");
  const severity = sp.get("severity");
  const feedbackStatus = sp.get("feedback_status");

  const state = getServerlessState();
  let filtered = state.alerts;

  if (label && label !== "ALL") {
    filtered = filtered.filter((a) => a.predicted_label === label);
  }
  if (severity && severity !== "ALL") {
    filtered = filtered.filter((a) => a.severity === severity);
  }
  if (feedbackStatus && feedbackStatus !== "ALL") {
    filtered = filtered.filter((a) => a.feedback_status === feedbackStatus);
  }

  const total = filtered.length;
  const start = (page - 1) * pageSize;
  const items = filtered.slice(start, start + pageSize);

  const pendingRetrainCount = state.alerts.filter(
    (a) =>
      (a.feedback_status === "confirmed_attack" ||
        a.feedback_status === "false_positive") &&
      !a.used_for_retrain
  ).length;
  const confirmedCount = state.alerts.filter(
    (a) => a.feedback_status === "confirmed_attack"
  ).length;
  const falsePositiveCount = state.alerts.filter(
    (a) => a.feedback_status === "false_positive"
  ).length;

  return NextResponse.json({
    total,
    page,
    page_size: pageSize,
    pending_retrain_count: pendingRetrainCount,
    confirmed_count: confirmedCount,
    false_positive_count: falsePositiveCount,
    items,
  });
}
