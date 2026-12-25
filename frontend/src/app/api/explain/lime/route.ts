import { NextRequest, NextResponse } from "next/server";
import {
  buildLimeExplanation,
  getServerlessState,
  runServerlessInference,
  saveServerlessState,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const body = (await req.json()) as {
    features: Record<string, number>;
    tier1_label?: string;
    is_zero_day?: boolean;
    flow_id?: string;
  };

  const sim = runServerlessInference({
    features: body.features || {},
    include_lime: false,
    persistAlert: false,
  });

  const targetLabel = body.tier1_label || sim.tier1_label;
  const lime = buildLimeExplanation(sim.features, targetLabel);

  if (body.flow_id) {
    const state = getServerlessState();
    const match = state.alerts.find((a) => a.flow_id === body.flow_id);
    if (match) {
      match.lime = lime;
      saveServerlessState(state);
    }
  }

  return NextResponse.json({
    tier1_label: targetLabel,
    confidence: sim.confidence,
    shap: sim.shap,
    lime,
  });
}
