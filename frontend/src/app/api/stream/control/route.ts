import { NextRequest, NextResponse } from "next/server";
import {
  ATTACK_CLASSES,
  SCENARIOS,
  getServerlessState,
  saveServerlessState,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const body = (await req.json().catch(() => ({}))) as {
    action?: string;
    speed?: number;
    scenario?: string;
  };
  const state = getServerlessState();

  if (body.action) {
    const act = body.action.toLowerCase().trim();
    if (act === "start") state.stream.state = "RUNNING";
    else if (act === "pause") state.stream.state = "PAUSED";
    else if (act === "stop") {
      state.stream.state = "STOPPED";
      state.totalInferenceMs = 0;
      state.stream.kpis = {
        flows_analyzed: 0,
        malicious_count: 0,
        malicious_ratio: 0,
        active_threats: 0,
        zero_day_count: 0,
        avg_inference_ms: 0,
      };
      const counts: Record<string, number> = {};
      for (const c of ATTACK_CLASSES) counts[c] = 0;
      counts["Zero-Day Anomaly"] = 0;
      state.stream.class_counts = counts;
    }
  }

  if (body.speed && [1, 2, 5].includes(body.speed)) {
    state.stream.speed = body.speed;
  }

  if (body.scenario && SCENARIOS.includes(body.scenario)) {
    state.stream.scenario = body.scenario;
  }

  saveServerlessState(state);
  return NextResponse.json(state.stream);
}
