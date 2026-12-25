import { NextResponse } from "next/server";
import {
  getServerlessState,
  runServerlessInference,
  sampleFlowByScenario,
  saveServerlessState,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const state = getServerlessState();
  if (state.stream.state !== "RUNNING") {
    return NextResponse.json({ flow: null, status: state.stream });
  }

  const sample = sampleFlowByScenario(state.stream.scenario);
  const flow = runServerlessInference({
    features: sample.features,
    src_ip: sample.src_ip,
    dst_ip: sample.dst_ip,
    src_port: sample.src_port,
    dst_port: sample.dst_port,
    protocol: sample.protocol,
    scenario: state.stream.scenario,
    include_lime: false,
    persistAlert: true,
  });

  state.stream.kpis.flows_analyzed += 1;
  state.totalInferenceMs += flow.inference_ms;
  const lbl = flow.predicted_label;
  state.stream.class_counts[lbl] = (state.stream.class_counts[lbl] || 0) + 1;
  if (lbl !== "BENIGN") state.stream.kpis.malicious_count += 1;
  if (flow.is_zero_day) state.stream.kpis.zero_day_count += 1;

  state.stream.kpis.active_threats = state.stream.kpis.malicious_count;
  state.stream.kpis.malicious_ratio = Number(
    (
      (state.stream.kpis.malicious_count / state.stream.kpis.flows_analyzed) *
      100
    ).toFixed(2)
  );
  state.stream.kpis.avg_inference_ms = Number(
    (state.totalInferenceMs / state.stream.kpis.flows_analyzed).toFixed(3)
  );

  saveServerlessState(state);
  return NextResponse.json({ flow, status: state.stream });
}
