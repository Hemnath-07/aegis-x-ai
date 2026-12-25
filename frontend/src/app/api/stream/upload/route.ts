import { NextRequest, NextResponse } from "next/server";
import {
  FEATURE_METADATA,
  getServerlessState,
  saveServerlessState,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const formData = await req.formData().catch(() => null);
  const file = formData?.get("file") as File | null;
  if (!file || !file.name.toLowerCase().endsWith(".csv")) {
    return NextResponse.json(
      { detail: "Please upload a valid .csv network flow dataset." },
      { status: 400 }
    );
  }

  const text = await file.text();
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    return NextResponse.json(
      { detail: "Uploaded CSV contains no data rows." },
      { status: 400 }
    );
  }

  const headers = lines[0].split(",").map((h) => h.trim());
  const state = getServerlessState();
  state.customQueue = [];

  const maxRows = Math.min(1000, lines.length - 1);
  for (let i = 1; i <= maxRows; i++) {
    const cols = lines[i].split(",");
    const rowMap: Record<string, string> = {};
    headers.forEach((h, idx) => {
      rowMap[h] = (cols[idx] || "").trim();
    });

    const features: Record<string, number> = {};
    for (const key of Object.keys(FEATURE_METADATA)) {
      const parsed = Number(rowMap[key]);
      features[key] = Number.isFinite(parsed)
        ? parsed
        : FEATURE_METADATA[key].default;
    }

    state.customQueue.push({
      features,
      src_ip:
        rowMap.src_ip ||
        `185.${10 + (i % 200)}.${20 + (i % 150)}.${2 + (i % 240)}`,
      dst_ip: rowMap.dst_ip || "10.0.4.15",
      protocol: rowMap.protocol || "TCP",
    });
  }

  state.stream.custom_filename = file.name;
  state.stream.custom_queue_remaining = state.customQueue.length;
  state.stream.scenario = "Custom CSV Replay";
  state.stream.state = "RUNNING";
  saveServerlessState(state);

  return NextResponse.json({
    message: `Queued ${state.customQueue.length} flows from ${file.name} for live Dual-XAI replay.`,
    queued_rows: state.customQueue.length,
    status: state.stream,
  });
}
