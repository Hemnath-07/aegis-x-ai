import { NextRequest, NextResponse } from "next/server";
import { getServerlessState, saveServerlessState } from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const alertId = Number(id);
  const body = (await req.json()) as {
    status: string;
    corrected_label?: string;
    analyst_note?: string;
  };

  if (body.status !== "confirmed_attack" && body.status !== "false_positive") {
    return NextResponse.json(
      { detail: "status must be 'confirmed_attack' or 'false_positive'." },
      { status: 400 }
    );
  }

  const state = getServerlessState();
  const rec = state.alerts.find((a) => a.id === alertId);
  if (!rec) {
    return NextResponse.json(
      { detail: `Alert ${alertId} not found.` },
      { status: 404 }
    );
  }

  rec.feedback_status = body.status;
  rec.analyst_note = body.analyst_note || null;
  rec.corrected_label =
    body.status === "false_positive"
      ? "BENIGN"
      : body.corrected_label ||
        (rec.tier1_label !== "BENIGN" ? rec.tier1_label : "WebAttack");
  rec.feedback_at = new Date().toISOString();
  rec.used_for_retrain = false;

  saveServerlessState(state);
  return NextResponse.json(rec);
}
