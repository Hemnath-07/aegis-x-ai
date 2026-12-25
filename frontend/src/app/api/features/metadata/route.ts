import { NextResponse } from "next/server";
import {
  ATTACK_CLASSES,
  FEATURE_METADATA,
  SCENARIOS,
} from "@/lib/serverlessEngine";

export const runtime = "nodejs";

export async function GET() {
  return NextResponse.json({
    selected_features: Object.keys(FEATURE_METADATA),
    attack_classes: [...ATTACK_CLASSES],
    scenarios: SCENARIOS,
    features: FEATURE_METADATA,
  });
}
