import { NextRequest, NextResponse } from "next/server";
import { runServerlessInference } from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const body = (await req.json()) as {
    features: Record<string, number>;
    preset_name?: string;
    src_ip?: string;
    dst_ip?: string;
    src_port?: number;
    dst_port?: number;
    protocol?: string;
    include_lime?: boolean;
    confidence_threshold?: number;
  };

  const result = runServerlessInference({
    features: body.features || {},
    src_ip: body.src_ip,
    dst_ip: body.dst_ip,
    src_port: body.src_port,
    dst_port: body.dst_port,
    protocol: body.protocol,
    scenario: body.preset_name || "What-If Simulator",
    include_lime: body.include_lime ?? true,
    confidence_threshold: body.confidence_threshold ?? 0.75,
    persistAlert: false,
  });

  return NextResponse.json(result);
}
