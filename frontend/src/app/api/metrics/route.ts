import { NextResponse } from "next/server";
import { getBenchmarkReport } from "@/lib/serverlessEngine";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json(getBenchmarkReport());
}
