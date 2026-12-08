import { NextResponse } from "next/server";
import { PLANS } from "@/lib/plans";

const PUBLIC_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Cache-Control": "public, max-age=300, s-maxage=3600",
};

export function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: PUBLIC_HEADERS });
}

export function GET() {
  const plans = Object.values(PLANS).map(({ id, name, pricePerSeat, features }) => ({
    id,
    name,
    pricePerSeat,
    currency: "usd",
    features,
  }));

  return NextResponse.json({ plans }, { headers: PUBLIC_HEADERS });
}
