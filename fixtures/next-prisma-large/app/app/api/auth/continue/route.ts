import { NextResponse } from "next/server";
import { safeRedirect } from "@/lib/urls";

export async function GET(req: Request) {
  const next = new URL(req.url).searchParams.get("next");
  return NextResponse.redirect(new URL(safeRedirect(next), req.url));
}
