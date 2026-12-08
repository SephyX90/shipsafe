import { NextResponse } from "next/server";
import { getCurrentUser, isOrgAdmin } from "@/lib/session";
import { issueApiToken } from "@/lib/api-token";

export async function POST() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  const token = issueApiToken(user.id, user.orgId);

  return NextResponse.json({ token }, { status: 201 });
}
