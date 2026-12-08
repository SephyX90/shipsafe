import { NextResponse } from "next/server";
import { getCurrentUser, isOrgAdmin } from "@/lib/session";
import { signInviteToken } from "@/lib/invite-token";
import { appUrl, sendMail } from "@/lib/mail";

export async function POST(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  const { email, role } = await req.json().catch(() => ({}));
  const normalized = typeof email === "string" ? email.trim().toLowerCase() : "";
  if (!normalized.includes("@")) {
    return NextResponse.json({ error: "Enter a valid email" }, { status: 400 });
  }

  const inviteRole = role === "ADMIN" ? "ADMIN" : "AGENT";
  const token = signInviteToken({ orgId: user.orgId, email: normalized, role: inviteRole });

  await sendMail({
    to: normalized,
    subject: `${user.name ?? "A teammate"} invited you to Deskline`,
    text: `Join your team on Deskline: ${appUrl(`/join?token=${encodeURIComponent(token)}`)}`,
  });

  return NextResponse.json({ ok: true }, { status: 201 });
}
