import { NextResponse } from "next/server";
import bcrypt from "bcryptjs";
import { prisma } from "@/lib/prisma";
import { verifyInviteToken } from "@/lib/invite-token";

export async function POST(req: Request) {
  const { token, name, password } = await req.json().catch(() => ({}));

  const invite = typeof token === "string" ? verifyInviteToken(token) : null;
  if (!invite) {
    return NextResponse.json({ error: "This invitation is invalid or has expired" }, { status: 400 });
  }
  if (typeof password !== "string" || password.length < 10) {
    return NextResponse.json({ error: "Password must be at least 10 characters" }, { status: 400 });
  }

  const existing = await prisma.user.findUnique({ where: { email: invite.email } });
  if (existing) {
    return NextResponse.json({ error: "This invitation has already been used" }, { status: 409 });
  }

  await prisma.user.create({
    data: {
      email: invite.email,
      name: typeof name === "string" ? name.trim() : null,
      passwordHash: await bcrypt.hash(password, 12),
      role: invite.role,
      orgId: invite.orgId,
      emailVerified: new Date(),
    },
  });

  return NextResponse.json({ ok: true }, { status: 201 });
}
