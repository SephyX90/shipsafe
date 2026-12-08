import { NextResponse } from "next/server";
import bcrypt from "bcryptjs";
import { prisma } from "@/lib/prisma";
import { sendVerificationEmail } from "@/lib/email-verification";

export async function POST(req: Request) {
  const { email, password, name, orgName } = await req.json().catch(() => ({}));

  const normalized = typeof email === "string" ? email.trim().toLowerCase() : "";
  if (!normalized.includes("@") || typeof password !== "string" || password.length < 10) {
    return NextResponse.json({ error: "Enter a valid email and a password of at least 10 characters" }, { status: 400 });
  }
  if (typeof orgName !== "string" || orgName.trim().length === 0) {
    return NextResponse.json({ error: "Workspace name is required" }, { status: 400 });
  }

  const existing = await prisma.user.findUnique({ where: { email: normalized } });
  if (existing) {
    return NextResponse.json({ error: "An account with that email already exists" }, { status: 409 });
  }

  const passwordHash = await bcrypt.hash(password, 12);

  const user = await prisma.$transaction(async (tx) => {
    const org = await tx.organization.create({ data: { name: orgName.trim() } });
    return tx.user.create({
      data: {
        email: normalized,
        name: typeof name === "string" ? name.trim() : null,
        passwordHash,
        role: "OWNER",
        orgId: org.id,
      },
    });
  });

  await sendVerificationEmail(user.id, user.email);

  return NextResponse.json({ ok: true }, { status: 201 });
}
