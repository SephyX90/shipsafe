import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { appUrl, sendMail } from "@/lib/mail";

export async function POST(req: Request) {
  const { email } = await req.json().catch(() => ({}));
  const normalized = typeof email === "string" ? email.trim().toLowerCase() : "";

  const user = normalized ? await prisma.user.findUnique({ where: { email: normalized } }) : null;

  if (user) {
    const resetToken = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);

    await prisma.user.update({
      where: { id: user.id },
      data: { resetToken },
    });

    await sendMail({
      to: user.email,
      subject: "Reset your Deskline password",
      text: `Choose a new password: ${appUrl(`/reset-password?token=${resetToken}`)}`,
    });
  }

  return NextResponse.json({ ok: true });
}
