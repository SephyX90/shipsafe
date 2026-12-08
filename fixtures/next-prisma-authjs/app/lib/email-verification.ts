import crypto from "node:crypto";
import { prisma } from "./prisma";
import { appUrl, sendMail } from "./mail";

const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

export function hashToken(token: string) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export async function sendVerificationEmail(userId: string, email: string) {
  const token = crypto.randomBytes(32).toString("hex");

  await prisma.emailVerificationToken.deleteMany({ where: { userId } });
  await prisma.emailVerificationToken.create({
    data: {
      userId,
      tokenHash: hashToken(token),
      expiresAt: new Date(Date.now() + TOKEN_TTL_MS),
    },
  });

  await sendMail({
    to: email,
    subject: "Confirm your Deskline email",
    text: `Confirm your email address: ${appUrl(`/verify-email?token=${token}`)}`,
  });
}
