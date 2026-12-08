import { withAuth } from "@/lib/auth/guards";
import { hashPassword, verifyPassword } from "@/lib/auth/passwords";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { rateLimit } from "@/lib/rate-limit";
import { changePasswordSchema } from "@/lib/validation/account";

export const POST = withAuth(async (req, _ctx, user) => {
  if (!rateLimit(`password-change:${user.id}`, 5, 15 * 60).ok) {
    throw new HttpError(429, "Too many attempts. Try again later.");
  }

  const { currentPassword, newPassword } = await parseBody(req, changePasswordSchema);

  const account = await prisma.user.findUnique({
    where: { id: user.id },
    select: { id: true, passwordHash: true },
  });
  if (!account) throw new HttpError(404, "Not found");

  const valid = await verifyPassword(currentPassword, account.passwordHash);
  if (!valid) {
    throw new HttpError(400, "Your current password is incorrect");
  }

  await prisma.user.update({
    where: { id: account.id },
    data: {
      passwordHash: await hashPassword(newPassword),
      resetToken: null,
      resetTokenExpiresAt: null,
    },
  });

  return json({ ok: true });
});
