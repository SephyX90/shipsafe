import { hashPassword } from "@/lib/auth/passwords";
import { errorResponse, HttpError, json, readJson } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { rateLimit } from "@/lib/rate-limit";
import { passwordSchema } from "@/lib/validation/account";

function clientIp(req: Request): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

export async function POST(req: Request) {
  try {
    if (!rateLimit(`reset:${clientIp(req)}`, 10, 15 * 60).ok) {
      throw new HttpError(429, "Too many attempts. Try again later.");
    }

    const { token, password } = (await readJson(req)) as { token?: string; password?: unknown };

    const parsed = passwordSchema.safeParse(password);
    if (!parsed.success) {
      throw new HttpError(400, "Invalid request body", parsed.error.flatten());
    }

    const user = await prisma.user.findFirst({
      where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
      select: { id: true },
    });
    if (!user) {
      throw new HttpError(400, "This reset link is invalid or has expired");
    }

    await prisma.user.update({
      where: { id: user.id },
      data: {
        passwordHash: await hashPassword(parsed.data),
        resetToken: null,
        resetTokenExpiresAt: null,
      },
    });

    return json({ ok: true });
  } catch (err) {
    return errorResponse(err);
  }
}
