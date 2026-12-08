import { errorResponse, HttpError, json, parseBody } from "@/lib/http";
import { notifyPasswordReset } from "@/lib/notifications";
import { prisma } from "@/lib/prisma";
import { rateLimit } from "@/lib/rate-limit";
import { randomToken } from "@/lib/tokens";
import { appUrl } from "@/lib/urls";
import { forgotPasswordSchema } from "@/lib/validation/account";

const RESET_TTL_MS = 60 * 60 * 1000;

const RESPONSE = {
  message: "If an account exists for that email, we sent a link to reset the password.",
};

function clientIp(req: Request): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

export async function POST(req: Request) {
  try {
    if (!rateLimit(`forgot:ip:${clientIp(req)}`, 10, 60 * 60).ok) {
      throw new HttpError(429, "Too many requests. Try again later.");
    }

    const { email } = await parseBody(req, forgotPasswordSchema);
    if (!rateLimit(`forgot:email:${email}`, 3, 60 * 60).ok) {
      return json(RESPONSE);
    }

    const user = await prisma.user.findUnique({
      where: { email },
      select: { id: true, email: true, name: true },
    });

    if (user) {
      const token = randomToken();
      await prisma.user.update({
        where: { id: user.id },
        data: {
          resetToken: token,
          resetTokenExpiresAt: new Date(Date.now() + RESET_TTL_MS),
        },
      });

      try {
        await notifyPasswordReset(user, appUrl(`/reset-password?token=${token}`));
      } catch (mailErr) {
        console.error("[forgot-password] could not send reset email", mailErr);
      }
    }

    return json(RESPONSE);
  } catch (err) {
    return errorResponse(err);
  }
}
