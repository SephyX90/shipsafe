import { Prisma } from "@prisma/client";
import { hashPassword } from "@/lib/auth/passwords";
import { errorResponse, HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { rateLimit } from "@/lib/rate-limit";
import { randomToken } from "@/lib/tokens";
import { registerSchema } from "@/lib/validation/account";

function clientIp(req: Request): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

function slugify(name: string): string {
  const base = name
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return `${base || "workspace"}-${randomToken(3)}`;
}

export async function POST(req: Request) {
  try {
    if (!rateLimit(`register:${clientIp(req)}`, 5, 60 * 60).ok) {
      throw new HttpError(429, "Too many sign-ups from this address. Try again later.");
    }

    const body = await parseBody(req, registerSchema);
    const passwordHash = await hashPassword(body.password);

    const created = await prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: { email: body.email, name: body.name, passwordHash },
        select: { id: true, email: true, name: true },
      });
      const org = await tx.org.create({
        data: { name: body.workspaceName, slug: slugify(body.workspaceName) },
        select: { id: true, name: true, slug: true },
      });
      await tx.membership.create({
        data: { userId: user.id, orgId: org.id, role: "OWNER" },
      });
      return { user, org };
    });

    return json(created, { status: 201 });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return json({ error: "An account with this email already exists" }, { status: 409 });
    }
    return errorResponse(err);
  }
}
