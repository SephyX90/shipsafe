import { timingSafeEqual } from "node:crypto";
import type { Role } from "@prisma/client";
import { errorResponse, json } from "@/lib/http";
import { roleAtLeast } from "./roles";
import { getSessionUser, type SessionUser } from "./session";

export type RouteContext = { params: Record<string, string> };

export type RouteHandler = (req: Request, ctx: RouteContext) => Promise<Response>;

export type AuthedHandler = (
  req: Request,
  ctx: RouteContext,
  user: SessionUser,
) => Promise<Response> | Response;

export type CronHandler = (req: Request, ctx: RouteContext) => Promise<Response> | Response;

function normalize(ctx: RouteContext | undefined): RouteContext {
  return { params: ctx?.params ?? {} };
}

export function withAuth(handler: AuthedHandler): RouteHandler {
  return async (req, ctx) => {
    try {
      const user = await getSessionUser();
      if (!user) return json({ error: "Unauthorized" }, { status: 401 });
      return await handler(req, normalize(ctx), user);
    } catch (err) {
      return errorResponse(err);
    }
  };
}

export function withRole(minRole: Role, handler: AuthedHandler): RouteHandler {
  return withAuth(async (req, ctx, user) => {
    if (!roleAtLeast(user.role, minRole)) {
      return json({ error: "Forbidden" }, { status: 403 });
    }
    return handler(req, ctx, user);
  });
}

export function withStaff(handler: AuthedHandler): RouteHandler {
  return withAuth(async (req, ctx, user) => {
    if (!user.isStaff) {
      return json({ error: "Forbidden" }, { status: 403 });
    }
    return handler(req, ctx, user);
  });
}

export function withCron(handler: CronHandler): RouteHandler {
  return async (req, ctx) => {
    const expected = process.env.CRON_SECRET;
    if (!expected) {
      return json({ error: "Scheduled jobs are not configured" }, { status: 503 });
    }

    const provided = Buffer.from(req.headers.get("x-cron-secret") ?? "");
    const wanted = Buffer.from(expected);
    if (provided.length !== wanted.length || !timingSafeEqual(provided, wanted)) {
      return json({ error: "Unauthorized" }, { status: 401 });
    }

    try {
      return await handler(req, normalize(ctx));
    } catch (err) {
      return errorResponse(err);
    }
  };
}
