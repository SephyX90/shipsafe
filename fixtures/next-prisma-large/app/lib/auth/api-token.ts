import { prisma } from "@/lib/prisma";
import { errorResponse, json } from "@/lib/http";
import { randomToken, sha256 } from "@/lib/tokens";
import type { RouteContext, RouteHandler } from "./guards";

export const API_SCOPES = ["read", "write"] as const;
export type ApiScope = (typeof API_SCOPES)[number];

export type ApiCaller = {
  tokenId: string;
  userId: string;
  orgId?: string;
  scopes: string[];
};

export type ApiHandler = (
  req: Request,
  ctx: RouteContext,
  caller: ApiCaller,
) => Promise<Response> | Response;

const TOKEN_PREFIX = "ck_";

export function generateApiToken(): { token: string; tokenHash: string } {
  const token = TOKEN_PREFIX + randomToken(32);
  return { token, tokenHash: sha256(token) };
}

function bearerToken(req: Request): string | null {
  const header = req.headers.get("authorization");
  if (!header) return null;
  const [kind, value] = header.split(" ");
  if (kind?.toLowerCase() !== "bearer" || !value?.startsWith(TOKEN_PREFIX)) return null;
  return value.trim();
}

export function withApiToken(scope: ApiScope, handler: ApiHandler): RouteHandler {
  return async (req, ctx) => {
    try {
      const raw = bearerToken(req);
      if (!raw) return json({ error: "Missing API token" }, { status: 401 });

      const token = await prisma.apiToken.findUnique({ where: { tokenHash: sha256(raw) } });
      const now = new Date();
      if (!token || token.revokedAt || (token.expiresAt && token.expiresAt <= now)) {
        return json({ error: "Invalid API token" }, { status: 401 });
      }
      if (!token.scopes.includes(scope)) {
        return json({ error: `This token is missing the "${scope}" scope` }, { status: 403 });
      }

      await prisma.apiToken.update({ where: { id: token.id }, data: { lastUsedAt: now } });

      const caller: ApiCaller = {
        tokenId: token.id,
        userId: token.userId,
        orgId: token.orgId ?? undefined,
        scopes: token.scopes,
      };
      return await handler(req, { params: ctx?.params ?? {} }, caller);
    } catch (err) {
      return errorResponse(err);
    }
  };
}
