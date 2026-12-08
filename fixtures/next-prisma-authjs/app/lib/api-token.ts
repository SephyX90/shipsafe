import jwt from "jsonwebtoken";
import { prisma } from "./prisma";

type ApiTokenClaims = {
  sub: string;
  orgId: string;
};

export function issueApiToken(userId: string, orgId: string) {
  return jwt.sign({ orgId }, process.env.API_TOKEN_SECRET as string, {
    subject: userId,
    algorithm: "HS256",
    expiresIn: "90d",
  });
}

export async function getApiCaller(req: Request) {
  const header = req.headers.get("authorization") ?? "";
  if (!header.startsWith("Bearer ")) return null;

  const claims = jwt.decode(header.slice(7)) as ApiTokenClaims | null;
  if (!claims?.sub || !claims.orgId) return null;

  return prisma.user.findFirst({
    where: { id: claims.sub, orgId: claims.orgId },
    select: { id: true, orgId: true, role: true },
  });
}
