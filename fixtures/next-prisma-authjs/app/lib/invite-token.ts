import jwt from "jsonwebtoken";

export type InviteClaims = {
  orgId: string;
  email: string;
  role: "ADMIN" | "AGENT";
};

function inviteSecret() {
  const secret = process.env.INVITE_TOKEN_SECRET;
  if (!secret) throw new Error("INVITE_TOKEN_SECRET is not set");
  return secret;
}

export function signInviteToken(claims: InviteClaims) {
  return jwt.sign(claims, inviteSecret(), { algorithm: "HS256", expiresIn: "7d" });
}

export function verifyInviteToken(token: string): InviteClaims | null {
  try {
    const payload = jwt.verify(token, inviteSecret(), { algorithms: ["HS256"] });
    if (typeof payload === "string") return null;
    const { orgId, email, role } = payload as Partial<InviteClaims>;
    if (!orgId || !email || (role !== "ADMIN" && role !== "AGENT")) return null;
    return { orgId, email, role };
  } catch {
    return null;
  }
}
