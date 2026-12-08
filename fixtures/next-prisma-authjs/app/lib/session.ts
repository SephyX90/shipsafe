import { getServerSession } from "next-auth";
import type { Role } from "@prisma/client";
import { authOptions } from "./auth";
import { prisma } from "./prisma";

export type SessionUser = {
  id: string;
  email: string;
  name: string | null;
  orgId: string;
  role: Role;
  isStaff: boolean;
};

export async function getCurrentUser(): Promise<SessionUser | null> {
  const session = await getServerSession(authOptions);
  if (!session?.user?.id) return null;

  return prisma.user.findUnique({
    where: { id: session.user.id },
    select: { id: true, email: true, name: true, orgId: true, role: true, isStaff: true },
  });
}

export function isOrgAdmin(user: Pick<SessionUser, "role">) {
  return user.role === "OWNER" || user.role === "ADMIN";
}
