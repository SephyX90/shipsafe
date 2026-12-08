import { getServerSession } from "next-auth";
import { cookies } from "next/headers";
import type { Role } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { authOptions } from "./options";

export const ORG_COOKIE = "cadence_org";

export type SessionUser = {
  id: string;
  email: string;
  name: string | null;
  orgId: string;
  role: Role;
  isStaff: boolean;
};

export async function getSessionUser(): Promise<SessionUser | null> {
  const session = await getServerSession(authOptions);
  const userId = session?.user?.id;
  if (!userId) return null;

  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { id: true, email: true, name: true, isStaff: true },
  });
  if (!user) return null;

  const membership = await prisma.membership.findFirst({
    where: { userId: user.id },
    orderBy: { createdAt: "asc" },
  });
  if (!membership) return null;

  const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;

  return {
    id: user.id,
    email: user.email,
    name: user.name,
    orgId,
    role: membership.role,
    isStaff: user.isStaff,
  };
}
