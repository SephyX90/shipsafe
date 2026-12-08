import { HttpError } from "@/lib/http";

/** Adds the caller's workspace to a Prisma `where` clause. */
export function tenantWhere<T extends object>(ctx: { orgId?: string }, where: T) {
  return { ...where, orgId: ctx.orgId };
}

/** Throws a 404 when a loaded record belongs to a different workspace than the caller. */
export function requireSameOrg(recordOrgId: string, user: { orgId?: string }): void {
  if (recordOrgId !== user.orgId) {
    throw new HttpError(404, "Not found");
  }
}
