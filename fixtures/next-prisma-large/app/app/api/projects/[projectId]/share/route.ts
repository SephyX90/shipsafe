import { z } from "zod";
import { withAuth, withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { findProjectForUser } from "@/lib/db/projects";
import { personSelect } from "@/lib/db/tasks";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { randomToken, sha256 } from "@/lib/tokens";
import { appUrl } from "@/lib/urls";
import { idSchema } from "@/lib/validation/common";
import { createShareLinkSchema } from "@/lib/validation/projects";

const DAY_MS = 24 * 60 * 60 * 1000;

const revokeQuerySchema = z.object({ id: idSchema });

export const GET = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const links = await prisma.shareLink.findMany({
    where: tenantWhere(user, { projectId: project.id }),
    select: { id: true, expiresAt: true, createdAt: true, createdBy: { select: personSelect } },
    orderBy: { createdAt: "desc" },
  });

  return json({ links });
});

export const POST = withRole("ADMIN", async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");
  if (project.archivedAt) throw new HttpError(409, "This project is archived");

  const { expiresInDays } = await parseBody(req, createShareLinkSchema);
  const token = randomToken();
  const expiresAt = expiresInDays ? new Date(Date.now() + expiresInDays * DAY_MS) : null;

  const link = await prisma.shareLink.create({
    data: {
      orgId: user.orgId,
      projectId: project.id,
      tokenHash: sha256(token),
      expiresAt,
      createdById: user.id,
    },
    select: { id: true, expiresAt: true, createdAt: true },
  });

  await recordAudit(user, "share_link.created", project.id, { shareLinkId: link.id });

  // The raw token is only ever returned here; we keep its hash.
  return json({ link: { ...link, url: appUrl(`/share/${token}`) } }, { status: 201 });
});

export const DELETE = withRole("ADMIN", async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const { id } = parseQuery(req, revokeQuerySchema);
  const { count } = await prisma.shareLink.deleteMany({
    where: tenantWhere(user, { id, projectId: project.id }),
  });
  if (count === 0) throw new HttpError(404, "Not found");

  await recordAudit(user, "share_link.revoked", project.id, { shareLinkId: id });

  return new Response(null, { status: 204 });
});
