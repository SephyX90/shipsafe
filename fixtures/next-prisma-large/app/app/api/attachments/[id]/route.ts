import { recordAudit } from "@/lib/audit";
import { withAuth } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { deleteStoredFile } from "@/lib/storage";
import { signedDownloadPath } from "@/lib/tokens";
import { idSchema } from "@/lib/validation/common";

function attachmentId(params: Record<string, string>): string {
  const parsed = idSchema.safeParse(params.id);
  if (!parsed.success) throw new HttpError(404, "Not found");
  return parsed.data;
}

export const GET = withAuth(async (_req, ctx, user) => {
  const attachment = await prisma.attachment.findFirst({
    where: tenantWhere(user, { id: attachmentId(ctx.params) }),
    select: {
      id: true,
      taskId: true,
      filename: true,
      size: true,
      contentType: true,
      createdAt: true,
      uploadedBy: { select: { id: true, name: true } },
    },
  });
  if (!attachment) throw new HttpError(404, "Not found");

  return json({ attachment, downloadPath: signedDownloadPath(attachment.id) });
});

export const DELETE = withAuth(async (_req, ctx, user) => {
  const attachment = await prisma.attachment.findFirst({
    where: tenantWhere(user, { id: attachmentId(ctx.params) }),
    select: { id: true, orgId: true, storageKey: true, uploadedById: true, filename: true },
  });
  if (!attachment) throw new HttpError(404, "Not found");

  if (attachment.uploadedById !== user.id && !roleAtLeast(user.role, "ADMIN")) {
    throw new HttpError(403, "Only the uploader or an admin can delete this file");
  }

  await prisma.attachment.delete({ where: { id: attachment.id } });
  await deleteStoredFile(attachment.orgId, attachment.storageKey);
  await recordAudit(user, "attachment.deleted", attachment.id, { filename: attachment.filename });

  return new Response(null, { status: 204 });
});
