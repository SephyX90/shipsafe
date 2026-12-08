import { withAuth } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { readStoredFile } from "@/lib/storage";
import { idSchema } from "@/lib/validation/common";

export const GET = withAuth(async (_req, ctx, user) => {
  const id = idSchema.safeParse(ctx.params.id);
  if (!id.success) throw new HttpError(404, "Not found");

  const job = await prisma.exportJob.findFirst({
    where: tenantWhere(user, { id: id.data }),
    select: { id: true, orgId: true, kind: true, status: true, fileKey: true, createdById: true, createdAt: true },
  });
  if (!job) throw new HttpError(404, "Not found");

  if (job.createdById !== user.id && !roleAtLeast(user.role, "ADMIN")) {
    throw new HttpError(404, "Not found");
  }
  if (job.status !== "ready" || !job.fileKey) {
    throw new HttpError(409, "This export is not ready yet");
  }

  const data = await readStoredFile(job.orgId, job.fileKey);
  const name = `cadence-${job.kind}-${job.createdAt.toISOString().slice(0, 10)}.csv`;

  return new Response(new Uint8Array(data), {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${name}"`,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "private, no-store",
    },
  });
});
