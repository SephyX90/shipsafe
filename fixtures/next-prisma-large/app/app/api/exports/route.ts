import { z } from "zod";
import { recordAudit } from "@/lib/audit";
import { withAuth } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { EXPORT_KINDS, buildExportCsv } from "@/lib/reports/csv";
import { saveFile } from "@/lib/storage";

const exportCreateSchema = z.object({
  kind: z.enum(EXPORT_KINDS),
});

const exportSelect = {
  id: true,
  kind: true,
  status: true,
  createdAt: true,
} as const;

export const GET = withAuth(async (_req, _ctx, user) => {
  const jobs = await prisma.exportJob.findMany({
    where: tenantWhere(user, { createdById: user.id }),
    select: exportSelect,
    orderBy: { createdAt: "desc" },
    take: 50,
  });
  return json({ jobs });
});

export const POST = withAuth(async (req, _ctx, user) => {
  const { kind } = await parseBody(req, exportCreateSchema);

  const job = await prisma.exportJob.create({
    data: { orgId: user.orgId, createdById: user.id, kind },
    select: { id: true },
  });

  try {
    const csv = await buildExportCsv(user, kind);
    const fileKey = await saveFile(user.orgId, "exports", `${job.id}.csv`, Buffer.from(csv, "utf8"));
    const ready = await prisma.exportJob.update({
      where: { id: job.id },
      data: { status: "ready", fileKey },
      select: exportSelect,
    });
    await recordAudit(user, "export.created", job.id, { kind });
    return json({ job: ready }, { status: 201 });
  } catch (err) {
    await prisma.exportJob.update({ where: { id: job.id }, data: { status: "failed" } });
    throw err;
  }
});
