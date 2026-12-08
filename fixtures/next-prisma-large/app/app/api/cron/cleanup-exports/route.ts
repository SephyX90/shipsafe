import { withCron } from "@/lib/auth/guards";
import { json } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { deleteStoredFile } from "@/lib/storage";

const RETENTION_DAYS = 7;

export const POST = withCron(async () => {
  const cutoff = new Date(Date.now() - RETENTION_DAYS * 24 * 60 * 60 * 1000);

  const jobs = await prisma.exportJob.findMany({
    where: { createdAt: { lt: cutoff } },
    select: { id: true, orgId: true, fileKey: true },
    take: 1000,
  });

  for (const job of jobs) {
    if (job.fileKey) await deleteStoredFile(job.orgId, job.fileKey);
  }

  const { count } = await prisma.exportJob.deleteMany({
    where: { id: { in: jobs.map((job) => job.id) } },
  });

  return json({ deleted: count });
});
