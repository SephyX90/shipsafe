import { recordActivity } from "@/lib/activity";
import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { v1CreateTimeEntrySchema, v1TimeEntryListQuerySchema } from "@/lib/validation/v1";

const entrySelect = {
  id: true,
  projectId: true,
  minutes: true,
  note: true,
  date: true,
  createdAt: true,
  user: { select: { id: true, name: true } },
} as const;

export const GET = withApiToken("read", async (req, _ctx, caller) => {
  const { projectId, from, to, ...page } = parseQuery(req, v1TimeEntryListQuerySchema);

  const entries = await prisma.timeEntry.findMany({
    where: tenantWhere(caller, {
      ...(projectId ? { projectId } : {}),
      ...(from || to ? { date: { ...(from ? { gte: from } : {}), ...(to ? { lte: to } : {}) } } : {}),
    }),
    select: entrySelect,
    orderBy: [{ date: "desc" }, { createdAt: "desc" }],
    ...toSkipTake(page),
  });

  return json({ data: entries, page: page.page, perPage: page.perPage });
});

export const POST = withApiToken("write", async (req, _ctx, caller) => {
  if (!caller.orgId) {
    throw new HttpError(400, "This token is not tied to a workspace");
  }
  const body = await parseBody(req, v1CreateTimeEntrySchema);

  const project = await prisma.project.findFirst({
    where: tenantWhere(caller, { id: body.projectId }),
    select: { id: true },
  });
  if (!project) throw new HttpError(404, "Project not found");

  const entry = await prisma.timeEntry.create({
    data: {
      orgId: caller.orgId,
      projectId: project.id,
      userId: caller.userId,
      minutes: body.minutes,
      note: body.note ?? null,
      date: body.date,
    },
    select: entrySelect,
  });

  await recordActivity({
    orgId: caller.orgId,
    actorId: caller.userId,
    kind: "time.logged",
    projectId: project.id,
    data: { minutes: entry.minutes, via: "api" },
  });

  return json({ data: entry }, { status: 201 });
});
