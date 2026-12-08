import { z } from "zod";
import { withStaff } from "@/lib/auth/guards";
import { json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";

const createSchema = z.object({
  title: z.string().trim().min(1).max(200),
  bodyHtml: z.string().min(1).max(20_000),
  publish: z.boolean().default(false),
});

export const GET = withStaff(async () => {
  const announcements = await prisma.announcement.findMany({
    select: { id: true, title: true, bodyHtml: true, publishedAt: true },
    orderBy: [{ publishedAt: { sort: "desc", nulls: "first" } }],
    take: 100,
  });

  return json({ announcements });
});

export const POST = withStaff(async (req) => {
  const body = await parseBody(req, createSchema);

  const announcement = await prisma.announcement.create({
    data: {
      title: body.title,
      bodyHtml: body.bodyHtml,
      publishedAt: body.publish ? new Date() : null,
    },
    select: { id: true, title: true, bodyHtml: true, publishedAt: true },
  });

  return json({ announcement }, { status: 201 });
});
