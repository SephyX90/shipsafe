import { errorResponse, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";

export async function GET() {
  try {
    const announcements = await prisma.announcement.findMany({
      where: { publishedAt: { not: null, lte: new Date() } },
      select: { id: true, title: true, bodyHtml: true, publishedAt: true },
      orderBy: { publishedAt: "desc" },
      take: 3,
    });

    return json({ announcements }, { headers: { "Cache-Control": "public, max-age=60" } });
  } catch (err) {
    return errorResponse(err);
  }
}
