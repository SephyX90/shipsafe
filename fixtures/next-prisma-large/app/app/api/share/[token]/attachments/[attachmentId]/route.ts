import { findActiveShareLink } from "@/lib/db/tasks";
import { errorResponse, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { readStoredFile } from "@/lib/storage";

type Params = { params: { token: string; attachmentId: string } };

export async function GET(_req: Request, { params }: Params) {
  try {
    const share = await findActiveShareLink(params.token);
    if (!share) return json({ error: "This link is invalid or has expired" }, { status: 404 });

    const project = await prisma.project.findFirst({
      where: { id: share.projectId, orgId: share.orgId, archivedAt: null },
      select: { id: true },
    });
    if (!project) return json({ error: "This link is invalid or has expired" }, { status: 404 });

    const attachment = await prisma.attachment.findUnique({
      where: { id: params.attachmentId },
    });
    if (!attachment) return json({ error: "Not found" }, { status: 404 });

    const file = await readStoredFile(attachment.orgId, attachment.storageKey);
    const filename = attachment.filename.replace(/["\\\r\n]/g, "_");

    return new Response(file, {
      headers: {
        "Content-Type": attachment.contentType,
        "Content-Length": String(file.length),
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      },
    });
  } catch (err) {
    return errorResponse(err);
  }
}
