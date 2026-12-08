import { errorResponse, HttpError, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { readStoredFile } from "@/lib/storage";
import { verifyDownload } from "@/lib/tokens";
import { attachmentDisposition, downloadQuerySchema } from "@/lib/validation/files";

// Download links are produced by signedDownloadPath() and expire after a few
// minutes, so they can be opened from emails and <a download> links without a session.
export async function GET(req: Request, { params }: { params: { id: string } }) {
  try {
    const { expires, sig } = parseQuery(req, downloadQuerySchema);

    if (expires * 1000 < Date.now()) {
      throw new HttpError(410, "This download link has expired");
    }
    if (!verifyDownload(params.id, expires, sig)) {
      throw new HttpError(403, "Invalid download link");
    }

    const attachment = await prisma.attachment.findUnique({
      where: { id: params.id },
      select: { orgId: true, storageKey: true, filename: true, contentType: true, size: true },
    });
    if (!attachment) throw new HttpError(404, "Not found");

    const data = await readStoredFile(attachment.orgId, attachment.storageKey);

    return new Response(new Uint8Array(data), {
      headers: {
        "Content-Type": attachment.contentType,
        "Content-Length": String(data.length),
        "Content-Disposition": attachmentDisposition(attachment.filename),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      },
    });
  } catch (err) {
    return errorResponse(err);
  }
}
