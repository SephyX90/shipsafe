import { recordActivity } from "@/lib/activity";
import { withAuth } from "@/lib/auth/guards";
import { findTaskForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { saveFile } from "@/lib/storage";
import { signedDownloadPath } from "@/lib/tokens";
import {
  ALLOWED_CONTENT_TYPES,
  MAX_ATTACHMENT_BYTES,
  attachmentListQuerySchema,
  uploadFieldsSchema,
} from "@/lib/validation/files";

const attachmentSelect = {
  id: true,
  taskId: true,
  filename: true,
  size: true,
  contentType: true,
  createdAt: true,
  uploadedBy: { select: { id: true, name: true } },
} as const;

export const GET = withAuth(async (req, _ctx, user) => {
  const query = parseQuery(req, attachmentListQuerySchema);

  const attachments = await prisma.attachment.findMany({
    where: tenantWhere(user, {
      ...(query.taskId ? { taskId: query.taskId } : {}),
      ...(query.projectId ? { task: { projectId: query.projectId } } : {}),
    }),
    select: attachmentSelect,
    orderBy: { createdAt: "desc" },
    take: 200,
  });

  return json({
    attachments: attachments.map((a) => ({ ...a, downloadPath: signedDownloadPath(a.id) })),
  });
});

export const POST = withAuth(async (req, _ctx, user) => {
  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    throw new HttpError(400, "Expected a multipart form");
  }

  const fields = uploadFieldsSchema.safeParse({ taskId: form.get("taskId") });
  if (!fields.success) {
    throw new HttpError(400, "Invalid request body", fields.error.flatten());
  }

  const file = form.get("file");
  if (!(file instanceof File) || file.size === 0) {
    throw new HttpError(400, "Attach a file");
  }
  if (file.size > MAX_ATTACHMENT_BYTES) {
    throw new HttpError(413, "Files can be up to 20 MB");
  }
  if (!ALLOWED_CONTENT_TYPES.has(file.type)) {
    throw new HttpError(415, "This file type is not supported");
  }

  const task = await findTaskForUser(user, fields.data.taskId);
  if (!task) throw new HttpError(404, "Task not found");

  const attachmentFolder = `tasks/${task.id}`;
  const bytes = Buffer.from(await file.arrayBuffer());
  const storageKey = await saveFile(user.orgId, attachmentFolder, file.name, bytes);

  const attachment = await prisma.attachment.create({
    data: {
      orgId: user.orgId,
      taskId: task.id,
      uploadedById: user.id,
      filename: file.name.slice(0, 255),
      storageKey,
      size: file.size,
      contentType: file.type,
    },
    select: attachmentSelect,
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "attachment.added",
    projectId: task.projectId,
    data: { taskId: task.id, attachmentId: attachment.id, filename: attachment.filename },
  });

  return json(
    { attachment: { ...attachment, downloadPath: signedDownloadPath(attachment.id) } },
    { status: 201 },
  );
});
