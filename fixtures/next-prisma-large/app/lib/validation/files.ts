import { z } from "zod";
import { idSchema } from "./common";

export const MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024;

export const ALLOWED_CONTENT_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "application/pdf",
  "text/plain",
  "text/csv",
  "application/zip",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
]);

export const uploadFieldsSchema = z.object({
  taskId: idSchema,
});

export const attachmentListQuerySchema = z
  .object({
    taskId: idSchema.optional(),
    projectId: idSchema.optional(),
  })
  .refine((value) => Boolean(value.taskId || value.projectId), {
    message: "Pass a taskId or a projectId",
  });

export const downloadQuerySchema = z.object({
  expires: z.coerce.number().int().positive(),
  sig: z.string().regex(/^[a-f0-9]{64}$/),
});

/** Builds a Content-Disposition header value that survives any characters in the original name. */
export function attachmentDisposition(filename: string): string {
  const fallback = filename.replace(/[^\w.\- ]+/g, "_").slice(0, 150) || "download";
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}
