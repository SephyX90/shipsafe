import { promises as fs } from "node:fs";
import path from "node:path";
import { withAuth } from "@/lib/auth/guards";
import { HttpError } from "@/lib/http";

const AVATAR_DIR = path.resolve(process.env.STORAGE_ROOT ?? "./storage", "avatars");

const IMAGE_TYPES: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
};

export const GET = withAuth(async (_req, ctx) => {
  const fileName = path.basename(ctx.params.name ?? "");
  const ext = path.extname(fileName).toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(IMAGE_TYPES, ext)) {
    throw new HttpError(404, "Not found");
  }

  const filePath = path.resolve(AVATAR_DIR, fileName);
  if (!filePath.startsWith(AVATAR_DIR + path.sep)) {
    throw new HttpError(404, "Not found");
  }

  let data: Buffer;
  try {
    data = await fs.readFile(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") throw new HttpError(404, "Not found");
    throw err;
  }

  return new Response(new Uint8Array(data), {
    headers: {
      "Content-Type": IMAGE_TYPES[ext],
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "private, max-age=3600",
    },
  });
});
