import { NextResponse } from "next/server";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { getCurrentUser } from "@/lib/session";

const AVATAR_ROOT = path.join(process.cwd(), "storage", "avatars");

const CONTENT_TYPES: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
};

type Params = { params: { name: string } };

export async function GET(_req: Request, { params }: Params) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const orgDir = path.resolve(AVATAR_ROOT, user.orgId);
  const name = path.basename(params.name);
  const fullPath = path.resolve(orgDir, name);

  const contentType = CONTENT_TYPES[path.extname(name).toLowerCase()];
  if (!contentType || !fullPath.startsWith(orgDir + path.sep)) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  try {
    const data = await readFile(fullPath);
    return new Response(data, {
      headers: { "Content-Type": contentType, "Cache-Control": "private, max-age=86400" },
    });
  } catch {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
}
