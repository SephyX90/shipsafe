import { NextResponse } from "next/server";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { getCurrentUser } from "@/lib/session";

export async function GET(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const file = new URL(req.url).searchParams.get("file");
  if (!file) return NextResponse.json({ error: "file is required" }, { status: 400 });

  const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);

  try {
    const data = await readFile(fullPath);
    return new Response(data, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": "attachment",
      },
    });
  } catch {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
}
