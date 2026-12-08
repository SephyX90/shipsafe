import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";
import { createThumbnail } from "@/lib/thumbnail";

type Params = { params: { id: string } };

export async function POST(req: Request, { params }: Params) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { width } = await req.json().catch(() => ({}));
  const size = Math.min(Math.max(Number.parseInt(String(width ?? 240), 10) || 240, 32), 1024);

  const attachment = await prisma.attachment.findFirst({
    where: { id: params.id, orgId: user.orgId },
  });
  if (!attachment) return NextResponse.json({ error: "Not found" }, { status: 404 });

  if (!attachment.contentType.startsWith("image/") && attachment.contentType !== "application/pdf") {
    return NextResponse.json({ error: "No preview for this file type" }, { status: 415 });
  }

  const url = await createThumbnail(user.orgId, attachment.filename, size);

  return NextResponse.json({ url });
}
