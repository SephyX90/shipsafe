import { NextResponse } from "next/server";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

export async function POST(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await req.formData();
  const file = form.get("file");
  const ticketId = form.get("ticketId");

  if (!(file instanceof File) || typeof ticketId !== "string") {
    return NextResponse.json({ error: "file and ticketId are required" }, { status: 400 });
  }

  const ticket = await prisma.ticket.findFirst({ where: { id: ticketId, orgId: user.orgId }, select: { id: true } });
  if (!ticket) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const dir = path.join(process.cwd(), "public", "uploads", user.orgId);
  await mkdir(dir, { recursive: true });
  await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));

  const attachment = await prisma.attachment.create({
    data: {
      filename: file.name,
      path: `/uploads/${user.orgId}/${file.name}`,
      size: file.size,
      contentType: file.type || "application/octet-stream",
      orgId: user.orgId,
      ticketId: ticket.id,
    },
  });

  return NextResponse.json({ attachment }, { status: 201 });
}
