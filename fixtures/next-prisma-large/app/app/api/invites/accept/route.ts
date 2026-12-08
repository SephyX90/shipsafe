import { Prisma } from "@prisma/client";
import { z } from "zod";
import { withAuth } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { sha256 } from "@/lib/tokens";
import { roleSchema } from "@/lib/validation/common";

const acceptInviteSchema = z.object({
  token: z.string().min(20),
  role: roleSchema.optional(),
});

export const POST = withAuth(async (req, _ctx, user) => {
  const body = await parseBody(req, acceptInviteSchema);

  const invite = await prisma.invite.findUnique({
    where: { tokenHash: sha256(body.token) },
    select: { id: true, orgId: true, email: true, role: true, expiresAt: true, acceptedAt: true },
  });
  if (!invite) throw new HttpError(404, "Invitation not found");
  if (invite.acceptedAt) throw new HttpError(410, "This invitation has already been used");
  if (invite.expiresAt <= new Date()) throw new HttpError(410, "This invitation has expired");
  if (invite.email.toLowerCase() !== user.email.toLowerCase()) {
    throw new HttpError(403, "This invitation was sent to a different email address");
  }

  try {
    const membership = await prisma.$transaction(async (tx) => {
      const claimed = await tx.invite.updateMany({
        where: { id: invite.id, acceptedAt: null },
        data: { acceptedAt: new Date() },
      });
      if (claimed.count === 0) {
        throw new HttpError(410, "This invitation has already been used");
      }

      return tx.membership.create({
        data: {
          userId: user.id,
          orgId: invite.orgId,
          role: body.role ?? invite.role,
        },
        select: { id: true, orgId: true, role: true },
      });
    });

    await recordAudit({ id: user.id, orgId: invite.orgId }, "invite.accepted", invite.id, {
      role: membership.role,
    });

    return json({ membership }, { status: 201 });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      throw new HttpError(409, "You are already a member of this workspace");
    }
    throw err;
  }
});
