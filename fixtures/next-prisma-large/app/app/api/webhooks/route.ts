import { recordAudit } from "@/lib/audit";
import { withRole } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseBody } from "@/lib/http";
import { assertPublicUrl } from "@/lib/net/guard";
import { prisma } from "@/lib/prisma";
import { randomToken } from "@/lib/tokens";
import { webhookCreateSchema, webhookPublicSelect } from "@/lib/validation/webhooks";

export const GET = withRole("ADMIN", async (_req, _ctx, user) => {
  const webhooks = await prisma.webhook.findMany({
    where: tenantWhere(user, {}),
    select: webhookPublicSelect,
    orderBy: { createdAt: "desc" },
  });
  return json({ webhooks });
});

export const POST = withRole("ADMIN", async (req, _ctx, user) => {
  const input = await parseBody(req, webhookCreateSchema);
  const url = assertPublicUrl(input.url);

  const webhook = await prisma.webhook.create({
    data: {
      orgId: user.orgId,
      url: url.toString(),
      events: input.events,
      secret: randomToken(),
    },
    select: { ...webhookPublicSelect, secret: true },
  });

  await recordAudit(user, "webhook.created", webhook.id, { url: webhook.url });

  // The signing secret is only shown once, right after the endpoint is created.
  return json({ webhook }, { status: 201 });
});
