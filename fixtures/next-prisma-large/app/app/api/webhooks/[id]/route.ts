import { recordAudit } from "@/lib/audit";
import { withRole } from "@/lib/auth/guards";
import type { SessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { assertPublicUrl } from "@/lib/net/guard";
import { prisma } from "@/lib/prisma";
import { idSchema } from "@/lib/validation/common";
import { webhookPublicSelect, webhookUpdateSchema } from "@/lib/validation/webhooks";

async function loadWebhook(user: SessionUser, rawId: string | undefined) {
  const id = idSchema.safeParse(rawId);
  if (!id.success) throw new HttpError(404, "Not found");

  const webhook = await prisma.webhook.findFirst({
    where: tenantWhere(user, { id: id.data }),
    select: { id: true },
  });
  if (!webhook) throw new HttpError(404, "Not found");
  return webhook;
}

export const PATCH = withRole("ADMIN", async (req, ctx, user) => {
  const webhook = await loadWebhook(user, ctx.params.id);
  const input = await parseBody(req, webhookUpdateSchema);

  const updated = await prisma.webhook.update({
    where: { id: webhook.id },
    data: {
      ...(input.url !== undefined ? { url: assertPublicUrl(input.url).toString() } : {}),
      ...(input.events !== undefined ? { events: input.events } : {}),
      ...(input.active !== undefined ? { active: input.active } : {}),
    },
    select: webhookPublicSelect,
  });

  await recordAudit(user, "webhook.updated", webhook.id);
  return json({ webhook: updated });
});

export const DELETE = withRole("ADMIN", async (_req, ctx, user) => {
  const webhook = await loadWebhook(user, ctx.params.id);
  await prisma.webhook.delete({ where: { id: webhook.id } });
  await recordAudit(user, "webhook.deleted", webhook.id);
  return new Response(null, { status: 204 });
});
