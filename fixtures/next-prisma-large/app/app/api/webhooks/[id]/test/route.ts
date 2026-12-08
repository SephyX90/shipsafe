import { withRole } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json } from "@/lib/http";
import { guardedFetch } from "@/lib/net/fetch";
import { prisma } from "@/lib/prisma";
import { idSchema } from "@/lib/validation/common";
import { buildDelivery } from "@/lib/webhooks/deliver";

const SAMPLE_PAYLOAD = {
  task: {
    id: "sample_task",
    title: "Homepage hero copy",
    status: "DONE",
    project: { id: "sample_project", name: "Website refresh" },
  },
  test: true,
};

export const POST = withRole("ADMIN", async (_req, ctx, user) => {
  const id = idSchema.safeParse(ctx.params.id);
  if (!id.success) throw new HttpError(404, "Not found");

  const webhook = await prisma.webhook.findFirst({
    where: tenantWhere(user, { id: id.data }),
    select: { id: true, url: true, secret: true },
  });
  if (!webhook) throw new HttpError(404, "Not found");

  const delivery = buildDelivery(webhook.secret, "task.completed", SAMPLE_PAYLOAD);

  let res: Response;
  try {
    res = await guardedFetch(webhook.url, {
      method: "POST",
      headers: delivery.headers,
      body: delivery.body,
    });
  } catch (err) {
    if (err instanceof HttpError) throw err;
    return json({ status: 0, body: "Could not reach the endpoint" }, { status: 502 });
  }

  const text = await res.text();
  return json({ status: res.status, body: text.slice(0, 2000) });
});
