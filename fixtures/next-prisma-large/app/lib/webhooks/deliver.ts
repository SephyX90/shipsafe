import { createHmac, randomUUID } from "node:crypto";
import { guardedFetch } from "@/lib/net/fetch";
import { prisma } from "@/lib/prisma";

export const WEBHOOK_EVENTS = [
  "task.created",
  "task.updated",
  "task.completed",
  "invoice.sent",
  "invoice.paid",
  "time.logged",
] as const;

export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];

export type SignedDelivery = {
  body: string;
  headers: Record<string, string>;
};

/** Serializes an event and signs it with the endpoint's secret. */
export function buildDelivery(secret: string, event: string, payload: unknown): SignedDelivery {
  const timestamp = Math.floor(Date.now() / 1000);
  const body = JSON.stringify({ id: randomUUID(), event, createdAt: new Date().toISOString(), data: payload });
  const signature = createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");

  return {
    body,
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "Cadence-Webhooks/1.0",
      "X-Cadence-Event": event,
      "X-Cadence-Timestamp": String(timestamp),
      "X-Cadence-Signature": `t=${timestamp},v1=${signature}`,
    },
  };
}

/** Sends an event to every active webhook in the workspace that subscribes to it. */
export async function deliverEvent(orgId: string, event: WebhookEvent, payload: unknown): Promise<void> {
  const webhooks = await prisma.webhook.findMany({
    where: { orgId, active: true, events: { has: event } },
    select: { id: true, url: true, secret: true },
  });

  await Promise.all(
    webhooks.map(async (webhook) => {
      const delivery = buildDelivery(webhook.secret, event, payload);
      try {
        const res = await guardedFetch(webhook.url, {
          method: "POST",
          headers: delivery.headers,
          body: delivery.body,
        });
        if (!res.ok) {
          console.warn(`[webhooks] ${webhook.id} responded with ${res.status} for ${event}`);
        }
      } catch (err) {
        console.warn(`[webhooks] delivery to ${webhook.id} failed for ${event}`, err);
      }
    }),
  );
}
