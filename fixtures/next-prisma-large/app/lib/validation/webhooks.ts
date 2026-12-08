import { z } from "zod";
import { WEBHOOK_EVENTS } from "@/lib/webhooks/deliver";

const eventsSchema = z.array(z.enum(WEBHOOK_EVENTS)).min(1).max(WEBHOOK_EVENTS.length);

export const webhookCreateSchema = z.object({
  url: z.string().trim().url().max(2000),
  events: eventsSchema,
});

export const webhookUpdateSchema = z
  .object({
    url: z.string().trim().url().max(2000).optional(),
    events: eventsSchema.optional(),
    active: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, { message: "Nothing to update" });

export const webhookPublicSelect = {
  id: true,
  url: true,
  events: true,
  active: true,
  createdAt: true,
} as const;
