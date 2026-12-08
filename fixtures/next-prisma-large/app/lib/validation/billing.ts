import { z } from "zod";
import { isPlanId } from "@/lib/plans";

export const checkoutSchema = z.object({
  plan: z.string().refine(isPlanId, "Unknown plan"),
});

export const checkoutSuccessQuerySchema = z.object({
  session_id: z.string().min(1).max(255),
  plan: z.string().max(32).optional(),
});

export const planOverrideSchema = z.object({
  plan: z.string().refine(isPlanId, "Unknown plan"),
  reason: z.string().trim().min(3).max(500),
});
