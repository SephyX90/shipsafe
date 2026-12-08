import { z } from "zod";
import { emailSchema, paginationSchema } from "./common";

export const listClientsQuerySchema = paginationSchema.extend({
  q: z.string().trim().max(100).optional(),
});

export const createClientSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: emailSchema.nullable().optional(),
});

export const updateClientSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  email: emailSchema.nullable().optional(),
});

export type CreateClientInput = z.infer<typeof createClientSchema>;
