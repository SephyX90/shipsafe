import { Role } from "@prisma/client";
import { z } from "zod";

export const idSchema = z.string().cuid();

export const emailSchema = z.string().trim().toLowerCase().email().max(254);

export const roleSchema = z.nativeEnum(Role);

export const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  perPage: z.coerce.number().int().min(1).max(100).default(25),
});

export type Pagination = z.infer<typeof paginationSchema>;

export function toSkipTake({ page, perPage }: Pagination): { skip: number; take: number } {
  return { skip: (page - 1) * perPage, take: perPage };
}

export const dateStringSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "Expected a date in YYYY-MM-DD format")
  .transform((value) => new Date(`${value}T00:00:00.000Z`));
