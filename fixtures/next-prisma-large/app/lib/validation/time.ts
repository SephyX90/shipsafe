import { z } from "zod";
import { dateStringSchema, idSchema, paginationSchema } from "./common";

export const timeEntryCreateSchema = z.object({
  projectId: idSchema,
  minutes: z.number().int().min(1).max(24 * 60),
  note: z.string().trim().max(500).optional(),
  date: dateStringSchema,
});

export const timeEntryUpdateSchema = z
  .object({
    projectId: idSchema.optional(),
    minutes: z.number().int().min(1).max(24 * 60).optional(),
    note: z.string().trim().max(500).nullable().optional(),
    date: dateStringSchema.optional(),
  })
  .refine((value) => Object.keys(value).length > 0, { message: "Nothing to update" });

export const timeEntryListSchema = paginationSchema.extend({
  projectId: idSchema.optional(),
  from: dateStringSchema.optional(),
  to: dateStringSchema.optional(),
  mine: z.enum(["true", "false"]).optional(),
});

export const timeEntrySelect = {
  id: true,
  projectId: true,
  userId: true,
  minutes: true,
  note: true,
  date: true,
  createdAt: true,
  project: { select: { id: true, name: true } },
  user: { select: { id: true, name: true } },
} as const;
