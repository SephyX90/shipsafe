import { TaskStatus } from "@prisma/client";
import { z } from "zod";
import { dateStringSchema, idSchema, paginationSchema } from "./common";

export const v1ProjectListQuerySchema = paginationSchema.extend({
  includeArchived: z.enum(["true", "false"]).optional(),
});

export const v1CreateProjectSchema = z.object({
  name: z.string().trim().min(1).max(120),
  description: z.string().max(5000).optional(),
  clientId: idSchema.optional(),
});

export const v1UpdateProjectSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  description: z.string().max(5000).nullable().optional(),
  archived: z.boolean().optional(),
});

export const v1TaskListQuerySchema = paginationSchema.extend({
  status: z.nativeEnum(TaskStatus).optional(),
});

export const v1CreateTaskSchema = z.object({
  title: z.string().trim().min(1).max(200),
  description: z.string().max(10_000).optional(),
  status: z.nativeEnum(TaskStatus).optional(),
  assigneeId: idSchema.optional(),
  dueDate: dateStringSchema.optional(),
});

export const v1UpdateTaskSchema = z.object({
  title: z.string().trim().min(1).max(200).optional(),
  description: z.string().max(10_000).nullable().optional(),
  status: z.nativeEnum(TaskStatus).optional(),
  assigneeId: idSchema.nullable().optional(),
  dueDate: dateStringSchema.nullable().optional(),
});

export const v1TimeEntryListQuerySchema = paginationSchema.extend({
  projectId: idSchema.optional(),
  from: dateStringSchema.optional(),
  to: dateStringSchema.optional(),
});

export const v1CreateTimeEntrySchema = z.object({
  projectId: idSchema,
  minutes: z.number().int().min(1).max(24 * 60),
  note: z.string().max(1000).optional(),
  date: dateStringSchema,
});

export const v1ListQuerySchema = paginationSchema;
