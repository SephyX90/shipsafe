import { z } from "zod";
import { dateStringSchema, idSchema } from "./common";

export const TASK_STATUSES = ["BACKLOG", "OPEN", "IN_PROGRESS", "DONE"] as const;
export type TaskStatusValue = (typeof TASK_STATUSES)[number];

export const TASK_STATUS_LABELS: Record<TaskStatusValue, string> = {
  BACKLOG: "Backlog",
  OPEN: "Open",
  IN_PROGRESS: "In progress",
  DONE: "Done",
};

export const taskStatusSchema = z.enum(TASK_STATUSES);

const projectName = z.string().trim().min(1, "Name is required").max(120);
const projectDescription = z.string().trim().max(5000);

export const createProjectSchema = z.object({
  name: projectName,
  description: projectDescription.optional(),
  clientId: idSchema.optional(),
});

export const updateProjectSchema = z
  .object({
    name: projectName.optional(),
    description: projectDescription.nullable().optional(),
    clientId: idSchema.nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, { message: "Nothing to update" });

export const projectListQuerySchema = z.object({
  archived: z.enum(["0", "1"]).default("0"),
  page: z.coerce.number().int().min(1).default(1),
  perPage: z.coerce.number().int().min(1).max(100).default(25),
});

const taskTitle = z.string().trim().min(1, "Title is required").max(200);
const taskDescription = z.string().trim().max(10000);

export const createTaskSchema = z.object({
  title: taskTitle,
  description: taskDescription.nullable().optional(),
  status: taskStatusSchema.optional(),
  assigneeId: idSchema.nullable().optional(),
  dueDate: dateStringSchema.nullable().optional(),
});

export const updateTaskSchema = z
  .object({
    title: taskTitle.optional(),
    description: taskDescription.nullable().optional(),
    status: taskStatusSchema.optional(),
    assigneeId: idSchema.nullable().optional(),
    dueDate: dateStringSchema.nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, { message: "Nothing to update" });

export const taskListQuerySchema = z.object({
  status: taskStatusSchema.optional(),
  archived: z.enum(["0", "1"]).default("0"),
});

export const commentBodySchema = z.object({
  body: z.string().trim().min(1, "Comment is empty").max(5000),
});

const taskIdList = z.array(idSchema).min(1).max(100);

export const bulkArchiveSchema = z.object({
  taskIds: taskIdList,
});

export const bulkAssignSchema = z.object({
  taskIds: taskIdList,
  assigneeId: idSchema.nullable(),
});

export const createShareLinkSchema = z.object({
  expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
});

export const shareTokenSchema = z.string().regex(/^[a-f0-9]{64}$/);

export type CreateProjectInput = z.infer<typeof createProjectSchema>;
export type UpdateTaskInput = z.infer<typeof updateTaskSchema>;
