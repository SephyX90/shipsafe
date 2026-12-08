import { z } from "zod";
import { HttpError } from "@/lib/http";
import { dateStringSchema } from "./common";

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_RANGE_DAYS = 366;

export const reportRangeSchema = z.object({
  from: dateStringSchema,
  to: dateStringSchema,
});

export const timeReportQuerySchema = reportRangeSchema.extend({
  groupBy: z.enum(["project", "user"]).default("project"),
  sort: z.string().default("minutes"),
  dir: z.enum(["asc", "desc"]).default("desc"),
});

export const projectReportQuerySchema = z.object({
  sort: z.string().default("name"),
  dir: z.enum(["asc", "desc"]).default("asc"),
  includeArchived: z.enum(["true", "false"]).default("false"),
});

export const utilizationQuerySchema = reportRangeSchema;

/** The report end date is inclusive in the UI; queries use an exclusive upper bound. */
export function exclusiveEnd(to: Date): Date {
  return new Date(to.getTime() + DAY_MS);
}

export function assertReportRange(from: Date, to: Date): void {
  if (to < from) throw new HttpError(400, "The end date must be on or after the start date");
  if (to.getTime() - from.getTime() > MAX_RANGE_DAYS * DAY_MS) {
    throw new HttpError(400, "Reports can cover at most one year");
  }
}
