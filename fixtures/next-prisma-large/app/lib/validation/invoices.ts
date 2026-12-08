import { InvoiceStatus } from "@prisma/client";
import { z } from "zod";
import { dateStringSchema, idSchema, paginationSchema } from "./common";

export const currencySchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z]{3}$/, "Expected a three-letter currency code");

export const invoiceNumberSchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9-]{1,32}$/, "Use letters, numbers and dashes only");

export const listInvoicesQuerySchema = paginationSchema.extend({
  status: z.nativeEnum(InvoiceStatus).optional(),
  clientId: idSchema.optional(),
});

export const createInvoiceSchema = z.object({
  clientId: idSchema,
  number: invoiceNumberSchema.optional(),
  currency: currencySchema.default("usd"),
  dueAt: dateStringSchema.optional(),
});

export const updateInvoiceSchema = z.object({
  status: z.nativeEnum(InvoiceStatus).optional(),
  currency: currencySchema.optional(),
  issuedAt: dateStringSchema.nullable().optional(),
  dueAt: dateStringSchema.nullable().optional(),
});

export const invoiceLineSchema = z.object({
  description: z.string().trim().min(1).max(500),
  quantity: z.number().int().min(1).max(100_000),
  unitAmount: z.number().int().min(0).max(100_000_000),
});

export const deleteLineQuerySchema = z.object({
  lineId: idSchema,
});
