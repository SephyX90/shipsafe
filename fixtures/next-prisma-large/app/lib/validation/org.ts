import { z } from "zod";
import { emailSchema, idSchema, roleSchema } from "./common";

export const slugSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(40)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "Use lowercase letters, numbers and dashes");

export const updateOrgSchema = z
  .object({
    name: z.string().trim().min(1).max(80).optional(),
    slug: slugSchema.optional(),
  })
  .refine((value) => value.name !== undefined || value.slug !== undefined, {
    message: "Nothing to update",
  });

export const updateMemberRoleSchema = z.object({
  role: roleSchema,
});

export const createInviteSchema = z.object({
  email: emailSchema,
  role: roleSchema.default("MEMBER"),
});

export const transferOwnershipSchema = z.object({
  userId: idSchema,
});

export const switchOrgSchema = z.object({
  orgId: idSchema,
});
