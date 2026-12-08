import { z } from "zod";
import { API_SCOPES } from "@/lib/auth/api-token";
import { emailSchema } from "./common";

export const passwordSchema = z.string().min(10, "Use at least 10 characters").max(200);

export const registerSchema = z.object({
  name: z.string().trim().min(1).max(80),
  email: emailSchema,
  password: passwordSchema,
  workspaceName: z.string().trim().min(1).max(80),
});

export const forgotPasswordSchema = z.object({
  email: emailSchema,
});

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: passwordSchema,
});

export const profileSchema = z
  .object({
    name: z.string().trim().min(1).max(80).optional(),
    avatarKey: z.string().max(200).nullable().optional(),
  })
  .passthrough();

export const createTokenSchema = z.object({
  name: z.string().trim().min(1).max(60),
  scopes: z.array(z.enum(API_SCOPES)).min(1),
  workspace: z.boolean().optional(),
});

export type RegisterInput = z.infer<typeof registerSchema>;
export type CreateTokenInput = z.infer<typeof createTokenSchema>;
