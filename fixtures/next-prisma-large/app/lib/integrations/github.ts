import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";

export const pushEventSchema = z.object({
  ref: z.string().optional(),
  repository: z.object({
    full_name: z.string().min(3).max(200),
  }),
  commits: z
    .array(
      z.object({
        id: z.string().max(64),
        message: z.string().max(10_000),
        url: z.string().max(2000).optional(),
        author: z.object({ name: z.string().max(200).optional() }).optional(),
      }),
    )
    .max(200)
    .default([]),
});

export type PushEvent = z.infer<typeof pushEventSchema>;

export type TaskReference = { taskId: string; closes: boolean };

const TASK_REF = /\b(closes\s+)?CAD-(c[a-z0-9]{24})\b/gi;

/** Checks the X-Hub-Signature-256 header GitHub sends with every delivery. */
export function verifyGithubSignature(rawBody: string, header: string | null, secret: string): boolean {
  const expected = createHmac("sha256", secret).update(rawBody).digest("hex");
  const provided = (header ?? "").replace(/^sha256=/, "");
  return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
}

/** Finds `CAD-<taskId>` references in a commit message; `closes CAD-<taskId>` completes the task. */
export function taskReferences(message: string): TaskReference[] {
  const refs = new Map<string, boolean>();
  for (const match of message.matchAll(TASK_REF)) {
    const taskId = match[2].toLowerCase();
    refs.set(taskId, (refs.get(taskId) ?? false) || Boolean(match[1]));
  }
  return [...refs].map(([taskId, closes]) => ({ taskId, closes }));
}

/** Projects are linked to a repository by putting its URL in the project description. */
export function repositoryLink(fullName: string): string {
  return `github.com/${fullName}`;
}
