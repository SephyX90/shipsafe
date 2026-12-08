import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cadence-download-signing-v1";

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("hex");
}

export function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function signDownload(attachmentId: string, expiresAt: number): string {
  return createHmac("sha256", DOWNLOAD_KEY).update(`${attachmentId}:${expiresAt}`).digest("hex");
}

export function verifyDownload(attachmentId: string, expiresAt: number, signature: string): boolean {
  if (!Number.isInteger(expiresAt) || expiresAt * 1000 < Date.now()) return false;
  if (!/^[a-f0-9]{64}$/.test(signature)) return false;

  const expected = Buffer.from(signDownload(attachmentId, expiresAt), "hex");
  const given = Buffer.from(signature, "hex");
  return expected.length === given.length && timingSafeEqual(expected, given);
}

/** Relative download path for an attachment, valid for `ttlSeconds`. */
export function signedDownloadPath(attachmentId: string, ttlSeconds = 300): string {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
  const sig = signDownload(attachmentId, expiresAt);
  return `/api/attachments/${encodeURIComponent(attachmentId)}/download?expires=${expiresAt}&sig=${sig}`;
}
