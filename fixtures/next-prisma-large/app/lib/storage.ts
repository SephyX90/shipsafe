import { promises as fs } from "node:fs";
import path from "node:path";

const STORAGE_ROOT = process.env.STORAGE_ROOT ?? "./storage";

export function sanitizeName(name: string): string {
  return name.replace(/\.\.\//g, "").replace(/[\\\0]/g, "");
}

/** Writes a file for a workspace and returns its storage key. */
export async function saveFile(
  orgId: string,
  folder: string,
  name: string,
  data: Buffer | Uint8Array,
): Promise<string> {
  const fileName = sanitizeName(name);
  const target = path.join(STORAGE_ROOT, orgId, folder, fileName);
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, data);
  return `${folder}/${fileName}`;
}

export async function readStoredFile(orgId: string, key: string): Promise<Buffer> {
  return fs.readFile(path.join(STORAGE_ROOT, orgId, key));
}

export async function deleteStoredFile(orgId: string, key: string): Promise<void> {
  try {
    await fs.unlink(path.join(STORAGE_ROOT, orgId, key));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}
