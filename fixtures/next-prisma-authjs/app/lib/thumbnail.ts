import { exec } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";

const run = promisify(exec);

export const THUMB_DIR = path.join(process.cwd(), "public", "thumbs");

export async function createThumbnail(orgId: string, filename: string, width: number) {
  const input = path.join(process.cwd(), "public", "uploads", orgId, filename);
  const output = path.join(THUMB_DIR, orgId, `${width}-${filename}.png`);

  await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);

  return `/thumbs/${orgId}/${width}-${encodeURIComponent(filename)}.png`;
}
