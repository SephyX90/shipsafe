import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { randomToken } from "@/lib/tokens";

const run = promisify(execFile);

const RENDER_TIMEOUT_MS = 20_000;

/** Converts an HTML document to PDF with wkhtmltopdf. */
export async function renderInvoicePdf(html: string): Promise<Buffer> {
  const base = path.join(os.tmpdir(), `cadence-invoice-${randomToken(8)}`);
  const inputPath = `${base}.html`;
  const outputPath = `${base}.pdf`;

  await fs.writeFile(inputPath, html, "utf8");
  try {
    await run("wkhtmltopdf", ["--quiet", inputPath, outputPath], { timeout: RENDER_TIMEOUT_MS });
    return await fs.readFile(outputPath);
  } finally {
    await Promise.all([fs.rm(inputPath, { force: true }), fs.rm(outputPath, { force: true })]);
  }
}
