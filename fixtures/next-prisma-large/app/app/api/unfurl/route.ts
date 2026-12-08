import { z } from "zod";
import { withAuth } from "@/lib/auth/guards";
import { HttpError, json, parseBody } from "@/lib/http";
import { rateLimit } from "@/lib/rate-limit";

const UNFURL_HOSTS = new Set([
  "github.com",
  "gist.github.com",
  "figma.com",
  "www.figma.com",
  "docs.google.com",
  "linear.app",
]);

const MAX_HTML_BYTES = 256 * 1024;

const unfurlSchema = z.object({
  url: z.string().trim().max(2000),
});

const ENTITIES: Record<string, string> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
};

function extractTitle(html: string): string | null {
  const match = html.match(/<title[^>]*>([^<]{1,300})<\/title>/i);
  if (!match) return null;
  return match[1].replace(/&(amp|lt|gt|quot|#39);/g, (entity) => ENTITIES[entity]).trim() || null;
}

async function readCapped(res: Response): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < MAX_HTML_BYTES) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
  }
  await reader.cancel().catch(() => undefined);
  return new TextDecoder().decode(Buffer.concat(chunks).subarray(0, MAX_HTML_BYTES));
}

export const POST = withAuth(async (req, _ctx, user) => {
  const limit = rateLimit(`unfurl:${user.id}`, 30, 60);
  if (!limit.ok) throw new HttpError(429, "Too many link previews, try again shortly");

  const { url: raw } = await parseBody(req, unfurlSchema);

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new HttpError(400, "Invalid URL");
  }
  if (url.protocol !== "https:" || url.port !== "" || url.username || url.password) {
    throw new HttpError(400, "Link previews need a plain https link");
  }
  if (!UNFURL_HOSTS.has(url.hostname)) {
    return json({ url: url.toString(), title: null });
  }

  let res: Response;
  try {
    res = await fetch(url, {
      redirect: "error",
      signal: AbortSignal.timeout(4000),
      headers: { Accept: "text/html", "User-Agent": "CadenceLinkPreview/1.0" },
    });
  } catch {
    return json({ url: url.toString(), title: null });
  }

  const type = res.headers.get("content-type") ?? "";
  if (!res.ok || !type.includes("text/html")) {
    return json({ url: url.toString(), title: null });
  }

  return json({ url: url.toString(), title: extractTitle(await readCapped(res)) });
});
