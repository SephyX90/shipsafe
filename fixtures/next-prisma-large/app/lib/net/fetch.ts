import { assertPublicUrl } from "./guard";

const TIMEOUT_MS = 5000;

/** fetch() for URLs supplied by customers (webhooks, link previews, imports). */
export async function guardedFetch(raw: string, init: RequestInit = {}): Promise<Response> {
  return fetch(assertPublicUrl(raw), { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
}
