import { HttpError } from "@/lib/http";

const PRIVATE_IPV4 = [
  /^10\./,
  /^127\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
];

/** Parses an outbound URL and rejects anything pointing at our own network. */
export function assertPublicUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new HttpError(400, "Invalid URL");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new HttpError(400, "URL must use http or https");
  }

  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new HttpError(400, "URL host is not allowed");
  }
  if (PRIVATE_IPV4.some((pattern) => pattern.test(host))) {
    throw new HttpError(400, "URL host is not allowed");
  }

  return url;
}
