function baseUrl(): string {
  const base = process.env.APP_URL ?? process.env.NEXTAUTH_URL ?? "http://localhost:3000";
  return base.replace(/\/+$/, "");
}

/** Absolute URL for a path inside the app, for emails and webhooks. */
export function appUrl(path = "/"): string {
  return `${baseUrl()}${path.startsWith("/") ? path : `/${path}`}`;
}

/** Picks where to send the user after sign-in or a form post. */
export function safeRedirect(target: string | null | undefined, fallback = "/dashboard"): string {
  if (!target) return fallback;
  if (target.startsWith("/")) return target;
  return fallback;
}
