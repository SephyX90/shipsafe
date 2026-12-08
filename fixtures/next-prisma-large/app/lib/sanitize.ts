import DOMPurify from "isomorphic-dompurify";

/** Cleans rich HTML (announcements, imported descriptions) before it is rendered. */
export function sanitizeHtml(html: string): string {
  return DOMPurify.sanitize(html, { USE_PROFILES: { html: true } });
}
