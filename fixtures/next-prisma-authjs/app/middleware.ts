export { default } from "next-auth/middleware";

export const config = {
  matcher: [
    "/dashboard/:path*",
    "/api/tickets/:path*",
    "/api/projects/:path*",
    "/api/reports/:path*",
    "/api/org/:path*",
    "/api/account",
    "/api/attachments/:path*",
    "/api/avatars/:path*",
    "/api/billing/checkout",
    "/api/invites",
  ],
};
