import { NextResponse } from "next/server";
import { withRole } from "@/lib/auth/guards";
import { json } from "@/lib/http";
import { SLACK_STATE_COOKIE, slackAuthorizeUrl, slackConfigured } from "@/lib/integrations/slack";
import { randomToken } from "@/lib/tokens";

export const GET = withRole("ADMIN", async () => {
  if (!slackConfigured()) {
    return json({ error: "Slack is not configured" }, { status: 503 });
  }

  const state = randomToken(24);
  const res = NextResponse.redirect(slackAuthorizeUrl(state));
  res.cookies.set(SLACK_STATE_COOKIE, state, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/api/integrations/slack",
    maxAge: 10 * 60,
  });
  return res;
});
