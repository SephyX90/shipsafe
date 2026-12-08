import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAudit } from "@/lib/audit";
import { withRole } from "@/lib/auth/guards";
import { parseQuery } from "@/lib/http";
import { SLACK_STATE_COOKIE, exchangeSlackCode, statesMatch } from "@/lib/integrations/slack";
import { prisma } from "@/lib/prisma";
import { randomToken } from "@/lib/tokens";
import { appUrl } from "@/lib/urls";
import { WEBHOOK_EVENTS } from "@/lib/webhooks/deliver";

const callbackQuerySchema = z.object({
  code: z.string().min(1).max(500).optional(),
  state: z.string().min(1).max(200),
  error: z.string().max(200).optional(),
  returnTo: z.string().max(500).optional(),
});

const FALLBACK = "/settings/integrations";

export const GET = withRole("ADMIN", async (req, _ctx, user) => {
  const query = parseQuery(req, callbackQuerySchema);
  const appOrigin = new URL(appUrl("/")).origin;

  const finish = (status: "connected" | "error") => {
    let dest = new URL(query.returnTo ?? FALLBACK, appOrigin);
    if (dest.origin !== appOrigin) dest = new URL(FALLBACK, appOrigin);
    dest.searchParams.set("slack", status);
    const res = NextResponse.redirect(dest);
    res.cookies.delete({ name: SLACK_STATE_COOKIE, path: "/api/integrations/slack" });
    return res;
  };

  const expectedState = cookies().get(SLACK_STATE_COOKIE)?.value;
  if (!statesMatch(expectedState, query.state) || query.error || !query.code) {
    return finish("error");
  }

  try {
    const install = await exchangeSlackCode(query.code);
    const webhook = await prisma.webhook.create({
      data: {
        orgId: user.orgId,
        url: install.webhookUrl,
        events: [...WEBHOOK_EVENTS],
        secret: randomToken(),
      },
      select: { id: true },
    });
    await recordAudit(user, "integration.slack.connected", webhook.id, {
      team: install.teamName,
      channel: install.channel,
    });
  } catch (err) {
    console.error(err);
    return finish("error");
  }

  return finish("connected");
});
