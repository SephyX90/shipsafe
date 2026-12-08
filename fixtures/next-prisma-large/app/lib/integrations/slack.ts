import { timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { appUrl } from "@/lib/urls";

export const SLACK_STATE_COOKIE = "cadence_slack_state";

const AUTHORIZE_URL = "https://slack.com/oauth/v2/authorize";
const TOKEN_URL = "https://slack.com/api/oauth.v2.access";

export function slackConfigured(): boolean {
  return Boolean(process.env.SLACK_CLIENT_ID && process.env.SLACK_CLIENT_SECRET);
}

export function slackRedirectUri(): string {
  return appUrl("/api/integrations/slack/callback");
}

export function slackAuthorizeUrl(state: string): string {
  const url = new URL(AUTHORIZE_URL);
  url.searchParams.set("client_id", process.env.SLACK_CLIENT_ID ?? "");
  url.searchParams.set("scope", "incoming-webhook");
  url.searchParams.set("redirect_uri", slackRedirectUri());
  url.searchParams.set("state", state);
  return url.toString();
}

export function statesMatch(expected: string | undefined, provided: string): boolean {
  if (!expected) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(provided);
  return a.length === b.length && timingSafeEqual(a, b);
}

const accessResponseSchema = z.object({
  ok: z.boolean(),
  error: z.string().optional(),
  team: z.object({ id: z.string(), name: z.string() }).optional(),
  incoming_webhook: z
    .object({
      channel: z.string(),
      url: z.string().url(),
    })
    .optional(),
});

export type SlackInstall = {
  teamName: string;
  channel: string;
  webhookUrl: string;
};

/** Exchanges the OAuth code for an incoming-webhook URL. */
export async function exchangeSlackCode(code: string): Promise<SlackInstall> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: process.env.SLACK_CLIENT_ID ?? "",
      client_secret: process.env.SLACK_CLIENT_SECRET ?? "",
      code,
      redirect_uri: slackRedirectUri(),
    }),
    signal: AbortSignal.timeout(5000),
  });

  const data = accessResponseSchema.parse(await res.json());
  if (!data.ok || !data.incoming_webhook || !data.team) {
    throw new Error(`Slack install failed: ${data.error ?? "missing webhook"}`);
  }

  const webhookUrl = new URL(data.incoming_webhook.url);
  if (webhookUrl.protocol !== "https:" || webhookUrl.hostname !== "hooks.slack.com") {
    throw new Error("Slack returned an unexpected webhook URL");
  }

  return {
    teamName: data.team.name,
    channel: data.incoming_webhook.channel,
    webhookUrl: webhookUrl.toString(),
  };
}
