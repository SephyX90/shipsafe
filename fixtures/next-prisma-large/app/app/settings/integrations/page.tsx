import { redirect } from "next/navigation";
import { WebhookForm } from "@/components/integrations/WebhookForm";
import { WebhookList } from "@/components/integrations/WebhookList";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { slackConfigured } from "@/lib/integrations/slack";
import { prisma } from "@/lib/prisma";
import { webhookPublicSelect } from "@/lib/validation/webhooks";
import { WEBHOOK_EVENTS } from "@/lib/webhooks/deliver";

export default async function IntegrationsPage({ searchParams }: { searchParams: { slack?: string } }) {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/settings/integrations");
  if (!roleAtLeast(user.role, "ADMIN")) {
    return (
      <Card title="Integrations">
        <p>Ask a workspace admin to manage integrations.</p>
      </Card>
    );
  }

  const webhooks = await prisma.webhook.findMany({
    where: tenantWhere(user, {}),
    select: webhookPublicSelect,
    orderBy: { createdAt: "desc" },
  });

  return (
    <>
      <h1>Integrations</h1>

      <Card title="Slack">
        {searchParams.slack === "connected" && <p className="notice">Slack is connected.</p>}
        {searchParams.slack === "error" && <p className="error">Slack could not be connected. Try again.</p>}
        {slackConfigured() ? (
          <a className="btn btn-secondary" href="/api/integrations/slack/install">
            Add to Slack
          </a>
        ) : (
          <p className="muted">Slack is not available on this installation.</p>
        )}
      </Card>

      <Card title="GitHub">
        <p>
          Point a GitHub webhook at <code>/api/hooks/github</code> and add the repository URL (for example{" "}
          <code>github.com/acme/site</code>) to a project&apos;s description. Commits that mention{" "}
          <code>CAD-&lt;task id&gt;</code> show up on the task, and <code>closes CAD-&lt;task id&gt;</code> marks it
          done.
        </p>
      </Card>

      <Card title="Webhooks">
        <WebhookList webhooks={webhooks.map((w) => ({ ...w, createdAt: w.createdAt.toISOString() }))} />
        <WebhookForm events={WEBHOOK_EVENTS} />
      </Card>
    </>
  );
}
