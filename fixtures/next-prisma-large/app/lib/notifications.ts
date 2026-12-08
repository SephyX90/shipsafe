import { sendMail } from "@/lib/mail";
import { appUrl } from "@/lib/urls";

type Person = { email: string; name: string | null };

function greeting(person: Person): string {
  return person.name ? `Hi ${person.name},` : "Hi,";
}

export async function notifyTaskAssigned(
  task: { id: string; title: string; projectId: string },
  assignee: Person,
  actor: { name: string | null },
): Promise<void> {
  await sendMail({
    to: assignee.email,
    subject: `You were assigned: ${task.title}`,
    text: [
      greeting(assignee),
      "",
      `${actor.name ?? "A teammate"} assigned you "${task.title}".`,
      appUrl(`/projects/${task.projectId}?task=${task.id}`),
    ].join("\n"),
  });
}

export async function notifyInvite(
  email: string,
  orgName: string,
  inviterName: string | null,
  acceptUrl: string,
): Promise<void> {
  await sendMail({
    to: email,
    subject: `Join ${orgName} on Cadence`,
    text: [
      "Hi,",
      "",
      `${inviterName ?? "Someone"} invited you to the ${orgName} workspace on Cadence.`,
      `Accept the invitation: ${acceptUrl}`,
      "",
      "This link expires in 7 days.",
    ].join("\n"),
  });
}

export async function notifyPasswordReset(user: Person, resetUrl: string): Promise<void> {
  await sendMail({
    to: user.email,
    subject: "Reset your Cadence password",
    text: [
      greeting(user),
      "",
      `Use this link to choose a new password: ${resetUrl}`,
      "",
      "The link expires in one hour. If you did not ask for this, you can ignore this email.",
    ].join("\n"),
  });
}

export async function notifyExportReady(user: Person, downloadPath: string): Promise<void> {
  await sendMail({
    to: user.email,
    subject: "Your Cadence export is ready",
    text: [greeting(user), "", `Download it here: ${appUrl(downloadPath)}`].join("\n"),
  });
}
