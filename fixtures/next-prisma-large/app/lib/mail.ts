export type MailMessage = {
  to: string;
  subject: string;
  text: string;
};

const PROVIDER_URL = "https://api.postmarkapp.com/email";

export async function sendMail(message: MailMessage): Promise<void> {
  const apiKey = process.env.MAIL_API_KEY;
  const from = process.env.MAIL_FROM ?? "Cadence <no-reply@cadence.app>";

  if (!apiKey) {
    console.info(`[mail] MAIL_API_KEY is not set; not sending "${message.subject}"`);
    return;
  }

  const res = await fetch(PROVIDER_URL, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Postmark-Server-Token": apiKey,
    },
    body: JSON.stringify({
      From: from,
      To: message.to,
      Subject: message.subject,
      TextBody: message.text,
      MessageStream: "outbound",
    }),
  });

  if (!res.ok) {
    throw new Error(`Mail provider responded with ${res.status}`);
  }
}
