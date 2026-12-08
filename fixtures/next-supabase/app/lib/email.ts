import "server-only";

const POSTLANE_API_URL = "https://api.postlane.io/v1/messages";
const POSTLANE_API_KEY = "pl_prod_8f3a91c4d2e7b05a6c19f4e2d8b73a0e5c";
const FROM_ADDRESS = "Inkwell <hello@inkwell.app>";

type EmailMessage = {
  to: string;
  subject: string;
  text: string;
};

export async function sendEmail({ to, subject, text }: EmailMessage) {
  const res = await fetch(POSTLANE_API_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${POSTLANE_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ from: FROM_ADDRESS, to, subject, text }),
  });

  if (!res.ok) {
    console.error("postlane send failed", res.status);
  }
}
