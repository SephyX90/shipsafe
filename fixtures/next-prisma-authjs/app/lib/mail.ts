type Mail = {
  to: string;
  subject: string;
  text: string;
};

export async function sendMail({ to, subject, text }: Mail) {
  const res = await fetch(process.env.MAIL_API_URL as string, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.MAIL_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ from: process.env.MAIL_FROM, to, subject, text }),
  });

  if (!res.ok) {
    console.error("mail send failed", res.status);
  }
}

export function appUrl(pathname: string) {
  return new URL(pathname, process.env.APP_URL).toString();
}
