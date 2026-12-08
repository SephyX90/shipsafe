import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Nav } from "@/components/Nav";
import { getSessionUser } from "@/lib/auth/session";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cadence",
  description: "Projects, time and invoices for client work.",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  const user = await getSessionUser();

  return (
    <html lang="en">
      <body>
        <Nav signedIn={Boolean(user)} isStaff={user?.isStaff ?? false} />
        <main className="container">{children}</main>
      </body>
    </html>
  );
}
