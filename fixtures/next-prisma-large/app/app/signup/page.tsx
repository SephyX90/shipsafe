import Link from "next/link";
import { redirect } from "next/navigation";
import { SignupForm } from "@/components/auth/SignupForm";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";

export default async function SignupPage() {
  const user = await getSessionUser();
  if (user) redirect("/dashboard");

  return (
    <Card title="Start using Cadence">
      <p>Free for up to three people. No card needed.</p>
      <SignupForm />
      <p>
        Already have an account? <Link href="/login">Sign in</Link>
      </p>
    </Card>
  );
}
