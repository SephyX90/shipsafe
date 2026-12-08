import Link from "next/link";
import { redirect } from "next/navigation";
import { LoginForm } from "@/components/auth/LoginForm";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";

type LoginPageProps = {
  searchParams: { next?: string; callbackUrl?: string };
};

export default async function LoginPage({ searchParams }: LoginPageProps) {
  const user = await getSessionUser();
  if (user) redirect("/dashboard");

  const next = searchParams.next ?? searchParams.callbackUrl;

  return (
    <Card title="Sign in to Cadence">
      <LoginForm next={next} />
      <p>
        New to Cadence? <Link href="/signup">Create an account</Link>
      </p>
    </Card>
  );
}
