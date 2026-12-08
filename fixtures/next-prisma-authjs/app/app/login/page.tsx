import Link from "next/link";
import { LoginForm } from "@/components/LoginForm";

export default function LoginPage() {
  return (
    <main className="container" style={{ maxWidth: 420 }}>
      <h1>Sign in to Deskline</h1>
      <LoginForm />
      <p>
        <Link href="/forgot-password">Forgot your password?</Link>
      </p>
    </main>
  );
}
