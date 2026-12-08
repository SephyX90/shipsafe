import Link from "next/link";

type NavProps = {
  signedIn: boolean;
  isStaff?: boolean;
};

export function Nav({ signedIn, isStaff = false }: NavProps) {
  return (
    <nav className="nav">
      <Link href="/" className="nav-brand">
        Cadence
      </Link>
      <div className="nav-links">
        {signedIn ? (
          <>
            <Link href="/dashboard">Dashboard</Link>
            <Link href="/projects">Projects</Link>
            <Link href="/billing">Billing</Link>
            <Link href="/settings">Settings</Link>
            {isStaff && <Link href="/admin">Admin</Link>}
            <Link href="/api/auth/signout">Sign out</Link>
          </>
        ) : (
          <>
            <Link href="/#pricing">Pricing</Link>
            <Link href="/login">Sign in</Link>
            <Link href="/signup" className="btn btn-primary">
              Start free
            </Link>
          </>
        )}
      </div>
    </nav>
  );
}
