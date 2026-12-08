import Link from "next/link";
import { PLANS } from "@/lib/plans";

export default function HomePage() {
  return (
    <main className="container">
      <h1>Deskline</h1>
      <p>One inbox for every customer conversation. Assign, prioritise and resolve tickets as a team.</p>
      <p>
        <Link href="/login">Sign in</Link> · <Link href="/register">Create a workspace</Link>
      </p>

      <h2>Pricing</h2>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 16 }}>
        {Object.values(PLANS).map((plan) => (
          <section key={plan.id} style={{ border: "1px solid var(--line)", padding: 16, borderRadius: 8 }}>
            <h3>{plan.name}</h3>
            <p>
              <strong>${Math.round(plan.pricePerSeat / 100)}</strong> per seat / month
            </p>
            <ul>
              {plan.features.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </main>
  );
}
