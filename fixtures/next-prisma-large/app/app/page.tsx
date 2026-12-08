import Link from "next/link";
import { Card } from "@/components/ui/Card";
import { PLANS } from "@/lib/plans";

const FEATURES = [
  {
    title: "Projects and tasks",
    body: "Plan client work in projects, break it into tasks and keep every comment and file in one place.",
  },
  {
    title: "Time tracking",
    body: "Log hours against projects as you go and see where the week went.",
  },
  {
    title: "Invoices",
    body: "Turn tracked time into invoices for each client in a couple of clicks.",
  },
  {
    title: "Share with clients",
    body: "Send a read-only link so clients can follow progress without an account.",
  },
];

function formatPrice(cents: number): string {
  return cents === 0 ? "Free" : `$${(cents / 100).toFixed(0)}/mo`;
}

export default function HomePage() {
  return (
    <>
      <section className="hero">
        <h1>Client work, on schedule.</h1>
        <p>Cadence keeps your agency&apos;s projects, hours and invoices together, so nothing slips.</p>
        <Link href="/signup" className="btn btn-primary">
          Start free
        </Link>
      </section>

      <section className="grid">
        {FEATURES.map((feature) => (
          <Card key={feature.title} title={feature.title}>
            <p>{feature.body}</p>
          </Card>
        ))}
      </section>

      <section id="pricing" className="pricing">
        <h2>Pricing</h2>
        <div className="grid">
          {Object.values(PLANS).map((plan) => (
            <Card key={plan.id} title={plan.name}>
              <p className="price">{formatPrice(plan.monthlyPriceCents)}</p>
              <ul>
                <li>{plan.seatLimit ? `Up to ${plan.seatLimit} members` : "Unlimited members"}</li>
                <li>{plan.projectLimit ? `${plan.projectLimit} active projects` : "Unlimited projects"}</li>
              </ul>
            </Card>
          ))}
        </div>
      </section>
    </>
  );
}
