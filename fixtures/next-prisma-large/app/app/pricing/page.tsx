import Link from "next/link";
import { Card } from "@/components/ui/Card";
import { PLANS } from "@/lib/plans";

export const metadata = { title: "Pricing - Cadence" };

function formatPrice(cents: number): string {
  return cents === 0 ? "Free" : `$${(cents / 100).toFixed(0)}`;
}

export default function PricingPage() {
  return (
    <section className="pricing">
      <h1>Pricing</h1>
      <p>Simple plans for agencies of every size. Paid plans are billed monthly per member.</p>
      <div className="grid">
        {Object.values(PLANS).map((plan) => (
          <Card key={plan.id} title={plan.name}>
            <p className="price">
              {formatPrice(plan.monthlyPriceCents)}
              {plan.monthlyPriceCents > 0 && <span className="muted"> / member / month</span>}
            </p>
            <ul>
              <li>{plan.seatLimit ? `Up to ${plan.seatLimit} members` : "Unlimited members"}</li>
              <li>{plan.projectLimit ? `${plan.projectLimit} active projects` : "Unlimited projects"}</li>
              <li>Time tracking and invoices</li>
            </ul>
            <Link href="/signup" className="btn btn-primary">
              {plan.monthlyPriceCents === 0 ? "Start free" : `Try ${plan.name}`}
            </Link>
          </Card>
        ))}
      </div>
    </section>
  );
}
