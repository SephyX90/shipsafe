import { json } from "@/lib/http";
import { PLANS } from "@/lib/plans";

export function GET(): Response {
  const plans = Object.values(PLANS).map((plan) => ({
    id: plan.id,
    name: plan.name,
    monthlyPriceCents: plan.monthlyPriceCents,
    seatLimit: plan.seatLimit,
    projectLimit: plan.projectLimit,
  }));

  return json(
    { plans },
    { headers: { "Cache-Control": "public, max-age=300, stale-while-revalidate=3600" } },
  );
}
