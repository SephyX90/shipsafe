export const PLAN_IDS = ["free", "team", "business"] as const;
export type PlanId = (typeof PLAN_IDS)[number];

export type Plan = {
  id: PlanId;
  name: string;
  monthlyPriceCents: number;
  stripePriceId: string | null;
  seatLimit: number | null;
  projectLimit: number | null;
};

export const PLANS: Record<PlanId, Plan> = {
  free: {
    id: "free",
    name: "Free",
    monthlyPriceCents: 0,
    stripePriceId: null,
    seatLimit: 3,
    projectLimit: 3,
  },
  team: {
    id: "team",
    name: "Team",
    monthlyPriceCents: 4900,
    stripePriceId: process.env.STRIPE_PRICE_TEAM ?? null,
    seatLimit: 15,
    projectLimit: null,
  },
  business: {
    id: "business",
    name: "Business",
    monthlyPriceCents: 14900,
    stripePriceId: process.env.STRIPE_PRICE_BUSINESS ?? null,
    seatLimit: null,
    projectLimit: null,
  },
};

export function isPlanId(value: unknown): value is PlanId {
  return typeof value === "string" && (PLAN_IDS as readonly string[]).includes(value);
}

export function getPlan(id: string): Plan {
  return isPlanId(id) ? PLANS[id] : PLANS.free;
}

export function planForPriceId(priceId: string): Plan | null {
  return Object.values(PLANS).find((plan) => plan.stripePriceId === priceId) ?? null;
}

export function seatLimitFor(planId: string): number | null {
  return getPlan(planId).seatLimit;
}
