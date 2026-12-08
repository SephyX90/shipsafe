export type PlanId = "starter" | "team" | "business";

export type Plan = {
  id: PlanId;
  name: string;
  pricePerSeat: number; // cents per seat per month
  features: string[];
};

export const PLANS: Record<PlanId, Plan> = {
  starter: {
    id: "starter",
    name: "Starter",
    pricePerSeat: 900,
    features: ["Shared inbox", "Email channel", "7-day reporting"],
  },
  team: {
    id: "team",
    name: "Team",
    pricePerSeat: 1900,
    features: ["Everything in Starter", "Projects", "Attachments", "90-day reporting"],
  },
  business: {
    id: "business",
    name: "Business",
    pricePerSeat: 3900,
    features: ["Everything in Team", "Public API", "CSV export", "Priority support"],
  },
};

export function getPlan(id: string): Plan | null {
  return Object.prototype.hasOwnProperty.call(PLANS, id) ? PLANS[id as PlanId] : null;
}
