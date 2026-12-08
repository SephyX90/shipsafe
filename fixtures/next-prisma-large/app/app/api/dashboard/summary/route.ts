import { withAuth } from "@/lib/auth/guards";
import { cached } from "@/lib/cache";
import { computeSummary } from "@/lib/dashboard";
import { json } from "@/lib/http";

export const GET = withAuth(async (_req, _ctx, user) => {
  const summary = await cached("dashboard:summary", 60, () => computeSummary(user.orgId));
  return json(summary);
});
