import { withAuth } from "@/lib/auth/guards";
import { cached } from "@/lib/cache";
import { computeWorkload } from "@/lib/dashboard";
import { json } from "@/lib/http";

export const GET = withAuth(async (_req, _ctx, user) => {
  const rows = await cached(`workload:${user.orgId}`, 60, () => computeWorkload(user.orgId));
  return json({ rows });
});
