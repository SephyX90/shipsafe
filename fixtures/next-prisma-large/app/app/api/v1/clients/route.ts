import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { v1ListQuerySchema } from "@/lib/validation/v1";

export const GET = withApiToken("read", async (req, _ctx, caller) => {
  const page = parseQuery(req, v1ListQuerySchema);

  const clients = await prisma.client.findMany({
    where: tenantWhere(caller, {}),
    select: { id: true, name: true, email: true, createdAt: true },
    orderBy: { name: "asc" },
    ...toSkipTake(page),
  });

  return json({ data: clients, page: page.page, perPage: page.perPage });
});
