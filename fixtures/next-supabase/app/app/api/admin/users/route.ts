import { NextResponse } from "next/server";
import { createAdminClient } from "@/lib/supabase/admin";

const PER_PAGE = 50;

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const page = Math.max(1, Number(searchParams.get("page") ?? "1") || 1);

  const admin = createAdminClient();
  const { data, error } = await admin.auth.admin.listUsers({ page, perPage: PER_PAGE });

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  const ids = data.users.map((u) => u.id);
  const { data: profiles } = await admin
    .from("profiles")
    .select("id, display_name, role, plan, stripe_customer_id")
    .in("id", ids);

  const byId = new Map((profiles ?? []).map((p) => [p.id, p]));
  const users = data.users.map((u) => ({
    id: u.id,
    email: u.email,
    created_at: u.created_at,
    last_sign_in_at: u.last_sign_in_at,
    ...byId.get(u.id),
  }));

  return NextResponse.json({ users, page });
}
