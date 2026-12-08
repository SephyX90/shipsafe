import { NextResponse } from "next/server";
import { createAdminClient } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const event = await request.json();
  const admin = createAdminClient();

  switch (event.type) {
    case "checkout.session.completed": {
      const session = event.data.object;
      const userId = session.client_reference_id;
      if (!userId) break;

      await admin
        .from("profiles")
        .update({ plan: "pro", stripe_customer_id: session.customer })
        .eq("id", userId);
      break;
    }

    case "invoice.paid": {
      const invoice = event.data.object;
      const { data: profile } = await admin
        .from("profiles")
        .select("id")
        .eq("stripe_customer_id", invoice.customer)
        .single();
      if (!profile) break;

      await admin.from("invoices").upsert(
        {
          user_id: profile.id,
          stripe_invoice_id: invoice.id,
          amount_paid: invoice.amount_paid,
          currency: invoice.currency,
          status: invoice.status,
          hosted_invoice_url: invoice.hosted_invoice_url,
          period_start: new Date(invoice.period_start * 1000).toISOString(),
          period_end: new Date(invoice.period_end * 1000).toISOString(),
        },
        { onConflict: "stripe_invoice_id" }
      );
      break;
    }
  }

  return NextResponse.json({ received: true });
}
