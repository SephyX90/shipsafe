import { NextResponse } from "next/server";
import type Stripe from "stripe";
import { stripe } from "@/lib/stripe";
import { createAdminClient } from "@/lib/supabase/admin";
import { sendEmail } from "@/lib/email";

export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature");
  if (!signature) {
    return NextResponse.json({ error: "Missing signature" }, { status: 400 });
  }

  const payload = await request.text();

  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(
      payload,
      signature,
      process.env.STRIPE_PORTAL_WEBHOOK_SECRET!
    );
  } catch {
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }

  if (event.type === "customer.subscription.deleted") {
    const subscription = event.data.object;
    const customerId =
      typeof subscription.customer === "string"
        ? subscription.customer
        : subscription.customer.id;

    const admin = createAdminClient();
    const { data: profile } = await admin
      .from("profiles")
      .update({ plan: "free" })
      .eq("stripe_customer_id", customerId)
      .select("email")
      .single();

    if (profile?.email) {
      await sendEmail({
        to: profile.email,
        subject: "Your Inkwell Pro subscription has ended",
        text: "Your workspace has moved to the Free plan. Your notes and documents are still here.",
      });
    }
  }

  return NextResponse.json({ received: true });
}
