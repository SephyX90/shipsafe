import type Stripe from "stripe";
import { json } from "@/lib/http";
import { planForPriceId } from "@/lib/plans";
import { prisma } from "@/lib/prisma";
import { getStripe } from "@/lib/stripe";

const ACTIVE_STATUSES: Stripe.Subscription.Status[] = ["active", "trialing", "past_due"];

function idOf(value: string | { id: string } | null): string | null {
  if (!value) return null;
  return typeof value === "string" ? value : value.id;
}

function planForSubscription(subscription: Stripe.Subscription): string {
  if (!ACTIVE_STATUSES.includes(subscription.status)) return "free";
  const priceId = subscription.items.data[0]?.price.id;
  return (priceId && planForPriceId(priceId)?.id) || "free";
}

async function handleCheckoutCompleted(session: Stripe.Checkout.Session): Promise<void> {
  const orgId = session.client_reference_id;
  const subscriptionId = idOf(session.subscription);
  if (!orgId || !subscriptionId) return;

  const subscription = await getStripe().subscriptions.retrieve(subscriptionId);
  const customerId = idOf(session.customer);

  await prisma.org.updateMany({
    where: { id: orgId },
    data: {
      plan: planForSubscription(subscription),
      ...(customerId ? { stripeCustomerId: customerId } : {}),
    },
  });
}

async function handleSubscriptionChange(subscription: Stripe.Subscription, deleted: boolean): Promise<void> {
  const customerId = idOf(subscription.customer);
  if (!customerId) return;

  await prisma.org.updateMany({
    where: { stripeCustomerId: customerId },
    data: { plan: deleted ? "free" : planForSubscription(subscription) },
  });
}

export async function POST(req: Request): Promise<Response> {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) {
    return json({ error: "Webhooks are not configured" }, { status: 503 });
  }

  const raw = await req.text();
  const signature = req.headers.get("stripe-signature") ?? "";

  let event: Stripe.Event;
  try {
    event = getStripe().webhooks.constructEvent(raw, signature, secret);
  } catch {
    return json({ error: "Invalid signature" }, { status: 400 });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed":
        await handleCheckoutCompleted(event.data.object);
        break;
      case "customer.subscription.updated":
        await handleSubscriptionChange(event.data.object, false);
        break;
      case "customer.subscription.deleted":
        await handleSubscriptionChange(event.data.object, true);
        break;
      default:
        break;
    }
  } catch (err) {
    console.error("[stripe] webhook handling failed", event.type, err);
    return json({ error: "Webhook handling failed" }, { status: 500 });
  }

  return json({ received: true });
}
