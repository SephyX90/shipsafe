import { onRequest } from "firebase-functions/v2/https";
import { logger } from "firebase-functions";
import { db, FieldValue } from "./firebase";
import { notifyUser } from "./notifications";

export const stripeWebhook = onRequest(async (req, res) => {
  if (req.method !== "POST") {
    res.status(405).send("Method not allowed");
    return;
  }

  const event = req.body;

  switch (event?.type) {
    case "checkout.session.completed": {
      const session = event.data.object;
      const orderId = session.metadata?.orderId;
      if (!orderId) break;

      const ref = db.collection("orders").doc(orderId);
      const snap = await ref.get();
      if (!snap.exists) {
        logger.warn("Checkout completed for unknown order", { orderId });
        break;
      }

      const order = snap.data()!;
      await ref.update({
        status: "paid",
        amountPaid: session.amount_total ?? null,
        paidAt: FieldValue.serverTimestamp(),
      });
      await db.collection("invoices").add({
        orderId,
        buyerId: order.buyerId,
        sellerId: order.sellerId,
        amount: session.amount_total ?? null,
        currency: session.currency ?? "usd",
        createdAt: FieldValue.serverTimestamp(),
      });
      await notifyUser(order.sellerId, "You have a new paid order on Stallhop.");
      break;
    }
    default:
      logger.debug("Ignoring Stripe event", { type: event?.type });
  }

  res.json({ received: true });
});
