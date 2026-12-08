import { onCall, HttpsError } from "firebase-functions/v2/https";
import { db } from "./firebase";
import { appUrl, getStripe, stripeSecretKey } from "./stripe";

export const createCheckoutSession = onCall({ secrets: [stripeSecretKey] }, async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to check out.");
  }

  const { orderId, amount } = request.data ?? {};
  if (typeof orderId !== "string" || orderId.length === 0) {
    throw new HttpsError("invalid-argument", "orderId is required.");
  }
  if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0) {
    throw new HttpsError("invalid-argument", "amount must be a positive integer in cents.");
  }

  const orderRef = db.collection("orders").doc(orderId);
  const orderSnap = await orderRef.get();
  if (!orderSnap.exists) {
    throw new HttpsError("not-found", "Order not found.");
  }

  const order = orderSnap.data()!;
  if (order.buyerId !== request.auth.uid) {
    throw new HttpsError("permission-denied", "This order belongs to another account.");
  }
  if (order.status !== "pending") {
    throw new HttpsError("failed-precondition", "This order has already been paid.");
  }

  const productSnap = await db.collection("products").doc(order.productId).get();
  if (!productSnap.exists) {
    throw new HttpsError("not-found", "Product not found.");
  }
  const product = productSnap.data()!;

  const session = await getStripe().checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: product.currency ?? "usd",
          unit_amount: amount,
          product_data: { name: product.title },
        },
      },
    ],
    client_reference_id: orderId,
    metadata: { orderId },
    customer_email: request.auth.token.email,
    success_url: `${appUrl.value()}/orders/${orderId}?paid=1`,
    cancel_url: `${appUrl.value()}/products/${order.productId}`,
  });

  await orderRef.update({ checkoutSessionId: session.id });

  return { url: session.url };
});
