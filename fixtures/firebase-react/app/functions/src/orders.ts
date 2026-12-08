import { onCall, HttpsError } from "firebase-functions/v2/https";
import { db, FieldValue } from "./firebase";
import { notifyUser } from "./notifications";

export const getOrderDetails = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to view orders.");
  }

  const orderId = request.data?.orderId;
  if (typeof orderId !== "string" || orderId.length === 0) {
    throw new HttpsError("invalid-argument", "orderId is required.");
  }

  const snap = await db.collection("orders").doc(orderId).get();
  if (!snap.exists) {
    throw new HttpsError("not-found", "Order not found.");
  }

  const order = snap.data()!;
  const product = await db.collection("products").doc(order.productId).get();

  return {
    id: snap.id,
    ...order,
    createdAt: order.createdAt?.toDate().toISOString() ?? null,
    product: product.exists ? { id: product.id, ...product.data() } : null,
  };
});

export const markShipped = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to update orders.");
  }

  const { orderId, trackingNumber } = request.data ?? {};
  if (typeof orderId !== "string" || typeof trackingNumber !== "string" || !trackingNumber.trim()) {
    throw new HttpsError("invalid-argument", "orderId and trackingNumber are required.");
  }

  const ref = db.collection("orders").doc(orderId);
  const snap = await ref.get();
  if (!snap.exists) {
    throw new HttpsError("not-found", "Order not found.");
  }

  const order = snap.data()!;
  if (order.sellerId !== request.auth.uid) {
    throw new HttpsError("permission-denied", "Only the seller can ship this order.");
  }
  if (order.status !== "paid") {
    throw new HttpsError("failed-precondition", "Only paid orders can be shipped.");
  }

  await ref.update({
    status: "shipped",
    trackingNumber: trackingNumber.trim(),
    shippedAt: FieldValue.serverTimestamp(),
  });
  await notifyUser(order.buyerId, `Your order has shipped. Tracking number: ${trackingNumber.trim()}`);

  return { ok: true };
});
