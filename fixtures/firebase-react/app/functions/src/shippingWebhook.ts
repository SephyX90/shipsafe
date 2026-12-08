import { createHmac, timingSafeEqual } from "node:crypto";
import { onRequest } from "firebase-functions/v2/https";
import { defineSecret } from "firebase-functions/params";
import { db, FieldValue } from "./firebase";
import { notifyUser } from "./notifications";

const shipbridgeSecret = defineSecret("SHIPBRIDGE_WEBHOOK_SECRET");

const STATUSES = ["in_transit", "delivered"];

function signatureMatches(rawBody: Buffer, header: string | undefined, secret: string): boolean {
  if (!header) return false;
  const expected = createHmac("sha256", secret).update(rawBody).digest();
  const received = Buffer.from(header, "hex");
  if (received.length !== expected.length) return false;
  return timingSafeEqual(received, expected);
}

export const shippingWebhook = onRequest({ secrets: [shipbridgeSecret] }, async (req, res) => {
  if (req.method !== "POST") {
    res.status(405).send("Method not allowed");
    return;
  }

  const signature = req.get("x-shipbridge-signature");
  if (!signatureMatches(req.rawBody, signature, shipbridgeSecret.value())) {
    res.status(401).send("Invalid signature");
    return;
  }

  const { trackingNumber, status } = req.body ?? {};
  if (typeof trackingNumber !== "string" || !STATUSES.includes(status)) {
    res.status(400).send("Bad payload");
    return;
  }

  const snap = await db.collection("orders").where("trackingNumber", "==", trackingNumber).limit(1).get();
  if (snap.empty) {
    res.status(404).send("Unknown tracking number");
    return;
  }

  const orderDoc = snap.docs[0];
  await orderDoc.ref.update({
    status: status === "delivered" ? "delivered" : "shipped",
    shippingStatus: status,
    shippingUpdatedAt: FieldValue.serverTimestamp(),
  });

  if (status === "delivered") {
    await notifyUser(orderDoc.get("buyerId"), "Your Stallhop order has been delivered.");
  }

  res.json({ ok: true });
});
