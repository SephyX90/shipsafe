import { onCall, HttpsError } from "firebase-functions/v2/https";
import { db } from "./firebase";

export const getInvoice = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to view invoices.");
  }

  const invoiceId = request.data?.invoiceId;
  if (typeof invoiceId !== "string" || invoiceId.length === 0) {
    throw new HttpsError("invalid-argument", "invoiceId is required.");
  }

  const snap = await db.collection("invoices").doc(invoiceId).get();
  if (!snap.exists) {
    throw new HttpsError("not-found", "Invoice not found.");
  }

  const invoice = snap.data()!;
  if (invoice.buyerId !== request.auth.uid) {
    throw new HttpsError("permission-denied", "You do not have access to this invoice.");
  }

  return {
    id: snap.id,
    orderId: invoice.orderId,
    amount: invoice.amount,
    currency: invoice.currency,
    createdAt: invoice.createdAt?.toDate().toISOString() ?? null,
  };
});
