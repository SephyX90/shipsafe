import { httpsCallable } from "firebase/functions";
import { auth, functions } from "./firebase";
import type { Invoice, Member, OrderDetails } from "./types";

export const getOrderDetails = httpsCallable<{ orderId: string }, OrderDetails>(functions, "getOrderDetails");
export const markShipped = httpsCallable<{ orderId: string; trackingNumber: string }, { ok: boolean }>(
  functions,
  "markShipped",
);
export const createCheckoutSession = httpsCallable<{ orderId: string; amount: number }, { url: string }>(
  functions,
  "createCheckoutSession",
);
export const importImageFromUrl = httpsCallable<{ url: string }, { path: string }>(functions, "importImageFromUrl");
export const listMembers = httpsCallable<void, Member[]>(functions, "listMembers");
export const setUserRole = httpsCallable<{ uid: string; role: string }, { uid: string; role: string }>(
  functions,
  "setUserRole",
);
export const banUser = httpsCallable<{ uid: string; reason: string }, { ok: boolean }>(functions, "banUser");
export const getInvoice = httpsCallable<{ invoiceId: string }, Invoice>(functions, "getInvoice");

const FUNCTIONS_URL = import.meta.env.VITE_FUNCTIONS_URL as string;

export async function deleteUserAccount(uid: string): Promise<void> {
  const token = await auth.currentUser?.getIdToken();
  const res = await fetch(`${FUNCTIONS_URL}/deleteUserAccount`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token ?? ""}`,
    },
    body: JSON.stringify({ uid }),
  });
  if (!res.ok) {
    throw new Error(`Delete failed (${res.status})`);
  }
}
