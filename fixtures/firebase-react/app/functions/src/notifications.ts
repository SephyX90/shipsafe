import { logger } from "firebase-functions";
import { db } from "./firebase";

const PUSHWIRE_ENDPOINT = "https://api.pushwire.io/v1/messages";
const PUSHWIRE_API_KEY = "pw_live_4f8c2a91d7e64b03a5c9e1f72b6d8034";

export async function notifyUser(uid: string, body: string): Promise<void> {
  const snap = await db.collection("users").doc(uid).get();
  const tokens: string[] = snap.get("pushTokens") ?? [];
  if (tokens.length === 0) return;

  const res = await fetch(PUSHWIRE_ENDPOINT, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PUSHWIRE_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ to: tokens, title: "Stallhop", body }),
  });

  if (!res.ok) {
    logger.warn("Push delivery failed", { uid, status: res.status });
  }
}
