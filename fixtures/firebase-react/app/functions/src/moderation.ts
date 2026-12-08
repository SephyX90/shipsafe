import { onCall, HttpsError } from "firebase-functions/v2/https";
import { adminAuth, db, FieldValue } from "./firebase";

export const banUser = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in first.");
  }
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Only admins can ban members.");
  }

  const { uid, reason } = request.data ?? {};
  if (typeof uid !== "string" || uid.length === 0) {
    throw new HttpsError("invalid-argument", "uid is required.");
  }
  if (uid === request.auth.uid) {
    throw new HttpsError("invalid-argument", "You cannot ban your own account.");
  }

  await adminAuth.updateUser(uid, { disabled: true });
  await adminAuth.revokeRefreshTokens(uid);
  await db.collection("users").doc(uid).set(
    {
      banned: true,
      bannedReason: typeof reason === "string" ? reason.slice(0, 500) : "",
      bannedBy: request.auth.uid,
      bannedAt: FieldValue.serverTimestamp(),
    },
    { merge: true },
  );

  return { ok: true };
});
