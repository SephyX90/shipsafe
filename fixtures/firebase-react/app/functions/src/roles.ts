import { onCall, HttpsError } from "firebase-functions/v2/https";
import { adminAuth, db } from "./firebase";

const ROLES = ["member", "seller", "admin"] as const;
type Role = (typeof ROLES)[number];

export const setUserRole = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to manage roles.");
  }

  const { uid, role } = request.data ?? {};
  if (typeof uid !== "string" || uid.length === 0) {
    throw new HttpsError("invalid-argument", "uid is required.");
  }
  if (!ROLES.includes(role)) {
    throw new HttpsError("invalid-argument", `role must be one of ${ROLES.join(", ")}.`);
  }

  const nextRole = role as Role;
  await adminAuth.setCustomUserClaims(uid, {
    admin: nextRole === "admin",
    seller: nextRole === "seller" || nextRole === "admin",
  });
  await db.collection("users").doc(uid).set({ role: nextRole }, { merge: true });

  return { uid, role: nextRole };
});
