import { onCall, HttpsError } from "firebase-functions/v2/https";
import { db } from "./firebase";

export const listMembers = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to browse members.");
  }

  const snap = await db.collection("users").orderBy("createdAt", "desc").limit(200).get();

  return snap.docs.map((doc) => {
    const data = doc.data();
    return {
      uid: doc.id,
      displayName: data.displayName ?? "",
      email: data.email ?? "",
      phone: data.phone ?? "",
      address: data.address ?? null,
      photoPath: data.photoPath ?? null,
      role: data.role ?? "member",
    };
  });
});

export const getPublicProfile = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to view profiles.");
  }

  const uid = request.data?.uid;
  if (typeof uid !== "string" || uid.length === 0) {
    throw new HttpsError("invalid-argument", "uid is required.");
  }

  const snap = await db.collection("users").doc(uid).get();
  if (!snap.exists) {
    throw new HttpsError("not-found", "Member not found.");
  }

  const data = snap.data()!;
  return {
    uid,
    displayName: data.displayName ?? "",
    photoPath: data.photoPath ?? null,
    memberSince: data.createdAt?.toDate().toISOString() ?? null,
  };
});
