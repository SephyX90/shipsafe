import { onCall, HttpsError } from "firebase-functions/v2/https";
import { bucket, db } from "./firebase";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

export const importImageFromUrl = onCall({ memory: "512MiB", timeoutSeconds: 60 }, async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to import images.");
  }

  const url = request.data?.url;
  if (typeof url !== "string" || url.length === 0) {
    throw new HttpsError("invalid-argument", "url is required.");
  }

  const response = await fetch(url);
  if (!response.ok) {
    throw new HttpsError("failed-precondition", `Could not download image (${response.status}).`);
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.startsWith("image/")) {
    throw new HttpsError("invalid-argument", `Expected an image but got ${contentType || "unknown"}.`);
  }

  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > MAX_IMAGE_BYTES) {
    throw new HttpsError("invalid-argument", "Images must be 5 MB or smaller.");
  }

  const uid = request.auth.uid;
  const path = `avatars/${uid}/imported-${Date.now()}`;
  await bucket.file(path).save(bytes, { contentType, resumable: false });
  await db.collection("users").doc(uid).set({ photoPath: path }, { merge: true });

  return { path };
});
