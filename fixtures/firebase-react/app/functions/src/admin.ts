import { onRequest } from "firebase-functions/v2/https";
import { logger } from "firebase-functions";
import { adminAuth, bucket, db } from "./firebase";

export const deleteUserAccount = onRequest(
  { cors: ["https://stallhop.app", "http://localhost:5173"] },
  async (req, res) => {
    if (req.method !== "POST") {
      res.status(405).send("Method not allowed");
      return;
    }

    const uid = req.body?.uid;
    if (typeof uid !== "string" || uid.length === 0) {
      res.status(400).json({ error: "uid is required" });
      return;
    }

    try {
      await adminAuth.deleteUser(uid);
    } catch (err: any) {
      if (err?.code !== "auth/user-not-found") throw err;
    }

    await db.collection("users").doc(uid).delete();
    await bucket.deleteFiles({ prefix: `avatars/${uid}/` });

    logger.info("Deleted user account", { uid });
    res.json({ deleted: uid });
  },
);
