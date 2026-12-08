import { initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore, FieldValue } from "firebase-admin/firestore";
import { getStorage } from "firebase-admin/storage";

initializeApp();

export const db = getFirestore();
export const adminAuth = getAuth();
export const bucket = getStorage().bucket();
export { FieldValue };
