import { initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";
import { getStorage } from "firebase/storage";
import { getFunctions } from "firebase/functions";

const firebaseConfig = {
  apiKey: "AIzaSyD4k9Qv2xLm7Rt1bWc8nHj3pZs6YfE0uKa",
  authDomain: "stallhop-prod.firebaseapp.com",
  projectId: "stallhop-prod",
  storageBucket: "stallhop-prod.appspot.com",
  messagingSenderId: "418273650912",
  appId: "1:418273650912:web:7c2e9b4a1d6f03e85b",
  measurementId: "G-8QZ3K1W7PD",
};

export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app);
export const storage = getStorage(app);
export const functions = getFunctions(app, "us-central1");
