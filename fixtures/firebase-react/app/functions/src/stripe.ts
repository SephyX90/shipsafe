import Stripe from "stripe";
import { defineSecret, defineString } from "firebase-functions/params";

export const stripeSecretKey = defineSecret("STRIPE_SECRET_KEY");
export const appUrl = defineString("APP_URL", { default: "http://localhost:5173" });

let client: Stripe | null = null;

export function getStripe(): Stripe {
  if (!client) {
    client = new Stripe(stripeSecretKey.value(), { apiVersion: "2024-06-20" });
  }
  return client;
}
