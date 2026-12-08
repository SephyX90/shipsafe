import { setGlobalOptions } from "firebase-functions/v2";

setGlobalOptions({ region: "us-central1", maxInstances: 10 });

export { getOrderDetails, markShipped } from "./orders";
export { createCheckoutSession } from "./billing";
export { stripeWebhook } from "./webhooks";
export { shippingWebhook } from "./shippingWebhook";
export { importImageFromUrl } from "./media";
export { listMembers, getPublicProfile } from "./users";
export { deleteUserAccount } from "./admin";
export { setUserRole } from "./roles";
export { banUser } from "./moderation";
export { getInvoice } from "./invoices";
export { health } from "./health";
