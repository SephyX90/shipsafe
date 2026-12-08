import { useState, type FormEvent } from "react";
import { useParams } from "react-router-dom";
import { addDoc, collection, serverTimestamp } from "firebase/firestore";
import { useAuth } from "../hooks/useAuth";
import { useProduct } from "../hooks/useProducts";
import { createCheckoutSession } from "../lib/api";
import { db } from "../lib/firebase";
import { formatPrice } from "../lib/format";
import type { Address } from "../lib/types";

const emptyAddress: Address = { line1: "", city: "", postalCode: "", country: "" };

export default function CheckoutPage() {
  const { productId } = useParams();
  const product = useProduct(productId);
  const { user, profile } = useAuth();
  const [address, setAddress] = useState<Address>(profile?.address ?? emptyAddress);
  const [busy, setBusy] = useState(false);

  if (!product || !user) return <p>Loading...</p>;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!product || !user) return;
    setBusy(true);
    try {
      const order = await addDoc(collection(db, "orders"), {
        productId: product.id,
        buyerId: user.uid,
        sellerId: product.sellerId,
        amount: product.price,
        status: "pending",
        shippingAddress: address,
        createdAt: serverTimestamp(),
      });
      const { data } = await createCheckoutSession({ orderId: order.id, amount: product.price });
      window.location.assign(data.url);
    } finally {
      setBusy(false);
    }
  }

  const field = (key: keyof Address, label: string) => (
    <input
      value={address[key] ?? ""}
      onChange={(e) => setAddress({ ...address, [key]: e.target.value })}
      placeholder={label}
      required={key !== "line2"}
    />
  );

  return (
    <form onSubmit={handleSubmit} className="card">
      <h1>Checkout</h1>
      <p>
        {product.title} - {formatPrice(product.price, product.currency)}
      </p>
      {field("line1", "Address line 1")}
      {field("line2", "Address line 2")}
      {field("city", "City")}
      {field("postalCode", "Postal code")}
      {field("country", "Country")}
      <button type="submit" disabled={busy}>
        Pay with Stripe
      </button>
    </form>
  );
}
