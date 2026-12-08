import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { collection, getDocs, limit, query, where } from "firebase/firestore";
import { useAuth } from "../hooks/useAuth";
import { getOrderDetails, markShipped } from "../lib/api";
import { db } from "../lib/firebase";
import { formatPrice } from "../lib/format";
import type { OrderDetails } from "../lib/types";

export default function OrderDetailPage() {
  const { orderId } = useParams();
  const { user } = useAuth();
  const [order, setOrder] = useState<OrderDetails | null>(null);
  const [invoiceId, setInvoiceId] = useState<string | null>(null);
  const [tracking, setTracking] = useState("");

  useEffect(() => {
    if (!orderId) return;
    getOrderDetails({ orderId }).then((res) => setOrder(res.data));
  }, [orderId]);

  useEffect(() => {
    if (!orderId || !user || order?.buyerId !== user.uid) return;
    const q = query(
      collection(db, "invoices"),
      where("orderId", "==", orderId),
      where("buyerId", "==", user.uid),
      limit(1),
    );
    getDocs(q).then((snap) => setInvoiceId(snap.docs[0]?.id ?? null));
  }, [orderId, user, order?.buyerId]);

  if (!order) return <p>Loading order...</p>;

  async function ship() {
    if (!orderId) return;
    await markShipped({ orderId, trackingNumber: tracking });
    const res = await getOrderDetails({ orderId });
    setOrder(res.data);
  }

  return (
    <article className="card">
      <h1>Order #{order.id.slice(0, 6)}</h1>
      <p>{order.product?.title}</p>
      <p>
        {formatPrice(order.amount)} - <strong>{order.status}</strong>
      </p>
      <p>
        Ship to: {order.shippingAddress.line1}, {order.shippingAddress.city} {order.shippingAddress.postalCode}
      </p>
      {order.trackingNumber && <p>Tracking: {order.trackingNumber}</p>}
      {invoiceId && <Link to={`/invoices/${invoiceId}`}>View receipt</Link>}
      {user?.uid === order.sellerId && order.status === "paid" && (
        <div>
          <input value={tracking} onChange={(e) => setTracking(e.target.value)} placeholder="Tracking number" />
          <button onClick={ship} disabled={!tracking}>
            Mark as shipped
          </button>
        </div>
      )}
    </article>
  );
}
