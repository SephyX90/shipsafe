import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../hooks/useAuth";
import { useOrders } from "../hooks/useOrders";
import { formatPrice } from "../lib/format";

export default function OrdersPage() {
  const { user } = useAuth();
  const [view, setView] = useState<"buyerId" | "sellerId">("buyerId");
  const orders = useOrders(user?.uid, view);

  return (
    <section>
      <h1>Orders</h1>
      <button onClick={() => setView("buyerId")} disabled={view === "buyerId"}>
        Purchases
      </button>
      <button onClick={() => setView("sellerId")} disabled={view === "sellerId"}>
        Sales
      </button>
      <ul>
        {orders.map((o) => (
          <li key={o.id}>
            <Link to={`/orders/${o.id}`}>
              #{o.id.slice(0, 6)} - {formatPrice(o.amount)} - {o.status}
            </Link>
          </li>
        ))}
      </ul>
      {orders.length === 0 && <p>No orders yet.</p>}
    </section>
  );
}
