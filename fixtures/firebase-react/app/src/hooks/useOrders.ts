import { useEffect, useState } from "react";
import { collection, onSnapshot, orderBy, query, where } from "firebase/firestore";
import { db } from "../lib/firebase";
import type { Order } from "../lib/types";

export function useOrders(uid: string | undefined, as: "buyerId" | "sellerId" = "buyerId") {
  const [orders, setOrders] = useState<Order[]>([]);

  useEffect(() => {
    if (!uid) return;
    const q = query(collection(db, "orders"), where(as, "==", uid), orderBy("createdAt", "desc"));
    return onSnapshot(q, (snap) => {
      setOrders(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as Order));
    });
  }, [uid, as]);

  return orders;
}
