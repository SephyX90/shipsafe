import { useEffect, useState } from "react";
import { collection, doc, getDoc, getDocs, limit, orderBy, query } from "firebase/firestore";
import { db } from "../lib/firebase";
import type { Product } from "../lib/types";

export function useProducts() {
  const [products, setProducts] = useState<Product[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const q = query(collection(db, "products"), orderBy("title"), limit(60));
    getDocs(q)
      .then((snap) => setProducts(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as Product)))
      .finally(() => setLoading(false));
  }, []);

  return { products, loading };
}

export function useProduct(productId: string | undefined) {
  const [product, setProduct] = useState<Product | null>(null);

  useEffect(() => {
    if (!productId) return;
    getDoc(doc(db, "products", productId)).then((snap) => {
      setProduct(snap.exists() ? ({ id: snap.id, ...snap.data() } as Product) : null);
    });
  }, [productId]);

  return product;
}
