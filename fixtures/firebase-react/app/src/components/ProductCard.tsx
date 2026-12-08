import { Link } from "react-router-dom";
import { formatPrice } from "../lib/format";
import type { Product } from "../lib/types";
import StorageImage from "./StorageImage";

export default function ProductCard({ product }: { product: Product }) {
  return (
    <Link to={`/products/${product.id}`} className="card">
      <StorageImage path={product.imagePath} alt={product.title} width={200} />
      <h3>{product.title}</h3>
      <p>{formatPrice(product.price, product.currency)}</p>
    </Link>
  );
}
