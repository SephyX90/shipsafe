import ProductCard from "../components/ProductCard";
import { useProducts } from "../hooks/useProducts";

export default function HomePage() {
  const { products, loading } = useProducts();

  if (loading) return <p>Loading the market...</p>;

  return (
    <section>
      <h1>Fresh from the makers</h1>
      <div className="grid">
        {products.map((p) => (
          <ProductCard key={p.id} product={p} />
        ))}
      </div>
    </section>
  );
}
