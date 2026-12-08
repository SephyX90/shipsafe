import { Link, useNavigate, useParams } from "react-router-dom";
import { addDoc, collection, serverTimestamp } from "firebase/firestore";
import ProductDescription from "../components/ProductDescription";
import StorageImage from "../components/StorageImage";
import { useAuth } from "../hooks/useAuth";
import { useProduct } from "../hooks/useProducts";
import { db } from "../lib/firebase";
import { formatPrice } from "../lib/format";

export default function ProductPage() {
  const { productId } = useParams();
  const product = useProduct(productId);
  const { user } = useAuth();
  const navigate = useNavigate();

  if (!product) return <p>Loading...</p>;

  async function messageSeller() {
    if (!user || !product) {
      navigate("/login");
      return;
    }
    const convo = await addDoc(collection(db, "conversations"), {
      participants: [user.uid, product.sellerId],
      productId: product.id,
      updatedAt: serverTimestamp(),
    });
    navigate(`/chat/${convo.id}`);
  }

  return (
    <article>
      <StorageImage path={product.imagePath} alt={product.title} width={400} />
      <h1>{product.title}</h1>
      <p>{formatPrice(product.price, product.currency)}</p>
      <ProductDescription html={product.description} />
      <Link to={`/checkout/${product.id}`}>Buy now</Link>
      {user?.uid !== product.sellerId && <button onClick={messageSeller}>Message the seller</button>}
    </article>
  );
}
