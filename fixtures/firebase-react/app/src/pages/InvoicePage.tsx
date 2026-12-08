import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { getInvoice } from "../lib/api";
import { formatPrice } from "../lib/format";
import type { Invoice } from "../lib/types";

export default function InvoicePage() {
  const { invoiceId } = useParams();
  const [invoice, setInvoice] = useState<Invoice | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!invoiceId) return;
    getInvoice({ invoiceId })
      .then((res) => setInvoice(res.data))
      .catch((err) => setError(err.message));
  }, [invoiceId]);

  if (error) return <p role="alert">{error}</p>;
  if (!invoice) return <p>Loading receipt...</p>;

  return (
    <article className="card">
      <h1>Receipt</h1>
      <p>Order #{invoice.orderId.slice(0, 6)}</p>
      <p>Total: {formatPrice(invoice.amount, invoice.currency)}</p>
      <p>Date: {invoice.createdAt ? new Date(invoice.createdAt).toLocaleDateString() : ""}</p>
      <button onClick={() => window.print()}>Print</button>
    </article>
  );
}
