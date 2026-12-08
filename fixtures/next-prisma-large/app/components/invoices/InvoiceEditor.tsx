"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { formatMoney, invoiceTotal, lineTotal } from "@/lib/invoices/totals";

type Line = { id: string; description: string; quantity: number; unitAmount: number };

type InvoiceEditorProps = {
  invoice: { id: string; status: string; currency: string; lines: Line[] };
  canEdit: boolean;
};

export function InvoiceEditor({ invoice, canEdit }: InvoiceEditorProps) {
  const router = useRouter();
  const [description, setDescription] = useState("");
  const [quantity, setQuantity] = useState("1");
  const [unitPrice, setUnitPrice] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const editable = canEdit && invoice.status === "DRAFT";
  const base = `/api/invoices/${encodeURIComponent(invoice.id)}`;

  async function call(path: string, init: RequestInit) {
    setBusy(true);
    setError(null);
    const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init });
    setBusy(false);
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      setError(data.error ?? "Something went wrong");
      return false;
    }
    router.refresh();
    return true;
  }

  async function addLine(event: FormEvent) {
    event.preventDefault();
    const ok = await call(`${base}/lines`, {
      method: "POST",
      body: JSON.stringify({
        description,
        quantity: Number.parseInt(quantity, 10),
        unitAmount: Math.round(Number.parseFloat(unitPrice) * 100),
      }),
    });
    if (ok) {
      setDescription("");
      setQuantity("1");
      setUnitPrice("");
    }
  }

  return (
    <div>
      <table className="table">
        <thead>
          <tr>
            <th>Description</th>
            <th className="num">Qty</th>
            <th className="num">Unit</th>
            <th className="num">Amount</th>
            {editable && <th />}
          </tr>
        </thead>
        <tbody>
          {invoice.lines.map((line) => (
            <tr key={line.id}>
              <td>{line.description}</td>
              <td className="num">{line.quantity}</td>
              <td className="num">{formatMoney(line.unitAmount, invoice.currency)}</td>
              <td className="num">{formatMoney(lineTotal(line), invoice.currency)}</td>
              {editable && (
                <td>
                  <Button
                    variant="ghost"
                    disabled={busy}
                    onClick={() => call(`${base}/lines?lineId=${encodeURIComponent(line.id)}`, { method: "DELETE" })}
                  >
                    Remove
                  </Button>
                </td>
              )}
            </tr>
          ))}
          <tr>
            <td colSpan={3}>
              <strong>Total</strong>
            </td>
            <td className="num">
              <strong>{formatMoney(invoiceTotal(invoice.lines), invoice.currency)}</strong>
            </td>
            {editable && <td />}
          </tr>
        </tbody>
      </table>

      {editable && (
        <form onSubmit={addLine} className="form-row">
          <input placeholder="Description" value={description} onChange={(e) => setDescription(e.target.value)} required />
          <input type="number" min={1} value={quantity} onChange={(e) => setQuantity(e.target.value)} required />
          <input type="number" min={0} step="0.01" placeholder="Unit price" value={unitPrice} onChange={(e) => setUnitPrice(e.target.value)} required />
          <Button type="submit" disabled={busy}>
            Add line
          </Button>
        </form>
      )}

      <div className="actions">
        <a className="btn btn-secondary" href={`${base}/pdf`}>
          Download PDF
        </a>
        {canEdit && invoice.status !== "VOID" && invoice.status !== "PAID" && (
          <>
            <Button disabled={busy} onClick={() => call(`${base}/send`, { method: "POST" })}>
              {invoice.status === "SENT" ? "Resend to client" : "Send to client"}
            </Button>
            {invoice.status === "SENT" && (
              <Button variant="secondary" disabled={busy} onClick={() => call(base, { method: "PATCH", body: JSON.stringify({ status: "PAID" }) })}>
                Mark as paid
              </Button>
            )}
            <Button variant="danger" disabled={busy} onClick={() => call(base, { method: "PATCH", body: JSON.stringify({ status: "VOID" }) })}>
              Void
            </Button>
          </>
        )}
      </div>
      {error && <p className="error">{error}</p>}
    </div>
  );
}
