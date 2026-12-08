import Link from "next/link";
import { formatMoney } from "@/lib/invoices/totals";

export type InvoiceRow = {
  id: string;
  number: string;
  status: string;
  currency: string;
  dueAt: Date | null;
  clientName: string;
  total: number;
};

export function InvoiceTable({ invoices }: { invoices: InvoiceRow[] }) {
  if (invoices.length === 0) {
    return <p className="muted">No invoices yet.</p>;
  }

  return (
    <table className="table">
      <thead>
        <tr>
          <th>Number</th>
          <th>Client</th>
          <th>Status</th>
          <th>Due</th>
          <th className="num">Total</th>
        </tr>
      </thead>
      <tbody>
        {invoices.map((invoice) => (
          <tr key={invoice.id}>
            <td>
              <Link href={`/invoices/${invoice.id}`}>{invoice.number}</Link>
            </td>
            <td>{invoice.clientName}</td>
            <td>
              <span className={`badge badge-${invoice.status.toLowerCase()}`}>{invoice.status}</span>
            </td>
            <td>{invoice.dueAt ? invoice.dueAt.toISOString().slice(0, 10) : "-"}</td>
            <td className="num">{formatMoney(invoice.total, invoice.currency)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
