import { escapeHtml } from "@/lib/markdown";
import { formatMoney, invoiceTotal, lineTotal } from "./totals";

export type InvoiceForTemplate = {
  number: string;
  status: string;
  currency: string;
  issuedAt: Date | null;
  dueAt: Date | null;
  client: { name: string; email: string | null };
  lines: { description: string; quantity: number; unitAmount: number }[];
};

function formatDate(value: Date | null): string {
  return value ? value.toISOString().slice(0, 10) : "-";
}

export function renderInvoiceHtml(invoice: InvoiceForTemplate): string {
  const money = (cents: number) => escapeHtml(formatMoney(cents, invoice.currency));

  const rows = invoice.lines
    .map(
      (line) => `
      <tr>
        <td>${escapeHtml(line.description)}</td>
        <td class="num">${escapeHtml(String(line.quantity))}</td>
        <td class="num">${money(line.unitAmount)}</td>
        <td class="num">${money(lineTotal(line))}</td>
      </tr>`,
    )
    .join("");

  return `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Invoice ${escapeHtml(invoice.number)}</title>
<style>
  body { font-family: Helvetica, Arial, sans-serif; color: #1d1d1b; margin: 40px; }
  h1 { font-size: 24px; margin-bottom: 4px; }
  .meta { color: #6b6b66; margin-bottom: 24px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 8px; border-bottom: 1px solid #e3e3de; text-align: left; }
  .num { text-align: right; }
  .total { font-weight: bold; }
</style>
</head>
<body>
  <h1>Invoice ${escapeHtml(invoice.number)}</h1>
  <div class="meta">
    <div>Status: ${escapeHtml(invoice.status)}</div>
    <div>Issued: ${escapeHtml(formatDate(invoice.issuedAt))}</div>
    <div>Due: ${escapeHtml(formatDate(invoice.dueAt))}</div>
  </div>
  <h2>Bill to</h2>
  <p>${escapeHtml(invoice.client.name)}${invoice.client.email ? `<br>${escapeHtml(invoice.client.email)}` : ""}</p>
  <table>
    <thead>
      <tr><th>Description</th><th class="num">Qty</th><th class="num">Unit</th><th class="num">Amount</th></tr>
    </thead>
    <tbody>${rows}
      <tr class="total">
        <td colspan="3">Total</td>
        <td class="num">${money(invoiceTotal(invoice.lines))}</td>
      </tr>
    </tbody>
  </table>
</body>
</html>`;
}
