export type LineAmounts = { quantity: number; unitAmount: number };

export function lineTotal(line: LineAmounts): number {
  return line.quantity * line.unitAmount;
}

export function invoiceTotal(lines: LineAmounts[]): number {
  return lines.reduce((sum, line) => sum + lineTotal(line), 0);
}

export function formatMoney(cents: number, currency: string): string {
  try {
    return new Intl.NumberFormat("en-US", {
      style: "currency",
      currency: currency.toUpperCase(),
    }).format(cents / 100);
  } catch {
    return `${(cents / 100).toFixed(2)} ${currency.toUpperCase()}`;
  }
}

export function nextInvoiceNumber(existingCount: number): string {
  return `INV-${String(existingCount + 1).padStart(4, "0")}`;
}
