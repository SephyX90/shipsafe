"use client";

import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/Button";
import { formatMinutes } from "@/lib/format";

export type TimeRow = {
  id: string;
  date: string;
  minutes: number;
  note: string | null;
  project: { id: string; name: string };
  user: { id: string; name: string | null };
  canEdit: boolean;
};

export function TimeTable({ entries }: { entries: TimeRow[] }) {
  const router = useRouter();
  const total = entries.reduce((sum, e) => sum + e.minutes, 0);

  async function remove(id: string) {
    if (!confirm("Delete this time entry?")) return;
    await fetch(`/api/time-entries/${encodeURIComponent(id)}`, { method: "DELETE" });
    router.refresh();
  }

  if (entries.length === 0) {
    return <p className="muted">No time logged in this period.</p>;
  }

  return (
    <table className="table">
      <thead>
        <tr>
          <th>Date</th>
          <th>Project</th>
          <th>Person</th>
          <th>Note</th>
          <th className="num">Time</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {entries.map((e) => (
          <tr key={e.id}>
            <td>{e.date.slice(0, 10)}</td>
            <td>{e.project.name}</td>
            <td>{e.user.name ?? "—"}</td>
            <td>{e.note}</td>
            <td className="num">{formatMinutes(e.minutes)}</td>
            <td>
              {e.canEdit && (
                <Button variant="ghost" onClick={() => remove(e.id)}>
                  Delete
                </Button>
              )}
            </td>
          </tr>
        ))}
      </tbody>
      <tfoot>
        <tr>
          <td colSpan={4}>Total</td>
          <td className="num">{formatMinutes(total)}</td>
          <td />
        </tr>
      </tfoot>
    </table>
  );
}
