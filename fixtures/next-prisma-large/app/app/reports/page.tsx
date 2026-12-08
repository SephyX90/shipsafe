import Link from "next/link";
import { redirect } from "next/navigation";
import { ExportPanel } from "@/components/reports/ExportPanel";
import { ReportTable } from "@/components/reports/ReportTable";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";

function isoDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export default async function ReportsPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/reports");

  const today = new Date();
  const monthStart = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 1));

  return (
    <>
      <h1>Reports</h1>
      <Card
        title="Time"
        actions={
          <>
            <Link href="/api/reports/projects">Projects JSON</Link>
            {" · "}
            <Link href={`/api/reports/utilization?from=${isoDate(monthStart)}&to=${isoDate(today)}`}>
              Utilization JSON
            </Link>
          </>
        }
      >
        <ReportTable defaultFrom={isoDate(monthStart)} defaultTo={isoDate(today)} />
      </Card>
      <Card title="Exports">
        <ExportPanel />
      </Card>
    </>
  );
}
