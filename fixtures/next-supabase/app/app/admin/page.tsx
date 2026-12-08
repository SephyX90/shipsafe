import { notFound } from "next/navigation";
import { getCurrentProfile } from "@/lib/auth";
import UsageWidget from "@/components/admin/UsageWidget";
import UserTable from "@/components/admin/UserTable";

export default async function AdminPage() {
  const profile = await getCurrentProfile();
  if (profile?.role !== "admin") notFound();

  return (
    <div>
      <h1>Admin</h1>
      <UsageWidget />
      <UserTable />
    </div>
  );
}
