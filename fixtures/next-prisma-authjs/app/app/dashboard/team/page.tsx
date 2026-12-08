import { redirect } from "next/navigation";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

export default async function TeamPage() {
  const user = await getCurrentUser();
  if (!user) redirect("/login");

  const members = await prisma.user.findMany({
    where: { orgId: user.orgId },
    orderBy: { createdAt: "asc" },
    select: { id: true, name: true, email: true, role: true },
  });

  return (
    <main className="container">
      <h1>Team</h1>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Email</th>
            <th>Role</th>
          </tr>
        </thead>
        <tbody>
          {members.map((m) => (
            <tr key={m.id}>
              <td>{m.name ?? "—"}</td>
              <td>{m.email}</td>
              <td>
                <span className="badge">{m.role.toLowerCase()}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
