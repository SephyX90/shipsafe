"use client";

import type { Role } from "@prisma/client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/Button";

export type MemberRow = {
  id: string;
  role: Role;
  createdAt: string;
  user: { id: string; name: string | null; email: string };
};

type MemberTableProps = {
  members: MemberRow[];
  viewerId: string;
  viewerRole: Role;
};

const LABELS: Record<Role, string> = { OWNER: "Owner", ADMIN: "Admin", MEMBER: "Member" };

export function MemberTable({ members, viewerId, viewerRole }: MemberTableProps) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const canManage = viewerRole === "OWNER" || viewerRole === "ADMIN";
  const roleOptions: Role[] = viewerRole === "OWNER" ? ["OWNER", "ADMIN", "MEMBER"] : ["ADMIN", "MEMBER"];

  async function send(url: string, init: RequestInit) {
    setError(null);
    const res = await fetch(url, { ...init, headers: { "Content-Type": "application/json" } });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Something went wrong");
      return;
    }
    router.refresh();
  }

  return (
    <>
      {error && <p className="form-error">{error}</p>}
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Email</th>
            <th>Role</th>
            {canManage && <th />}
          </tr>
        </thead>
        <tbody>
          {members.map((member) => {
            const editable = canManage && (member.role !== "OWNER" || viewerRole === "OWNER");
            return (
              <tr key={member.id}>
                <td>
                  {member.user.name ?? "—"}
                  {member.user.id === viewerId && " (you)"}
                </td>
                <td>{member.user.email}</td>
                <td>
                  {editable ? (
                    <select
                      value={member.role}
                      onChange={(e) =>
                        send(`/api/org/members/${member.id}`, {
                          method: "PATCH",
                          body: JSON.stringify({ role: e.target.value }),
                        })
                      }
                    >
                      {roleOptions.map((role) => (
                        <option key={role} value={role}>
                          {LABELS[role]}
                        </option>
                      ))}
                    </select>
                  ) : (
                    LABELS[member.role]
                  )}
                </td>
                {canManage && (
                  <td>
                    {editable && member.user.id !== viewerId && (
                      <Button
                        variant="danger"
                        onClick={() => {
                          if (confirm(`Remove ${member.user.email} from the workspace?`)) {
                            send(`/api/org/members/${member.id}`, { method: "DELETE" });
                          }
                        }}
                      >
                        Remove
                      </Button>
                    )}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}
