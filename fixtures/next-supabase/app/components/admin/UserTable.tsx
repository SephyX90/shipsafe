"use client";

import { useEffect, useState } from "react";

type AdminUser = {
  id: string;
  email: string;
  display_name?: string | null;
  role?: string;
  plan?: string;
  last_sign_in_at?: string | null;
};

export default function UserTable() {
  const [page, setPage] = useState(1);
  const [users, setUsers] = useState<AdminUser[]>([]);

  useEffect(() => {
    fetch(`/api/admin/users?page=${page}`)
      .then((res) => res.json())
      .then((json) => setUsers(json.users ?? []));
  }, [page]);

  return (
    <section className="card">
      <h2>Members</h2>
      <table>
        <thead>
          <tr>
            <th>Email</th>
            <th>Name</th>
            <th>Role</th>
            <th>Plan</th>
            <th>Last sign-in</th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id}>
              <td>{u.email}</td>
              <td>{u.display_name ?? "-"}</td>
              <td>{u.role ?? "member"}</td>
              <td>{u.plan ?? "free"}</td>
              <td>{u.last_sign_in_at ? new Date(u.last_sign_in_at).toLocaleDateString() : "never"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="pager">
        <button disabled={page === 1} onClick={() => setPage((p) => p - 1)}>
          Previous
        </button>
        <button disabled={users.length < 50} onClick={() => setPage((p) => p + 1)}>
          Next
        </button>
      </div>
    </section>
  );
}
