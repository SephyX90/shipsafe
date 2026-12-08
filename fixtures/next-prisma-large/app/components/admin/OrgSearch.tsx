"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

type OrgResult = {
  id: string;
  name: string;
  slug: string;
  plan: string;
  createdAt: string;
  _count: { memberships: number; projects: number };
};

export function OrgSearch() {
  const [q, setQ] = useState("");
  const [results, setResults] = useState<OrgResult[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    const params = new URLSearchParams(q.trim() ? { q: q.trim() } : {});
    const res = await fetch(`/api/admin/orgs?${params.toString()}`);
    setLoading(false);
    if (!res.ok) {
      setError("Search failed");
      return;
    }
    const data = (await res.json()) as { orgs: OrgResult[] };
    setResults(data.orgs);
  }

  return (
    <div>
      <form onSubmit={onSubmit} className="form-row">
        <input placeholder="Workspace name or slug" value={q} onChange={(e) => setQ(e.target.value)} />
        <Button type="submit" disabled={loading}>
          {loading ? "Searching..." : "Search"}
        </Button>
      </form>
      {error && <p className="error">{error}</p>}
      {results && (
        <table className="table">
          <thead>
            <tr>
              <th>Workspace</th>
              <th>Plan</th>
              <th className="num">Members</th>
              <th className="num">Projects</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {results.map((org) => (
              <tr key={org.id}>
                <td>
                  <Link href={`/admin/orgs/${org.id}`}>{org.name}</Link> <span className="muted">{org.slug}</span>
                </td>
                <td>{org.plan}</td>
                <td className="num">{org._count.memberships}</td>
                <td className="num">{org._count.projects}</td>
                <td>{org.createdAt.slice(0, 10)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
