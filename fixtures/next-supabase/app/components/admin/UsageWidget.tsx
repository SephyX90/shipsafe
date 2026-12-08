"use client";

import { useEffect, useMemo, useState } from "react";
import { createClient } from "@supabase/supabase-js";

type Usage = {
  members: number;
  proMembers: number;
  notes: number;
  documents: number;
};

export default function UsageWidget() {
  const supabase = useMemo(
    () =>
      createClient(
        process.env.NEXT_PUBLIC_SUPABASE_URL!,
        process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
      ),
    []
  );
  const [usage, setUsage] = useState<Usage | null>(null);

  useEffect(() => {
    async function load() {
      const [members, proMembers, notes, documents] = await Promise.all([
        supabase.from("profiles").select("id", { count: "exact", head: true }),
        supabase.from("profiles").select("id", { count: "exact", head: true }).eq("plan", "pro"),
        supabase.from("notes").select("id", { count: "exact", head: true }),
        supabase.from("documents").select("id", { count: "exact", head: true }),
      ]);

      setUsage({
        members: members.count ?? 0,
        proMembers: proMembers.count ?? 0,
        notes: notes.count ?? 0,
        documents: documents.count ?? 0,
      });
    }

    load();
    const timer = setInterval(load, 60_000);
    return () => clearInterval(timer);
  }, [supabase]);

  if (!usage) return <p className="muted">Loading usage...</p>;

  return (
    <section className="card usage">
      <h2>Usage</h2>
      <dl>
        <dt>Members</dt>
        <dd>{usage.members}</dd>
        <dt>Pro members</dt>
        <dd>{usage.proMembers}</dd>
        <dt>Notes</dt>
        <dd>{usage.notes}</dd>
        <dt>Documents</dt>
        <dd>{usage.documents}</dd>
      </dl>
    </section>
  );
}
