import Link from "next/link";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { createNote } from "@/app/notes/actions";
import AnnouncementBanner from "@/components/AnnouncementBanner";

export default async function DashboardPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const [{ data: summary }, { data: notes }, { data: documents }, { data: announcements }] =
    await Promise.all([
      supabase.rpc("workspace_summary").single(),
      supabase
        .from("notes")
        .select("id, title, updated_at")
        .eq("user_id", user.id)
        .order("updated_at", { ascending: false })
        .limit(20),
      supabase.rpc("documents_for_user", { target_user: user.id }).limit(20),
      supabase
        .from("announcements")
        .select("id, title, body_html")
        .order("published_at", { ascending: false })
        .limit(1),
    ]);

  const counts = summary as { note_count: number; document_count: number; project_count: number } | null;

  return (
    <div>
      {announcements?.[0] && <AnnouncementBanner announcement={announcements[0]} />}

      <p className="muted">
        {counts?.note_count ?? 0} notes · {counts?.document_count ?? 0} documents ·{" "}
        {counts?.project_count ?? 0} projects
      </p>

      <section className="card">
        <h2>Notes</h2>
        <form action={createNote}>
          <button type="submit">New note</button>
        </form>
        <ul>
          {notes?.map((n) => (
            <li key={n.id}>
              <Link href={`/notes/${n.id}`}>{n.title}</Link>
            </li>
          ))}
        </ul>
      </section>

      <section className="card">
        <h2>Documents</h2>
        <ul>
          {documents?.map((d: { id: string; title: string }) => (
            <li key={d.id}>
              <Link href={`/documents/${d.id}`}>{d.title}</Link>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
