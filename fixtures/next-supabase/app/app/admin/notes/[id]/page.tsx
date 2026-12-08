import { notFound } from "next/navigation";
import { getCurrentProfile } from "@/lib/auth";
import { createAdminClient } from "@/lib/supabase/admin";
import NoteViewer from "@/components/NoteViewer";

// Support view: opens a member's note when they report a problem with it.
export default async function AdminNotePage({ params }: { params: Promise<{ id: string }> }) {
  const profile = await getCurrentProfile();
  if (profile?.role !== "admin") notFound();

  const { id } = await params;
  const { data: note } = await createAdminClient()
    .from("notes")
    .select("id, user_id, title, body_html, updated_at")
    .eq("id", id)
    .single();

  if (!note) notFound();

  return (
    <div>
      <p className="muted">Owner: {note.user_id}</p>
      <NoteViewer title={note.title} bodyHtml={note.body_html} updatedAt={note.updated_at} />
    </div>
  );
}
