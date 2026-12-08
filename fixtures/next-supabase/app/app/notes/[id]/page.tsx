import { notFound, redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import NoteViewer from "@/components/NoteViewer";
import NoteEditor from "@/components/NoteEditor";
import LinkPreview from "@/components/LinkPreview";

export default async function NotePage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ edit?: string }>;
}) {
  const { id } = await params;
  const { edit } = await searchParams;

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: note } = await supabase
    .from("notes")
    .select("id, title, body_html, updated_at")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();

  if (!note) notFound();

  if (edit === "1") {
    return (
      <>
        <NoteEditor id={note.id} initialTitle={note.title} initialBodyHtml={note.body_html} />
        <LinkPreview />
      </>
    );
  }

  return (
    <>
      <NoteViewer title={note.title} bodyHtml={note.body_html} updatedAt={note.updated_at} />
      <a href={`/notes/${note.id}?edit=1`}>Edit</a>
    </>
  );
}
