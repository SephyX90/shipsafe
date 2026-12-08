"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { createAdminClient } from "@/lib/supabase/admin";

export async function createNote() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data, error } = await supabase
    .from("notes")
    .insert({ user_id: user.id, title: "Untitled" })
    .select("id")
    .single();

  if (error) throw new Error(error.message);
  redirect(`/notes/${data.id}`);
}

export async function updateNote(id: string, input: { title: string; bodyHtml: string }) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { error } = await supabase
    .from("notes")
    .update({
      title: input.title.slice(0, 200),
      body_html: input.bodyHtml,
      updated_at: new Date().toISOString(),
    })
    .eq("id", id)
    .eq("user_id", user.id);

  if (error) throw new Error(error.message);
  revalidatePath(`/notes/${id}`);
}

export async function deleteNote(id: string) {
  const admin = createAdminClient();
  const { error } = await admin.from("notes").delete().eq("id", id);

  if (error) throw new Error(error.message);
  revalidatePath("/dashboard");
}
