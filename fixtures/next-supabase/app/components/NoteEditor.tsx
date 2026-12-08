"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { updateNote, deleteNote } from "@/app/notes/actions";

type NoteEditorProps = {
  id: string;
  initialTitle: string;
  initialBodyHtml: string;
};

export default function NoteEditor({ id, initialTitle, initialBodyHtml }: NoteEditorProps) {
  const router = useRouter();
  const [title, setTitle] = useState(initialTitle);
  const [bodyHtml, setBodyHtml] = useState(initialBodyHtml);
  const [pending, startTransition] = useTransition();

  function save() {
    startTransition(async () => {
      await updateNote(id, { title, bodyHtml });
      router.refresh();
    });
  }

  function remove() {
    if (!confirm("Delete this note?")) return;
    startTransition(async () => {
      await deleteNote(id);
      router.push("/dashboard");
    });
  }

  return (
    <form className="note-editor" onSubmit={(e) => { e.preventDefault(); save(); }}>
      <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Title" />
      <textarea
        value={bodyHtml}
        onChange={(e) => setBodyHtml(e.target.value)}
        rows={16}
        placeholder="Write something..."
      />
      <div className="actions">
        <button type="submit" disabled={pending}>
          {pending ? "Saving..." : "Save"}
        </button>
        <button type="button" className="danger" onClick={remove} disabled={pending}>
          Delete
        </button>
      </div>
    </form>
  );
}
