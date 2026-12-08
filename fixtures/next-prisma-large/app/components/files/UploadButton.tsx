"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { Button } from "@/components/ui/Button";

type UploadButtonProps = {
  tasks: { id: string; title: string }[];
};

const ACCEPT = ".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.csv,.zip,.docx,.xlsx,.pptx";

export function UploadButton({ tasks }: UploadButtonProps) {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [taskId, setTaskId] = useState(tasks[0]?.id ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function upload(file: File) {
    setBusy(true);
    setError(null);
    const form = new FormData();
    form.set("taskId", taskId);
    form.set("file", file);

    const res = await fetch("/api/attachments", { method: "POST", body: form });
    setBusy(false);
    if (input.current) input.current.value = "";

    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Upload failed");
      return;
    }
    router.refresh();
  }

  if (tasks.length === 0) {
    return <p className="muted">Add a task to this project before uploading files.</p>;
  }

  return (
    <div className="upload">
      <select value={taskId} onChange={(e) => setTaskId(e.target.value)} aria-label="Task">
        {tasks.map((task) => (
          <option key={task.id} value={task.id}>
            {task.title}
          </option>
        ))}
      </select>
      <input
        ref={input}
        type="file"
        accept={ACCEPT}
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) void upload(file);
        }}
      />
      <Button onClick={() => input.current?.click()} disabled={busy}>
        {busy ? "Uploading…" : "Upload file"}
      </Button>
      {error && <p className="error">{error}</p>}
    </div>
  );
}
