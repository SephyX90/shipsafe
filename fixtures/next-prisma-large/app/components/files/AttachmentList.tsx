"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/Button";

export type AttachmentItem = {
  id: string;
  filename: string;
  size: number;
  contentType: string;
  createdAt: string;
  taskTitle: string | null;
  uploadedBy: { id: string; name: string | null };
  downloadPath: string;
  canDelete: boolean;
};

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function AttachmentList({ attachments }: { attachments: AttachmentItem[] }) {
  const router = useRouter();
  const [removing, setRemoving] = useState<string | null>(null);

  async function remove(id: string) {
    if (!confirm("Delete this file?")) return;
    setRemoving(id);
    await fetch(`/api/attachments/${encodeURIComponent(id)}`, { method: "DELETE" });
    setRemoving(null);
    router.refresh();
  }

  if (attachments.length === 0) {
    return <p className="muted">No files yet.</p>;
  }

  return (
    <table className="table">
      <thead>
        <tr>
          <th>File</th>
          <th>Task</th>
          <th>Size</th>
          <th>Uploaded by</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {attachments.map((a) => (
          <tr key={a.id}>
            <td>
              <a href={a.downloadPath}>{a.filename}</a>
            </td>
            <td>{a.taskTitle ?? "—"}</td>
            <td>{formatSize(a.size)}</td>
            <td>
              {a.uploadedBy.name ?? "Unknown"} · {new Date(a.createdAt).toLocaleDateString()}
            </td>
            <td>
              {a.canDelete && (
                <Button variant="ghost" onClick={() => remove(a.id)} disabled={removing === a.id}>
                  Delete
                </Button>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
