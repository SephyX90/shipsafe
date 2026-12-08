"use client";

import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/Button";
import { renderMarkdown } from "@/lib/markdown";

export type CommentItem = {
  id: string;
  body: string;
  createdAt: string;
  author: { id: string; name: string | null };
};

type CommentListProps = {
  comments: CommentItem[];
  currentUserId: string;
  canModerate: boolean;
};

export function CommentList({ comments, currentUserId, canModerate }: CommentListProps) {
  const router = useRouter();

  async function remove(id: string) {
    if (!window.confirm("Delete this comment?")) return;
    const res = await fetch(`/api/comments/${id}`, { method: "DELETE" });
    if (res.ok) router.refresh();
  }

  if (comments.length === 0) {
    return <p className="muted">No comments yet.</p>;
  }

  return (
    <ul className="comments">
      {comments.map((comment) => (
        <li key={comment.id} className="comment">
          <header>
            <strong>{comment.author.name ?? "Unnamed"}</strong>{" "}
            <time className="muted" dateTime={comment.createdAt}>
              {new Date(comment.createdAt).toLocaleString()}
            </time>
            {(comment.author.id === currentUserId || canModerate) && (
              <Button variant="ghost" onClick={() => remove(comment.id)}>
                Delete
              </Button>
            )}
          </header>
          <div className="prose" dangerouslySetInnerHTML={{ __html: renderMarkdown(comment.body) }} />
        </li>
      ))}
    </ul>
  );
}
