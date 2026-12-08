import Link from "next/link";
import { TaskStatusBadge } from "./TaskStatusBadge";

export type BoardTask = {
  id: string;
  projectId: string;
  title: string;
  status: string;
  dueDate: string | null;
  assignee: { id: string; name: string | null } | null;
  commentCount: number;
  attachmentCount: number;
};

type TaskCardProps = {
  task: BoardTask;
  selected: boolean;
  onToggle: (taskId: string) => void;
};

function formatDue(dueDate: string): string {
  return new Date(dueDate).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
}

export function TaskCard({ task, selected, onToggle }: TaskCardProps) {
  const overdue = task.dueDate !== null && task.status !== "DONE" && new Date(task.dueDate) < new Date();

  return (
    <article className={`task-card${selected ? " task-card-selected" : ""}`}>
      <input
        type="checkbox"
        checked={selected}
        onChange={() => onToggle(task.id)}
        aria-label={`Select ${task.title}`}
      />
      <div className="task-card-body">
        <Link href={`/projects/${task.projectId}/tasks/${task.id}`}>{task.title}</Link>
        <div className="task-card-meta">
          <TaskStatusBadge status={task.status} />
          {task.assignee && <span>{task.assignee.name ?? "Unnamed"}</span>}
          {task.dueDate && <span className={overdue ? "overdue" : undefined}>Due {formatDue(task.dueDate)}</span>}
          {task.commentCount > 0 && <span>{task.commentCount} comments</span>}
          {task.attachmentCount > 0 && <span>{task.attachmentCount} files</span>}
        </div>
      </div>
    </article>
  );
}
