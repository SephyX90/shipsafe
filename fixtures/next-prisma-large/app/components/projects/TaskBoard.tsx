"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { BulkActionsBar } from "./BulkActionsBar";
import { TaskCard, type BoardTask } from "./TaskCard";
import { STATUS_OPTIONS } from "./TaskStatusBadge";

type TaskBoardProps = {
  tasks: BoardTask[];
  members: { id: string; name: string | null }[];
};

export function TaskBoard({ tasks, members }: TaskBoardProps) {
  const router = useRouter();
  const [selected, setSelected] = useState<string[]>([]);

  function toggle(taskId: string) {
    setSelected((current) =>
      current.includes(taskId) ? current.filter((id) => id !== taskId) : [...current, taskId],
    );
  }

  function afterBulkAction() {
    setSelected([]);
    router.refresh();
  }

  return (
    <div>
      <BulkActionsBar selectedIds={selected} members={members} onDone={afterBulkAction} />
      <div className="board">
        {STATUS_OPTIONS.map((column) => {
          const columnTasks = tasks.filter((task) => task.status === column.value);
          return (
            <section key={column.value} className="board-column">
              <h3>
                {column.label} <span className="muted">{columnTasks.length}</span>
              </h3>
              {columnTasks.map((task) => (
                <TaskCard key={task.id} task={task} selected={selected.includes(task.id)} onToggle={toggle} />
              ))}
            </section>
          );
        })}
      </div>
    </div>
  );
}
