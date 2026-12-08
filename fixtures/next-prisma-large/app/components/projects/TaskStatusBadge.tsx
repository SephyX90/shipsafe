export const STATUS_OPTIONS = [
  { value: "BACKLOG", label: "Backlog" },
  { value: "OPEN", label: "Open" },
  { value: "IN_PROGRESS", label: "In progress" },
  { value: "DONE", label: "Done" },
] as const;

export type TaskStatusName = (typeof STATUS_OPTIONS)[number]["value"];

export function statusLabel(status: string): string {
  return STATUS_OPTIONS.find((option) => option.value === status)?.label ?? status;
}

export function TaskStatusBadge({ status }: { status: string }) {
  return <span className={`badge badge-${status.toLowerCase().replace("_", "-")}`}>{statusLabel(status)}</span>;
}
