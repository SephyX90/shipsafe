"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

type WorkspaceOption = { id: string; name: string };

type WorkspaceSwitcherProps = {
  workspaces: WorkspaceOption[];
  currentId: string;
};

export function WorkspaceSwitcher({ workspaces, currentId }: WorkspaceSwitcherProps) {
  const router = useRouter();
  const [value, setValue] = useState(currentId);
  const [pending, setPending] = useState(false);

  async function onChange(orgId: string) {
    setValue(orgId);
    setPending(true);
    const res = await fetch("/api/session/switch-org", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId }),
    });
    setPending(false);
    if (!res.ok) {
      setValue(currentId);
      return;
    }
    router.refresh();
  }

  if (workspaces.length < 2) return null;

  return (
    <label className="workspace-switcher">
      Workspace
      <select value={value} disabled={pending} onChange={(e) => onChange(e.target.value)}>
        {workspaces.map((workspace) => (
          <option key={workspace.id} value={workspace.id}>
            {workspace.name}
          </option>
        ))}
      </select>
    </label>
  );
}
