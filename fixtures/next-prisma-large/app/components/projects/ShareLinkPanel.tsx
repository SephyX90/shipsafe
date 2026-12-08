"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";

type ShareLink = {
  id: string;
  expiresAt: string | null;
  createdAt: string;
  createdBy: { id: string; name: string | null };
};

type ShareLinkPanelProps = {
  projectId: string;
  canManage: boolean;
};

const EXPIRY_CHOICES = [
  { label: "Never", days: null },
  { label: "7 days", days: 7 },
  { label: "30 days", days: 30 },
  { label: "90 days", days: 90 },
];

function formatDate(value: string): string {
  return new Date(value).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function ShareLinkPanel({ projectId, canManage }: ShareLinkPanelProps) {
  const [links, setLinks] = useState<ShareLink[]>([]);
  const [expiry, setExpiry] = useState<number | null>(30);
  const [newUrl, setNewUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await fetch(`/api/projects/${projectId}/share`);
    if (res.ok) setLinks((await res.json()).links);
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function create() {
    setError(null);
    const res = await fetch(`/api/projects/${projectId}/share`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expiresInDays: expiry }),
    });
    if (!res.ok) {
      setError("Could not create a share link");
      return;
    }
    const { link } = await res.json();
    setNewUrl(link.url);
    await load();
  }

  async function revoke(id: string) {
    const res = await fetch(`/api/projects/${projectId}/share?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok) await load();
  }

  return (
    <Card title="Share links">
      <p className="muted">Anyone with a link can see this project&apos;s name, description and tasks.</p>

      {newUrl && (
        <div className="notice">
          <p>Copy this link now. It will not be shown again.</p>
          <input readOnly value={newUrl} onFocus={(e) => e.currentTarget.select()} />
        </div>
      )}

      {links.length === 0 ? (
        <p className="muted">No active links.</p>
      ) : (
        <ul className="share-links">
          {links.map((link) => (
            <li key={link.id}>
              Created {formatDate(link.createdAt)} by {link.createdBy.name ?? "a teammate"}
              {" · "}
              {link.expiresAt ? `expires ${formatDate(link.expiresAt)}` : "no expiry"}
              {canManage && (
                <Button variant="ghost" onClick={() => revoke(link.id)}>
                  Revoke
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}

      {canManage && (
        <div className="form-row">
          <select
            value={expiry === null ? "" : String(expiry)}
            onChange={(e) => setExpiry(e.target.value ? Number(e.target.value) : null)}
            aria-label="Link expiry"
          >
            {EXPIRY_CHOICES.map((choice) => (
              <option key={choice.label} value={choice.days === null ? "" : String(choice.days)}>
                {choice.label}
              </option>
            ))}
          </select>
          <Button onClick={create}>Create link</Button>
        </div>
      )}
      {error && <p className="error">{error}</p>}
    </Card>
  );
}
