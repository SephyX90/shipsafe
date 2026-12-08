"use client";

import { useEffect, useState } from "react";

export default function SettingsPage() {
  const [displayName, setDisplayName] = useState("");
  const [avatarUrl, setAvatarUrl] = useState("");
  const [status, setStatus] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/profile")
      .then((res) => res.json())
      .then(({ profile }) => {
        setDisplayName(profile?.display_name ?? "");
        setAvatarUrl(profile?.avatar_url ?? "");
      });
  }, []);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/profile", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ display_name: displayName, avatar_url: avatarUrl || null }),
    });
    setStatus(res.ok ? "Saved" : "Could not save");
  }

  return (
    <form onSubmit={save} className="card">
      <h1>Settings</h1>
      <label>
        Display name
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
      </label>
      <label>
        Avatar URL
        <input value={avatarUrl} onChange={(e) => setAvatarUrl(e.target.value)} />
      </label>
      <button type="submit">Save</button>
      {status && <p className="muted">{status}</p>}
    </form>
  );
}
