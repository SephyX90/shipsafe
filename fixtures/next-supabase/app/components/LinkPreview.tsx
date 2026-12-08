"use client";

import { useState } from "react";

type Preview = { url: string; title: string | null; description: string | null };

export default function LinkPreview() {
  const [url, setUrl] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    const res = await fetch("/api/link-preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const json = await res.json();
    if (!res.ok) {
      setError(json.error ?? "Preview failed");
      setPreview(null);
      return;
    }
    setPreview(json);
  }

  return (
    <div className="link-preview">
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="Paste a link" />
      <button type="button" onClick={load}>
        Preview
      </button>
      {error && <p className="error">{error}</p>}
      {preview && (
        <div className="card">
          <strong>{preview.title ?? preview.url}</strong>
          {preview.description && <p>{preview.description}</p>}
        </div>
      )}
    </div>
  );
}
