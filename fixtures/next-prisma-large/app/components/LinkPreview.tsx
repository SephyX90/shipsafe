"use client";

import { useEffect, useState } from "react";

type Preview = { url: string; title: string | null };

export function LinkPreview({ url }: { url: string }) {
  const [preview, setPreview] = useState<Preview | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/unfurl", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: Preview | null) => {
        if (!cancelled && body) setPreview(body);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [url]);

  if (!preview?.title || !preview.url.startsWith("https://")) return null;

  return (
    <a className="link-preview" href={preview.url} target="_blank" rel="noopener noreferrer nofollow">
      <span className="link-preview-host">{new URL(preview.url).hostname}</span>
      <span className="link-preview-title">{preview.title}</span>
    </a>
  );
}
