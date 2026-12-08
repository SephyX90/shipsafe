"use client";

import { useEffect, useState } from "react";
import { sanitizeHtml } from "@/lib/sanitize";

type Announcement = {
  id: string;
  title: string;
  bodyHtml: string;
};

const DISMISSED_KEY = "cadence:dismissed-announcements";

function readDismissed(): string[] {
  try {
    return JSON.parse(window.localStorage.getItem(DISMISSED_KEY) ?? "[]");
  } catch {
    return [];
  }
}

export function AnnouncementBanner() {
  const [announcement, setAnnouncement] = useState<Announcement | null>(null);

  useEffect(() => {
    fetch("/api/announcements")
      .then((res) => (res.ok ? res.json() : { announcements: [] }))
      .then((body: { announcements: Announcement[] }) => {
        const dismissed = readDismissed();
        setAnnouncement(body.announcements.find((item) => !dismissed.includes(item.id)) ?? null);
      });
  }, []);

  if (!announcement) return null;

  function dismiss() {
    if (!announcement) return;
    window.localStorage.setItem(DISMISSED_KEY, JSON.stringify([...readDismissed(), announcement.id]));
    setAnnouncement(null);
  }

  return (
    <aside className="announcement" role="status">
      <strong>{announcement.title}</strong>
      <div className="prose" dangerouslySetInnerHTML={{ __html: sanitizeHtml(announcement.bodyHtml) }} />
      <button type="button" className="btn btn-ghost" onClick={dismiss} aria-label="Dismiss announcement">
        Dismiss
      </button>
    </aside>
  );
}
