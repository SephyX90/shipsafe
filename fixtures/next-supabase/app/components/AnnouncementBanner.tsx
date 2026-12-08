import DOMPurify from "isomorphic-dompurify";

type Announcement = {
  id: string;
  title: string;
  body_html: string;
};

export default function AnnouncementBanner({ announcement }: { announcement: Announcement }) {
  const html = DOMPurify.sanitize(announcement.body_html, {
    USE_PROFILES: { html: true },
  });

  return (
    <aside className="announcement" role="status">
      <strong>{announcement.title}</strong>
      <div className="announcement-body" dangerouslySetInnerHTML={{ __html: html }} />
    </aside>
  );
}
