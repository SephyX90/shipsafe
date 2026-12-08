type NoteViewerProps = {
  title: string;
  bodyHtml: string;
  updatedAt: string;
};

export default function NoteViewer({ title, bodyHtml, updatedAt }: NoteViewerProps) {
  return (
    <article className="note">
      <header className="note-header">
        <h1>{title}</h1>
        <time dateTime={updatedAt}>
          Edited {new Date(updatedAt).toLocaleString()}
        </time>
      </header>
      <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
    </article>
  );
}
