"use client";

import { use, useEffect, useState } from "react";

type Document = {
  id: string;
  title: string;
  content: string;
  word_count: number;
  updated_at: string;
};

export default function DocumentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [doc, setDoc] = useState<Document | null>(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    fetch(`/api/documents/${id}`)
      .then(async (res) => {
        if (!res.ok) {
          setMissing(true);
          return;
        }
        const json = await res.json();
        setDoc(json.document);
      });
  }, [id]);

  if (missing) return <p>Document not found.</p>;
  if (!doc) return <p className="muted">Loading...</p>;

  return (
    <article className="document">
      <h1>{doc.title}</h1>
      <p className="muted">
        {doc.word_count} words · updated {new Date(doc.updated_at).toLocaleDateString()}
      </p>
      <div className="document-content" style={{ whiteSpace: "pre-wrap" }}>
        {doc.content}
      </div>
    </article>
  );
}
