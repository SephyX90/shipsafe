import { useState, type FormEvent } from "react";
import { addDoc, collection, serverTimestamp } from "firebase/firestore";
import { ref, uploadBytes } from "firebase/storage";
import { db, storage } from "../lib/firebase";

interface Props {
  conversationId: string;
  senderId: string;
}

export default function ChatInput({ conversationId, senderId }: Props) {
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [sending, setSending] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!text.trim() && !file) return;
    setSending(true);
    try {
      let attachmentPath: string | undefined;
      if (file) {
        attachmentPath = `uploads/${conversationId}/${Date.now()}-${file.name}`;
        await uploadBytes(ref(storage, attachmentPath), file, { contentType: file.type });
      }
      await addDoc(collection(db, "messages"), {
        conversationId,
        senderId,
        text: text.trim(),
        ...(attachmentPath ? { attachmentPath } : {}),
        createdAt: serverTimestamp(),
      });
      setText("");
      setFile(null);
    } finally {
      setSending(false);
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={2} placeholder="Write a message" />
      <input type="file" accept="image/*" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      <button type="submit" disabled={sending}>
        Send
      </button>
    </form>
  );
}
