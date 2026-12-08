import { useState } from "react";
import { doc, updateDoc } from "firebase/firestore";
import { ref, uploadBytes } from "firebase/storage";
import { db, storage } from "../lib/firebase";
import { importImageFromUrl } from "../lib/api";
import StorageImage from "./StorageImage";

interface Props {
  uid: string;
  photoPath: string | null | undefined;
}

export default function AvatarUpload({ uid, photoPath }: Props) {
  const [link, setLink] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleFile(file: File) {
    setError(null);
    if (file.size >= 2 * 1024 * 1024) {
      setError("Please choose an image under 2 MB.");
      return;
    }
    const path = `avatars/${uid}/avatar-${Date.now()}`;
    await uploadBytes(ref(storage, path), file, { contentType: file.type });
    await updateDoc(doc(db, "users", uid), { photoPath: path });
  }

  async function handleLink() {
    setError(null);
    try {
      await importImageFromUrl({ url: link });
      setLink("");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div>
      <StorageImage path={photoPath} alt="Avatar" width={96} />
      <input type="file" accept="image/*" onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])} />
      <div>
        <input value={link} onChange={(e) => setLink(e.target.value)} placeholder="Or paste an image link" />
        <button onClick={handleLink} disabled={!link}>
          Import
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
    </div>
  );
}
