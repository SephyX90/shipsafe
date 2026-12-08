import { useEffect, useState } from "react";
import { getDownloadURL, ref } from "firebase/storage";
import { storage } from "../lib/firebase";

interface Props {
  path: string | null | undefined;
  alt: string;
  width?: number;
}

export default function StorageImage({ path, alt, width }: Props) {
  const [src, setSrc] = useState<string | null>(null);

  useEffect(() => {
    if (!path) return;
    getDownloadURL(ref(storage, path))
      .then(setSrc)
      .catch(() => setSrc(null));
  }, [path]);

  if (!src) return <div style={{ width, height: width, background: "#eee" }} />;
  return <img src={src} alt={alt} width={width} />;
}
