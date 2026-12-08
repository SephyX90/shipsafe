import { useEffect, useState, type FormEvent } from "react";
import { doc, setDoc } from "firebase/firestore";
import AvatarUpload from "../components/AvatarUpload";
import { useAuth } from "../hooks/useAuth";
import { db } from "../lib/firebase";
import type { Address } from "../lib/types";

export default function ProfilePage() {
  const { user, profile } = useAuth();
  const [displayName, setDisplayName] = useState("");
  const [phone, setPhone] = useState("");
  const [address, setAddress] = useState<Address>({ line1: "", city: "", postalCode: "", country: "" });
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!profile) return;
    setDisplayName(profile.displayName ?? "");
    setPhone(profile.phone ?? "");
    if (profile.address) setAddress(profile.address);
  }, [profile]);

  if (!user) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!user) return;
    await setDoc(doc(db, "users", user.uid), { displayName, phone, address }, { merge: true });
    setSaved(true);
  }

  return (
    <section>
      <h1>Your profile</h1>
      <AvatarUpload uid={user.uid} photoPath={profile?.photoPath} />
      <form onSubmit={handleSubmit} className="card">
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Display name" />
        <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="Phone" />
        <input value={address.line1} onChange={(e) => setAddress({ ...address, line1: e.target.value })} placeholder="Address" />
        <input value={address.city} onChange={(e) => setAddress({ ...address, city: e.target.value })} placeholder="City" />
        <input
          value={address.postalCode}
          onChange={(e) => setAddress({ ...address, postalCode: e.target.value })}
          placeholder="Postal code"
        />
        <input value={address.country} onChange={(e) => setAddress({ ...address, country: e.target.value })} placeholder="Country" />
        <button type="submit">Save</button>
        {saved && <span>Saved</span>}
      </form>
    </section>
  );
}
