import { useEffect, useState } from "react";
import StorageImage from "../components/StorageImage";
import { listMembers } from "../lib/api";
import type { Member } from "../lib/types";

export default function MembersPage() {
  const [members, setMembers] = useState<Member[]>([]);

  useEffect(() => {
    listMembers().then((res) => setMembers(res.data));
  }, []);

  return (
    <section>
      <h1>Community</h1>
      <div className="grid">
        {members.map((m) => (
          <div key={m.uid} className="card">
            <StorageImage path={m.photoPath} alt={m.displayName} width={64} />
            <h3>{m.displayName}</h3>
            {m.role === "seller" && <span>Seller</span>}
          </div>
        ))}
      </div>
    </section>
  );
}
