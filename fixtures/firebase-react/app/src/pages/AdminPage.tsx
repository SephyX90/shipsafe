import { useEffect, useState } from "react";
import { collection, getDocs, orderBy, query } from "firebase/firestore";
import { useAuth } from "../hooks/useAuth";
import { banUser, deleteUserAccount, setUserRole } from "../lib/api";
import { db } from "../lib/firebase";

interface Report {
  id: string;
  reporterId: string;
  targetUid: string;
  reason: string;
}

export default function AdminPage() {
  const { profile } = useAuth();
  const [reports, setReports] = useState<Report[]>([]);
  const [uid, setUid] = useState("");
  const [role, setRole] = useState("seller");
  const [status, setStatus] = useState<string | null>(null);

  useEffect(() => {
    if (profile?.role !== "admin") return;
    getDocs(query(collection(db, "reports"), orderBy("createdAt", "desc"))).then((snap) =>
      setReports(snap.docs.map((d) => ({ id: d.id, ...d.data() }) as Report)),
    );
  }, [profile?.role]);

  if (profile?.role !== "admin") return <p>Admins only.</p>;

  async function run(label: string, action: () => Promise<unknown>) {
    setStatus(null);
    try {
      await action();
      setStatus(`${label}: done`);
    } catch (err) {
      setStatus(`${label}: ${(err as Error).message}`);
    }
  }

  return (
    <section>
      <h1>Admin</h1>
      <div className="card">
        <input value={uid} onChange={(e) => setUid(e.target.value)} placeholder="User ID" />
        <select value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="member">Member</option>
          <option value="seller">Seller</option>
          <option value="admin">Admin</option>
        </select>
        <button onClick={() => run("Set role", () => setUserRole({ uid, role }))}>Set role</button>
        <button onClick={() => run("Ban", () => banUser({ uid, reason: "Violation of marketplace terms" }))}>Ban</button>
        <button onClick={() => run("Delete", () => deleteUserAccount(uid))}>Delete account</button>
        {status && <p>{status}</p>}
      </div>
      <h2>Reports</h2>
      <ul>
        {reports.map((r) => (
          <li key={r.id}>
            {r.targetUid}: {r.reason}
          </li>
        ))}
      </ul>
    </section>
  );
}
