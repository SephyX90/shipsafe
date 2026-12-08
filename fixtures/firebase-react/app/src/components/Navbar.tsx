import { Link } from "react-router-dom";
import { signOut } from "firebase/auth";
import { auth } from "../lib/firebase";
import { useAuth } from "../hooks/useAuth";

export default function Navbar() {
  const { user, profile } = useAuth();

  return (
    <nav className="navbar">
      <Link to="/">
        <strong>Stallhop</strong>
      </Link>
      {user ? (
        <>
          <Link to="/orders">Orders</Link>
          <Link to="/inbox">Messages</Link>
          <Link to="/members">Community</Link>
          {profile?.role === "admin" && <Link to="/admin">Admin</Link>}
          <Link to="/profile">{profile?.displayName || "Profile"}</Link>
          <button onClick={() => signOut(auth)}>Sign out</button>
        </>
      ) : (
        <Link to="/login">Sign in</Link>
      )}
    </nav>
  );
}
