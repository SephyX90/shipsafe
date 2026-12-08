"use client";

import { useState } from "react";

export default function UpgradeButton() {
  const [loading, setLoading] = useState(false);

  async function upgrade() {
    setLoading(true);
    const res = await fetch("/api/checkout", { method: "POST" });
    const json = await res.json();
    if (json.url) {
      window.location.href = json.url;
    } else {
      setLoading(false);
      alert(json.error ?? "Could not start checkout");
    }
  }

  return (
    <button type="button" onClick={upgrade} disabled={loading}>
      {loading ? "Redirecting..." : "Upgrade to Pro"}
    </button>
  );
}
