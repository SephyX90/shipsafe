"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

export type TokenRow = {
  id: string;
  name: string;
  orgId: string | null;
  scopes: string[];
  lastUsedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
};

type TokenListProps = {
  tokens: TokenRow[];
  canCreateWorkspaceTokens: boolean;
};

const SCOPES = ["read", "write"] as const;

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleDateString() : "Never";
}

export function TokenList({ tokens, canCreateWorkspaceTokens }: TokenListProps) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read"]);
  const [workspace, setWorkspace] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function toggleScope(scope: string) {
    setScopes((current) => (current.includes(scope) ? current.filter((s) => s !== scope) : [...current, scope]));
  }

  async function onCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const res = await fetch("/api/account/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, scopes, workspace }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(body.error ?? "Could not create the token");
      return;
    }
    setCreated(body.token);
    setName("");
    router.refresh();
  }

  async function onRevoke(id: string) {
    if (!confirm("Revoke this token? Anything using it will stop working.")) return;
    const res = await fetch(`/api/account/tokens/${id}`, { method: "DELETE" });
    if (res.ok) router.refresh();
  }

  return (
    <>
      {created && (
        <div className="notice">
          <p>Copy your new token now. You will not be able to see it again.</p>
          <code>{created}</code>
        </div>
      )}

      <form className="form" onSubmit={onCreate}>
        <label>
          Token name
          <input required maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <fieldset>
          <legend>Scopes</legend>
          {SCOPES.map((scope) => (
            <label key={scope}>
              <input type="checkbox" checked={scopes.includes(scope)} onChange={() => toggleScope(scope)} />
              {scope}
            </label>
          ))}
        </fieldset>
        {canCreateWorkspaceTokens && (
          <label>
            <input type="checkbox" checked={workspace} onChange={(e) => setWorkspace(e.target.checked)} />
            Workspace token (acts on this workspace only)
          </label>
        )}
        {error && <p className="form-error">{error}</p>}
        <Button type="submit" disabled={scopes.length === 0}>
          Create token
        </Button>
      </form>

      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Scopes</th>
            <th>Last used</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {tokens.map((token) => (
            <tr key={token.id}>
              <td>{token.name}</td>
              <td>{token.orgId ? "Workspace" : "Personal"}</td>
              <td>{token.scopes.join(", ")}</td>
              <td>{formatDate(token.lastUsedAt)}</td>
              <td>
                <Button variant="ghost" onClick={() => onRevoke(token.id)}>
                  Revoke
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
