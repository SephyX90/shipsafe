import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import UpgradeButton from "@/components/UpgradeButton";

export default async function BillingPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const [{ data: profile }, { data: invoices }] = await Promise.all([
    supabase.from("profiles").select("plan").eq("id", user.id).single(),
    supabase
      .from("invoices")
      .select("id, amount_paid, currency, status, hosted_invoice_url, created_at")
      .eq("user_id", user.id)
      .order("created_at", { ascending: false }),
  ]);

  return (
    <div>
      <section className="card">
        <h2>Plan</h2>
        <p>You are on the {profile?.plan === "pro" ? "Pro" : "Free"} plan.</p>
        {profile?.plan !== "pro" && <UpgradeButton />}
      </section>

      <section className="card">
        <h2>Invoices</h2>
        {invoices?.length ? (
          <ul>
            {invoices.map((inv) => (
              <li key={inv.id}>
                {new Date(inv.created_at).toLocaleDateString()} ·{" "}
                {new Intl.NumberFormat("en-US", { style: "currency", currency: inv.currency }).format(inv.amount_paid / 100)} · {inv.status}
                {inv.hosted_invoice_url && (
                  <>
                    {" "}
                    · <a href={inv.hosted_invoice_url}>View</a>
                  </>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No invoices yet.</p>
        )}
      </section>
    </div>
  );
}
