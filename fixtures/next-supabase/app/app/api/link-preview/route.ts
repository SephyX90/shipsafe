import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

function matchMeta(html: string, pattern: RegExp) {
  return html.match(pattern)?.[1]?.trim() ?? null;
}

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { data: profile } = await supabase
    .from("profiles")
    .select("plan")
    .eq("id", user.id)
    .single();

  if (profile?.plan !== "pro") {
    return NextResponse.json({ error: "Link previews are a Pro feature" }, { status: 402 });
  }

  const { url } = await request.json();
  if (typeof url !== "string" || url.length === 0) {
    return NextResponse.json({ error: "url is required" }, { status: 400 });
  }

  let res: Response;
  try {
    res = await fetch(url, {
      headers: { "User-Agent": "InkwellPreview/1.0" },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return NextResponse.json({ error: "Could not reach that link" }, { status: 502 });
  }

  const html = await res.text();

  return NextResponse.json({
    url,
    status: res.status,
    title: matchMeta(html, /<title[^>]*>([^<]*)<\/title>/i),
    description: matchMeta(html, /<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i),
    body: html.slice(0, 2000),
  });
}
