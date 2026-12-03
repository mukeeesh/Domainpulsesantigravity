import { createClient } from "npm:@supabase/supabase-js@2.57.4";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

interface ResendError {
  message?: string;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const resendKey = Deno.env.get("RESEND_API_KEY");
    if (!resendKey) {
      return new Response(
        JSON.stringify({ sent: false, error: "Email service is not configured (missing RESEND_API_KEY)" }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return new Response(
        JSON.stringify({ sent: false, error: "Please sign in again to test your alert email." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const admin = createClient(supabaseUrl, serviceRoleKey);

    let user: { id: string; email?: string | null } | null = null;
    try {
      const { data: userData, error: authErr } = await admin.auth.getUser(token);
      if (!authErr && userData?.user?.id) {
        user = { id: userData.user.id, email: userData.user.email ?? null };
      }
    } catch { /* fall through */ }
    if (!user && anonKey) {
      const authResp = await fetch(`${supabaseUrl}/auth/v1/user`, {
        headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(5000),
      });
      if (authResp.ok) {
        const u = await authResp.json() as { id?: unknown; email?: string | null };
        if (typeof u?.id === "string" && u.id) user = { id: u.id, email: u.email ?? null };
      }
    }
    if (!user) {
      return new Response(
        JSON.stringify({ sent: false, error: "Invalid session. Please sign in again." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const userClient = anonKey
      ? createClient(supabaseUrl, anonKey, {
          global: { headers: { Authorization: `Bearer ${token}` } },
          auth: { autoRefreshToken: false, persistSession: false },
        })
      : admin;

    let reqBody: { email?: unknown; domain_id?: unknown } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { email?: unknown; domain_id?: unknown };
    } catch { /* empty body allowed */ }

    const domainId = typeof reqBody.domain_id === "string" && reqBody.domain_id.trim()
      ? reqBody.domain_id.trim()
      : null;
    const requestedEmail = typeof reqBody.email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(reqBody.email.trim())
      ? reqBody.email.trim().toLowerCase()
      : null;

    let domainName: string | null = null;
    let domainAlertEmail: string | null = null;
    if (domainId) {
      let { data: domRow, error: domErr } = await admin
        .from("domains")
        .select("name, alert_email")
        .eq("id", domainId)
        .eq("user_id", user.id)
        .maybeSingle();
      if (domErr && userClient !== admin) {
        ({ data: domRow } = await userClient
          .from("domains")
          .select("name, alert_email")
          .eq("id", domainId)
          .eq("user_id", user.id)
          .maybeSingle());
      }
      domainName = (domRow as { name?: string; alert_email?: string | null } | null)?.name ?? null;
      domainAlertEmail = (domRow as { name?: string; alert_email?: string | null } | null)?.alert_email ?? null;
    }

    let { data: profileRow, error: profErr } = await admin
      .from("profiles")
      .select("alert_email, email, email_alerts_enabled")
      .eq("id", user.id)
      .maybeSingle();
    if (profErr && userClient !== admin) {
      ({ data: profileRow } = await userClient
        .from("profiles")
        .select("alert_email, email, email_alerts_enabled")
        .eq("id", user.id)
        .maybeSingle());
    }
    const profileTyped = profileRow as { alert_email?: string | null; email?: string | null; email_alerts_enabled?: boolean | null } | null;
    const profileAlertEmail = profileTyped?.alert_email ?? null;
    const recipient = requestedEmail || domainAlertEmail || profileAlertEmail || profileTyped?.email || user.email || null;
    const subject = domainName
      ? `Alert email confirmed for ${domainName} — Domain Monitor`
      : "Alert email confirmed — Domain Monitor";

    if (!recipient) {
      return new Response(
        JSON.stringify({ sent: false, delivery_status: "not_configured", error: "No alert email is saved yet" }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const scopeLabel = domainName
      ? `<strong>${domainName}</strong>`
      : "your monitored domains in this console";

    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: Deno.env.get("RESEND_FROM_EMAIL") ?? "Domain Monitor <onboarding@resend.dev>",
        to: [recipient],
        subject,
        html: `<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px">
          <h2 style="color:#0f172a">Alert email confirmed</h2>
          <p style="color:#334155;font-size:14px;line-height:1.6">
            Uptime alerts and brand abuse findings for ${scopeLabel}
            will be sent to <strong>${recipient}</strong>.
          </p>
          <p style="color:#64748b;font-size:12px">
            You received this because the address was saved in your Domain Monitor console.
          </p>
        </div>`,
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (!resp.ok) {
      const text = await resp.text();
      let reason = `Email API error ${resp.status}`;
      try {
        const errJson = JSON.parse(text) as ResendError;
        if (errJson?.message) reason += `: ${errJson.message}`;
      } catch { /* keep base reason */ }
      if (resp.status === 403) {
        reason += " — the email provider only delivers to your own account address until a sending domain is verified at resend.com/domains";
      }
      await admin.from("email_alerts").insert({
        user_id: user.id,
        domain_id: domainId,
        domain_name: domainName,
        alert_type: "test_email",
        subject,
        recipient,
        provider: "resend",
        sent_ok: false,
        delivery_status: "failed",
        last_attempt_at: new Date().toISOString(),
        error: reason,
      });
      return new Response(
        JSON.stringify({ sent: false, delivery_status: "failed", error: reason }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    let messageId: string | null = null;
    try {
      const okJson = await resp.json() as { id?: string };
      messageId = okJson?.id ?? null;
    } catch { /* ignore */ }

    await admin.from("email_alerts").insert({
      user_id: user.id,
      domain_id: domainId,
      domain_name: domainName,
      alert_type: "test_email",
      subject,
      recipient,
      provider: "resend",
      provider_message_id: messageId,
      sent_ok: true,
      delivery_status: "accepted",
      last_attempt_at: new Date().toISOString(),
      error: null,
    });

    return new Response(
      JSON.stringify({ sent: true, delivery_status: "accepted", provider_message_id: messageId, recipient, error: null }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return new Response(
      JSON.stringify({ sent: false, error: message }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }
});
