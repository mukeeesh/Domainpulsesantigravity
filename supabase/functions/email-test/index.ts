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

    const admin = createClient(
      Deno.env.get("SUPABASE_URL") as string,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string,
    );
    const { data: setting } = await admin
      .from("app_settings")
      .select("email")
      .eq("id", "alert_email")
      .maybeSingle();
    const recipient = (setting as { email: string | null } | null)?.email;

    if (!recipient) {
      return new Response(
        JSON.stringify({ sent: false, error: "No alert email is saved yet" }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: Deno.env.get("RESEND_FROM_EMAIL") ?? "Domain Monitor <onboarding@resend.dev>",
        to: [recipient],
        subject: "Alert email confirmed — Domain Monitor",
        html: `<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px">
          <h2 style="color:#0f172a">Alert email confirmed</h2>
          <p style="color:#334155;font-size:14px;line-height:1.6">
            Brand abuse alerts and high-risk brand watch findings for your monitored
            domains will be sent to <strong>${recipient}</strong>.
          </p>
          <p style="color:#64748b;font-size:12px">
            You received this because the address was saved in your Domain Monitor settings.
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
      return new Response(
        JSON.stringify({ sent: false, error: reason }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    return new Response(
      JSON.stringify({ sent: true, recipient, error: null }),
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
