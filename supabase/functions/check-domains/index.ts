import { createClient } from "npm:@supabase/supabase-js@2.57.4";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

interface DomainRow {
  id: string;
  name: string;
  url: string;
  alert_email?: string | null;
  enabled: boolean;
  user_id: string | null;
  last_status: string | null;
}

interface ResendError {
  message?: string;
}

// Send a status-transition alert email for one domain, with one retry, and
// record the outcome in email_alerts. Never throws — a mail failure must not
// fail the check run.
async function sendTransitionAlert(
  supabase: ReturnType<typeof createClient>,
  domain: DomainRow,
  previousStatus: string,
  newStatus: string,
): Promise<void> {
  const log = async (sentOk: boolean, errText: string | null) => {
    const { error } = await supabase.from("email_alerts").insert({
      user_id: domain.user_id,
      domain_id: domain.id,
      domain_name: domain.name,
      alert_type: "status_change",
      previous_status: previousStatus,
      new_status: newStatus,
      sent_ok: sentOk,
      error: errText,
    });
    if (error) console.error("email_alerts insert error:", error);
  };

  const resendKey = Deno.env.get("RESEND_API_KEY");
  if (!resendKey) {
    await log(false, "RESEND_API_KEY not configured");
    return;
  }

  const admin = createClient(
    Deno.env.get("SUPABASE_URL") as string,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string,
  );

  // Recipient priority: per-domain alert_email -> user's console alert_email ->
  // user's signup email. Global app_settings is only used for legacy ownerless domains.
  let recipient: string | null = domain.alert_email?.trim() || null;
  if (!recipient && domain.user_id) {
    const { data: profile } = await admin
      .from("profiles")
      .select("alert_email, email")
      .eq("id", domain.user_id)
      .maybeSingle();
    const typedProfile = profile as { alert_email?: string | null; email?: string | null } | null;
    recipient = typedProfile?.alert_email?.trim() || typedProfile?.email?.trim() || null;
  }
  if (!recipient && !domain.user_id) {
    const { data: setting } = await admin
      .from("app_settings")
      .select("email")
      .eq("id", "alert_email")
      .maybeSingle();
    recipient = (setting as { email: string | null } | null)?.email ?? null;
  }
  if (!recipient) {
    await log(false, "No recipient configured for this domain or user");
    return;
  }

  const from = Deno.env.get("RESEND_FROM_EMAIL") ?? "Domain Monitor <onboarding@resend.dev>";
  const subject = `[${newStatus.toUpperCase()}] ${domain.name} — status changed from ${previousStatus.toUpperCase()} to ${newStatus.toUpperCase()}`;
  const html = `<div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:24px">
    <h2 style="color:#0f172a">Domain status change</h2>
    <p style="color:#334155;font-size:14px;line-height:1.6">
      <strong>${domain.name}</strong> changed status from
      <strong>${previousStatus.toUpperCase()}</strong> to
      <strong>${newStatus.toUpperCase()}</strong>.
    </p>
    <p style="color:#64748b;font-size:13px">
      Detected at ${new Date().toISOString()} by DomainPulses monitoring.
    </p>
  </div>`;

  let lastError: string | null = null;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const resp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
        body: JSON.stringify({ from, to: [recipient], subject, html }),
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok) {
        await log(true, null);
        return;
      }
      const text = await resp.text();
      let reason = `Email API error ${resp.status}`;
      try {
        const errJson = JSON.parse(text) as ResendError;
        if (errJson?.message) reason += `: ${errJson.message}`;
      } catch { /* keep base reason */ }
      lastError = reason;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    if (attempt === 1) await new Promise((r) => setTimeout(r, 1500));
  }
  await log(false, lastError);
}

const BROWSER_HEADERS: Record<string, string> = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Accept":
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Accept-Encoding": "gzip, deflate, br",
  "Cache-Control": "no-cache",
  "Pragma": "no-cache",
  "Sec-Fetch-Dest": "document",
  "Sec-Fetch-Mode": "navigate",
  "Sec-Fetch-Site": "none",
  "Sec-Fetch-User": "?1",
  "Upgrade-Insecure-Requests": "1",
};

async function verifyCallerUser(
  supabaseUrl: string,
  adminClient: ReturnType<typeof createClient>,
  anonKey: string,
  token: string,
): Promise<string | null> {
  try {
    const { data, error } = await adminClient.auth.getUser(token);
    if (!error && data?.user?.id) return data.user.id;
  } catch { /* fall through to direct Auth lookup */ }

  if (!anonKey) return null;
  try {
    const resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return null;
    const u = await resp.json() as { id?: unknown };
    return typeof u?.id === "string" && u.id ? u.id : null;
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey);

    let reqBody: { domain_id?: string; trigger?: string } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { domain_id?: string; trigger?: string };
    } catch { /* empty body is allowed */ }

    // Scope manual UI runs to the authenticated caller's own domains;
    // scheduled pg_cron runs (anon/service token) check all enabled domains.
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    let scopedUserId: string | null = null;
    if (token && token !== serviceRoleKey && token !== anonKey) {
      scopedUserId = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    }

    if (!scopedUserId && token !== serviceRoleKey && reqBody.trigger !== "cron") {
      return new Response(
        JSON.stringify({ error: "Authentication required" }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    const userClient = scopedUserId && anonKey
      ? createClient(supabaseUrl, anonKey, {
          global: { headers: { Authorization: `Bearer ${token}` } },
          auth: { autoRefreshToken: false, persistSession: false },
        })
      : null;

    const buildQuery = (client: ReturnType<typeof createClient>) => {
      let q = client
        .from("domains")
        .select("id, name, url, alert_email, enabled, user_id, last_status")
        .eq("enabled", true);
      if (scopedUserId) q = q.eq("user_id", scopedUserId);
      if (typeof reqBody.domain_id === "string" && reqBody.domain_id.trim()) {
        q = q.eq("id", reqBody.domain_id.trim());
      }
      return q;
    };

    let db = adminClient;
    let { data: domains, error: fetchError } = await buildQuery(db);
    if (fetchError && userClient) {
      console.warn("Admin domain fetch failed, using caller client:", fetchError);
      db = userClient;
      ({ data: domains, error: fetchError } = await buildQuery(db));
    }

    if (fetchError) throw fetchError;
    const supabase = db;

    const results: Array<{
      domain_id: string;
      status: string;
      status_code: number | null;
      response_time_ms: number | null;
      error: string | null;
    }> = [];

    const checkPromises = (domains ?? []).map(async (domain: DomainRow) => {
      const result = {
        domain_id: domain.id,
        status: "down",
        status_code: null as number | null,
        response_time_ms: null as number | null,
        error: null as string | null,
      };

      const start = Date.now();

      try {
        let response: Response | null = null;
        let lastError: string | null = null;

        // Try GET with browser-like headers (some sites reject HEAD)
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 15000);
          response = await fetch(domain.url, {
            method: "GET",
            signal: controller.signal,
            redirect: "follow",
            headers: BROWSER_HEADERS,
          });
          clearTimeout(timeout);
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err);
          // Retry with HEAD as fallback
          try {
            const controller2 = new AbortController();
            const timeout2 = setTimeout(() => controller2.abort(), 15000);
            response = await fetch(domain.url, {
              method: "HEAD",
              signal: controller2.signal,
              redirect: "follow",
              headers: BROWSER_HEADERS,
            });
            clearTimeout(timeout2);
          } catch (err2) {
            lastError = err2 instanceof Error ? err2.message : String(err2);
          }
        }

        const elapsed = Date.now() - start;
        result.response_time_ms = elapsed;

        if (response) {
          result.status_code = response.status;
          // Treat 2xx and 3xx as up; 4xx/5xx as down
          // Some sites (e.g. Cloudflare-protected) may return 403 to bots,
          // but the site is still live — treat 401/403 as "up but restricted"
          if (response.status >= 200 && response.status < 400) {
            result.status = "up";
          } else if (response.status === 401 || response.status === 403) {
            // Site responds but blocks automated access — it's still live
            result.status = "up";
            result.error = `HTTP ${response.status} (access restricted)`;
          } else if (response.status === 429) {
            // Rate limited — site is live but throttling us
            result.status = "up";
            result.error = "HTTP 429 (rate limited)";
          } else {
            result.status = "down";
            result.error = `HTTP ${response.status}`;
          }
        } else {
          result.status = "down";
          result.error = lastError ?? "Request failed";
        }
      } catch (err) {
        result.response_time_ms = Date.now() - start;
        result.status = "down";
        result.error = err instanceof Error ? err.message : String(err);
      }

      results.push(result);

      const { error: insertError } = await supabase.from("checks").insert({
        domain_id: result.domain_id,
        status: result.status,
        status_code: result.status_code,
        response_time_ms: result.response_time_ms,
        error: result.error,
      });

      if (insertError) console.error("Insert check error:", insertError);

      const { error: updateError } = await supabase
        .from("domains")
        .update({
          last_status: result.status,
          last_status_code: result.status_code,
          last_response_time_ms: result.response_time_ms,
          last_checked_at: new Date().toISOString(),
        })
        .eq("id", result.domain_id);

      if (updateError) console.error("Update domain error:", updateError);

      // Status-transition email alert (only when the status actually flipped,
      // and only from a known previous state — never on first check)
      const previous = domain.last_status;
      if (
        (previous === "up" || previous === "down") &&
        result.status !== previous
      ) {
        await sendTransitionAlert(supabase, domain, previous, result.status);
      }

      return result;
    });

    await Promise.all(checkPromises);

    const upCount = results.filter((r) => r.status === "up").length;
    const downCount = results.filter((r) => r.status === "down").length;

    return new Response(
      JSON.stringify({
        checked: results.length,
        up: upCount,
        down: downCount,
        results,
      }),
      {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return new Response(
      JSON.stringify({ error: message }),
      {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      }
    );
  }
});
