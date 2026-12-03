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
  consecutive_failures?: number | null;
  failure_threshold?: number | null;
  last_success_at?: string | null;
  downtime_started_at?: string | null;
}

interface IncidentRow {
  id: string;
  incident_ref: string;
  detected_at: string;
  last_success_at: string | null;
  downtime_email_sent: boolean;
  recovery_email_sent?: boolean;
  screenshot_path: string | null;
}

interface ResendError {
  message?: string;
}

interface ProbeOutcome {
  domain_id: string;
  status: "up" | "down";
  status_code: number | null;
  response_time_ms: number | null;
  dns_status: string;
  tls_status: string;
  error_kind: string;
  attempt_count: number;
  error: string | null;
}

const BROWSER_HEADERS: Record<string, string> = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Accept":
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Cache-Control": "no-cache",
  "Pragma": "no-cache",
  "Upgrade-Insecure-Requests": "1",
};

function isBlockedIpAddress(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase();
  if (!ip) return true;
  const ipv4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  // IPv6 loopback, link-local, unique-local, multicast, or IPv4-mapped private
  const clean6 = ip.replace(/^\[|\]$/g, "");
  if (clean6 === "::" || clean6 === "::1" || clean6.startsWith("fe80:") || clean6.startsWith("fc") || clean6.startsWith("fd") || clean6.startsWith("ff")) {
    return true;
  }
  const mappedV4 = clean6.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedV4) return isBlockedIpAddress(mappedV4[1]);
  return false;
}

function isBlockedTargetHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase();
  if (!h || !h.includes(".")) return true;
  if (
    h === "localhost" ||
    h === "localhost.localdomain" ||
    h === "metadata.google.internal" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost")
  ) {
    return true;
  }
  return isBlockedIpAddress(h);
}

async function resolvePublicHostCheck(hostname: string): Promise<{ ok: true; dnsSummary: string } | { ok: false; error: string }> {
  try {
    const [aResp, aaaaResp] = await Promise.all([
      fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`, { signal: AbortSignal.timeout(4000) }),
      fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=AAAA`, { signal: AbortSignal.timeout(4000) }),
    ]);
    const ips: string[] = [];
    let nxdomain = false;
    if (aResp.ok) {
      const aJson = await aResp.json() as { Status?: number; Answer?: Array<{ type?: number; data?: string }> };
      if (aJson.Status === 3) nxdomain = true;
      for (const ans of aJson.Answer ?? []) {
        if (ans.type === 1 && typeof ans.data === "string") ips.push(ans.data);
      }
    }
    if (aaaaResp.ok) {
      const aaaaJson = await aaaaResp.json() as { Answer?: Array<{ type?: number; data?: string }> };
      for (const ans of aaaaJson.Answer ?? []) {
        if (ans.type === 28 && typeof ans.data === "string") ips.push(ans.data);
      }
    }
    for (const ip of ips) {
      if (isBlockedIpAddress(ip)) {
        return { ok: false, error: `DNS resolved ${hostname} to a blocked internal/private IP (${ip})` };
      }
    }
    if (nxdomain) return { ok: true, dnsSummary: "NXDOMAIN (domain does not resolve)" };
    if (ips.length === 0) return { ok: true, dnsSummary: "No A/AAAA records found" };
    return { ok: true, dnsSummary: `Resolved (${ips[0]})` };
  } catch (err) {
    return { ok: true, dnsSummary: `DNS check error: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function validatePublicHttpUrl(rawUrl: string): { ok: true; hostname: string; url: string } | { ok: false; error: string } {
  try {
    const parsed = new URL(rawUrl);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { ok: false, error: "Only HTTP/HTTPS destinations are permitted" };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: "Embedded URL credentials are not allowed" };
    }
    if (isBlockedTargetHost(parsed.hostname)) {
      return { ok: false, error: "Private, loopback, or metadata targets are blocked" };
    }
    return { ok: true, hostname: parsed.hostname.toLowerCase(), url: parsed.toString() };
  } catch {
    return { ok: false, error: "Invalid domain URL" };
  }
}

function classifyNetworkFailure(message: string): { kind: string; tlsStatus: string; readable: string } {
  const lower = message.toLowerCase();
  if (lower.includes("timed out") || lower.includes("abort") || lower.includes("timeout")) {
    return { kind: "timeout", tlsStatus: "Unverified (connection timed out)", readable: "Request timed out" };
  }
  if (/tls|ssl|cert|handshake|x509|self[- ]signed|certificate/.test(lower)) {
    return { kind: "tls", tlsStatus: `TLS/SSL error: ${message.slice(0, 120)}`, readable: `SSL/TLS error: ${message.slice(0, 160)}` };
  }
  if (/dns|resolve|name or service|getaddrinfo|nxdomain/.test(lower)) {
    return { kind: "dns", tlsStatus: "Unavailable (DNS failure)", readable: `DNS resolution error: ${message.slice(0, 160)}` };
  }
  return { kind: "network", tlsStatus: "Unverified (connection failed)", readable: message.slice(0, 180) };
}

function formatDurationHuman(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function resolveOwnerRecipient(
  admin: ReturnType<typeof createClient>,
  domain: DomainRow,
): Promise<{ recipient: string | null; fullName: string; alertsEnabled: boolean }> {
  let fullName = "Customer";
  let recipient: string | null = domain.alert_email?.trim() || null;
  let alertsEnabled = true;

  if (domain.user_id) {
    const { data: profile } = await admin
      .from("profiles")
      .select("alert_email, email, full_name, email_alerts_enabled")
      .eq("id", domain.user_id)
      .maybeSingle();
    const p = profile as {
      alert_email?: string | null;
      email?: string | null;
      full_name?: string | null;
      email_alerts_enabled?: boolean | null;
    } | null;
    if (p?.email_alerts_enabled === false) alertsEnabled = false;
    if (p?.full_name?.trim()) fullName = p.full_name.trim();
    if (!recipient) {
      recipient = p?.alert_email?.trim() || p?.email?.trim() || null;
    }
  }

  if (!recipient && !domain.user_id) {
    const { data: setting } = await admin
      .from("app_settings")
      .select("email")
      .eq("id", "alert_email")
      .maybeSingle();
    recipient = (setting as { email: string | null } | null)?.email ?? null;
  }

  return { recipient, fullName, alertsEnabled };
}

async function dispatchEmailAndLog(
  admin: ReturnType<typeof createClient>,
  params: {
    domain: DomainRow;
    incidentId: string;
    incidentRef: string;
    alertType: "website_offline" | "website_recovered";
    previousStatus: string;
    newStatus: string;
    recipient: string | null;
    alertsEnabled: boolean;
    subject: string;
    html: string;
    attachments?: Array<{ filename: string; content: string }>;
  },
): Promise<{ delivered: boolean; status: "accepted" | "failed" | "not_configured" | "disabled"; messageId: string | null; error: string | null }> {
  const idempotencyKey = `incident:${params.incidentId}:${params.alertType}`;
  const resendKey = Deno.env.get("RESEND_API_KEY")?.trim();
  const nowIso = new Date().toISOString();

  // Idempotency guard: if an alert with this key already exists and was accepted/delivered, never re-send
  const { data: existingAlert } = await admin
    .from("email_alerts")
    .select("id, delivery_status, provider_message_id, error")
    .eq("idempotency_key", idempotencyKey)
    .maybeSingle();

  const prev = existingAlert as { id?: string; delivery_status?: string; provider_message_id?: string | null; error?: string | null } | null;
  if (prev?.id && (prev.delivery_status === "accepted" || prev.delivery_status === "delivered")) {
    return {
      delivered: true,
      status: "accepted",
      messageId: prev.provider_message_id ?? null,
      error: null,
    };
  }

  const recordAlert = async (
    accepted: boolean,
    deliveryStatus: "accepted" | "failed" | "not_configured" | "disabled",
    errorText: string | null,
    providerMessageId: string | null,
  ) => {
    await admin.from("email_alerts").upsert(
      {
        user_id: params.domain.user_id,
        domain_id: params.domain.id,
        domain_name: params.domain.name,
        incident_id: params.incidentId,
        incident_ref: params.incidentRef,
        idempotency_key: idempotencyKey,
        alert_type: params.alertType,
        previous_status: params.previousStatus,
        new_status: params.newStatus,
        subject: params.subject,
        recipient: params.recipient,
        provider: "resend",
        provider_message_id: providerMessageId,
        sent_ok: accepted,
        delivery_status: deliveryStatus,
        last_attempt_at: nowIso,
        error: errorText,
      },
      { onConflict: "idempotency_key" },
    );
  };

  if (!params.alertsEnabled) {
    const msg = "Email notifications are disabled by account settings.";
    await recordAlert(false, "disabled", msg, null);
    return { delivered: false, status: "disabled", messageId: null, error: msg };
  }
  if (!resendKey) {
    const msg = "RESEND_API_KEY not configured";
    await recordAlert(false, "not_configured", msg, null);
    return { delivered: false, status: "not_configured", messageId: null, error: msg };
  }
  if (!params.recipient) {
    const msg = "No recipient email configured for this domain or account";
    await recordAlert(false, "not_configured", msg, null);
    return { delivered: false, status: "not_configured", messageId: null, error: msg };
  }

  const from = Deno.env.get("RESEND_FROM_EMAIL") ?? "Domain Monitor <onboarding@resend.dev>";
  let lastError: string | null = null;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const resp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from,
          to: [params.recipient],
          subject: params.subject,
          html: params.html,
          ...(params.attachments && params.attachments.length > 0 ? { attachments: params.attachments } : {}),
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok) {
        let messageId: string | null = null;
        try {
          const okJson = await resp.json() as { id?: string };
          messageId = okJson?.id ?? null;
        } catch { /* ignore */ }
        await recordAlert(true, "accepted", null, messageId);
        return { delivered: true, status: "accepted", messageId, error: null };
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
    if (attempt === 1) await new Promise((r) => setTimeout(r, 1000));
  }

  await recordAlert(false, "failed", lastError, null);
  return { delivered: false, status: "failed", messageId: null, error: lastError };
}

async function captureOfflineScreenshot(
  admin: ReturnType<typeof createClient>,
  domain: DomainRow,
  incident: IncidentRow,
): Promise<{
  status: "captured" | "error_page_captured" | "failed" | "unavailable";
  path: string | null;
  capturedAt: string | null;
  error: string | null;
  signedUrl: string | null;
  base64Png: string | null;
}> {
  const serviceUrl = Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim();
  const serviceSecret = Deno.env.get("SCREENSHOT_API_KEY")?.trim();

  if (!serviceUrl || !serviceSecret) {
    return {
      status: "unavailable",
      path: null,
      capturedAt: null,
      error: "Screenshot microservice not configured (SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY).",
      signedUrl: null,
      base64Png: null,
    };
  }

  const target = validatePublicHttpUrl(domain.url);
  if (!target.ok) {
    return {
      status: "failed",
      path: null,
      capturedAt: null,
      error: `SSRF guard blocked screenshot URL: ${target.error}`,
      signedUrl: null,
      base64Png: null,
    };
  }

  const dnsSsrfCheck = await resolvePublicHostCheck(target.hostname);
  if (!dnsSsrfCheck.ok) {
    return {
      status: "failed",
      path: null,
      capturedAt: null,
      error: `SSRF guard blocked resolved destination: ${dnsSsrfCheck.error}`,
      signedUrl: null,
      base64Png: null,
    };
  }

  try {
    const resp = await fetch(serviceUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Screenshot-Secret": serviceSecret,
      },
      body: JSON.stringify({
        url: target.url,
        domain_name: domain.name,
        incident_ref: incident.incident_ref,
        capture_error_page: true,
      }),
      signal: AbortSignal.timeout(18000),
    });

    if (!resp.ok) {
      const txt = await resp.text();
      return {
        status: "failed",
        path: null,
        capturedAt: null,
        error: `Screenshot service HTTP ${resp.status}: ${txt.slice(0, 180)}`,
        signedUrl: null,
        base64Png: null,
      };
    }

    const body = await resp.json() as {
      captured?: boolean;
      status?: string;
      image_base64?: string | null;
      captured_at?: string;
      error?: string | null;
    };

    if (!body.captured || !body.image_base64) {
      return {
        status: "failed",
        path: null,
        capturedAt: null,
        error: body.error ?? "Screenshot capture did not return an image",
        signedUrl: null,
        base64Png: null,
      };
    }

    const ownerFolder = domain.user_id ?? "unassigned";
    const storagePath = `${ownerFolder}/${incident.incident_ref}/${Date.now()}.png`;
    const pngBytes = base64ToUint8Array(body.image_base64);

    const { error: uploadErr } = await admin.storage
      .from("incident-screenshots")
      .upload(storagePath, pngBytes, { contentType: "image/png", upsert: false });

    if (uploadErr) {
      return {
        status: "failed",
        path: null,
        capturedAt: null,
        error: `Screenshot storage upload failed: ${uploadErr.message}`,
        signedUrl: null,
        base64Png: null,
      };
    }

    const { data: signed } = await admin.storage
      .from("incident-screenshots")
      .createSignedUrl(storagePath, 60 * 60 * 24 * 7);

    const captureStatus = body.status === "error_page_captured" ? "error_page_captured" : "captured";
    return {
      status: captureStatus,
      path: storagePath,
      capturedAt: body.captured_at ?? new Date().toISOString(),
      error: body.error ?? null,
      signedUrl: signed?.signedUrl ?? null,
      base64Png: body.image_base64,
    };
  } catch (err) {
    return {
      status: "failed",
      path: null,
      capturedAt: null,
      error: err instanceof Error ? err.message : String(err),
      signedUrl: null,
      base64Png: null,
    };
  }
}

async function logIncidentEvent(
  db: ReturnType<typeof createClient>,
  params: {
    userId: string | null;
    domainId: string;
    domainName: string;
    incidentId?: string | null;
    incidentRef?: string | null;
    eventType: string;
    title: string;
    details?: Record<string, unknown>;
  },
): Promise<void> {
  if (!params.userId) return;
  await db.from("incident_events").insert({
    user_id: params.userId,
    domain_id: params.domainId,
    domain_name: params.domainName,
    incident_id: params.incidentId ?? null,
    incident_ref: params.incidentRef ?? null,
    event_type: params.eventType,
    title: params.title,
    details: params.details ?? null,
  });
}

async function probeDomainAvailability(domain: DomainRow): Promise<ProbeOutcome> {
  const outcome: ProbeOutcome = {
    domain_id: domain.id,
    status: "down",
    status_code: null,
    response_time_ms: null,
    dns_status: "Pending",
    tls_status: "Unverified",
    error_kind: "network",
    attempt_count: 0,
    error: null,
  };

  const urlCheck = validatePublicHttpUrl(domain.url);
  if (!urlCheck.ok) {
    outcome.dns_status = "Blocked";
    outcome.error_kind = "ssrf_blocked";
    outcome.error = urlCheck.error;
    return outcome;
  }

  const dnsCheck = await resolvePublicHostCheck(urlCheck.hostname);
  if (!dnsCheck.ok) {
    outcome.dns_status = "Blocked";
    outcome.error_kind = "ssrf_blocked";
    outcome.error = dnsCheck.error;
    return outcome;
  }

  const dnsPromise = Promise.resolve(dnsCheck.dnsSummary);
  const maxAttempts = 2;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    outcome.attempt_count = attempt;
    const started = Date.now();
    try {
      let resp: Response | null = null;
      let errMsg: string | null = null;
      try {
        resp = await fetch(urlCheck.url, {
          method: "GET",
          signal: AbortSignal.timeout(12000),
          redirect: "follow",
          headers: BROWSER_HEADERS,
        });
      } catch (err) {
        errMsg = err instanceof Error ? err.message : String(err);
        if (attempt === 1) {
          try {
            resp = await fetch(urlCheck.url, {
              method: "HEAD",
              signal: AbortSignal.timeout(10000),
              redirect: "follow",
              headers: BROWSER_HEADERS,
            });
            errMsg = null;
          } catch (headErr) {
            errMsg = headErr instanceof Error ? headErr.message : String(headErr);
          }
        }
      }

      outcome.response_time_ms = Date.now() - started;

      if (resp) {
        outcome.status_code = resp.status;
        outcome.tls_status = urlCheck.url.startsWith("https://") ? "Valid HTTPS handshake" : "HTTP (no TLS)";
        if (resp.status >= 200 && resp.status < 400) {
          outcome.status = "up";
          outcome.error_kind = "ok";
          outcome.error = null;
          outcome.dns_status = await dnsPromise;
          return outcome;
        }
        if (resp.status === 401 || resp.status === 403 || resp.status === 429) {
          outcome.status = "up";
          outcome.error_kind = resp.status === 429 ? "rate_limited" : "restricted";
          outcome.error = `HTTP ${resp.status} (${resp.status === 429 ? "rate limited" : "access restricted"})`;
          outcome.dns_status = await dnsPromise;
          return outcome;
        }

        outcome.status = "down";
        outcome.error_kind = "http";
        outcome.error = `HTTP ${resp.status}`;
        // Retry once on 5xx before ending probe
        if (resp.status >= 500 && attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 600));
          continue;
        }
        outcome.dns_status = await dnsPromise;
        return outcome;
      }

      const classified = classifyNetworkFailure(errMsg ?? "Request failed");
      outcome.status = "down";
      outcome.error_kind = classified.kind;
      outcome.tls_status = classified.tlsStatus;
      outcome.error = classified.readable;
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
    } catch (err) {
      outcome.response_time_ms = Date.now() - started;
      const classified = classifyNetworkFailure(err instanceof Error ? err.message : String(err));
      outcome.status = "down";
      outcome.error_kind = classified.kind;
      outcome.tls_status = classified.tlsStatus;
      outcome.error = classified.readable;
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
    }
  }

  outcome.dns_status = await dnsPromise;
  return outcome;
}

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
        .select("id, name, url, alert_email, enabled, user_id, last_status, consecutive_failures, failure_threshold, last_success_at, downtime_started_at")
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

    const results: ProbeOutcome[] = [];

    const checkPromises = (domains ?? []).map(async (domain: DomainRow) => {
      const result = await probeDomainAvailability(domain);
      results.push(result);
      const nowIso = new Date().toISOString();

      await supabase.from("checks").insert({
        domain_id: result.domain_id,
        status: result.status,
        status_code: result.status_code,
        response_time_ms: result.response_time_ms,
        dns_status: result.dns_status,
        tls_status: result.tls_status,
        error_kind: result.error_kind,
        attempt_count: result.attempt_count,
        error: result.error,
      });

      const isFirstCheck = !domain.last_status || domain.last_status === "unknown";
      const threshold = Math.max(1, domain.failure_threshold ?? 2);

      if (result.status === "up") {
        // Resolve any open incident before clearing domain downtime timestamps
      // Check IncidentRow union in case recovery_email_sent isn't selected
      const { data: openIncData } = await adminClient
        .from("monitoring_incidents")
        .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, recovery_email_sent, screenshot_path")
        .eq("domain_id", domain.id)
        .eq("status", "OPEN")
        .order("detected_at", { ascending: false })
        .limit(1)
        .maybeSingle();

        const openInc = openIncData as IncidentRow | null;
        await supabase
          .from("domains")
          .update({
            last_status: "up",
            last_status_code: result.status_code,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            last_success_at: nowIso,
            consecutive_failures: 0,
            downtime_started_at: null,
            last_error: null,
          })
          .eq("id", domain.id);

        if (isFirstCheck) {
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: "initial_check",
            title: `Initial health check completed — ONLINE (HTTP ${result.status_code ?? "OK"})`,
            details: { status_code: result.status_code, response_time_ms: result.response_time_ms, dns: result.dns_status },
          });
        } else if (openInc || domain.last_status === "down") {
          const startedAtMs = new Date(openInc?.detected_at ?? domain.downtime_started_at ?? nowIso).getTime();
          const durationSec = Math.max(1, Math.round((Date.now() - startedAtMs) / 1000));
          const durationLabel = formatDurationHuman(durationSec);
          const incRef = openInc?.incident_ref ?? `DP-INC-${domain.id.slice(0, 6).toUpperCase()}`;

          if (openInc) {
            await adminClient
              .from("monitoring_incidents")
              .update({
                status: "RESOLVED",
                recovered_at: nowIso,
                duration_seconds: durationSec,
                recovery_http_status: result.status_code,
                recovery_response_time_ms: result.response_time_ms,
                updated_at: nowIso,
              })
              .eq("id", openInc.id);
          }

          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            incidentId: openInc?.id ?? null,
            incidentRef: incRef,
            eventType: "recovered",
            title: `Website recovered — ONLINE (HTTP ${result.status_code ?? "OK"} after ${durationLabel})`,
            details: { duration_seconds: durationSec, http_status: result.status_code, response_time_ms: result.response_time_ms },
          });

          const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
          const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
          const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incRef)}`;
          const subject = `[DomainPulses Recovery] Website Online – ${domain.name}`;
          const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px">
            <h2 style="color:#059669;margin-top:0">DomainPulses – Website Recovery Notice</h2>
            <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
            <p style="color:#334155;font-size:14px">Your monitored website is back <strong>ONLINE</strong>.</p>
            <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
              <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
              <tr><td style="padding:4px 0;font-weight:600">Incident Reference:</td><td>${incRef}</td></tr>
              <tr><td style="padding:4px 0;font-weight:600">Recovery Timestamp:</td><td>${nowIso}</td></tr>
              <tr><td style="padding:4px 0;font-weight:600">Total Downtime Duration:</td><td>${durationLabel}</td></tr>
              <tr><td style="padding:4px 0;font-weight:600">Recovery HTTP Status:</td><td>${result.status_code ?? "OK"}</td></tr>
              <tr><td style="padding:4px 0;font-weight:600">Response Time:</td><td>${result.response_time_ms ?? 0}ms</td></tr>
            </table>
            <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#059669;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incRef}</a></p>
            <p style="color:#64748b;font-size:12px">Original incident ${incRef} has been marked RESOLVED in your Email Alerts dashboard.</p>
          </div>`;

          if (openInc && !openInc.recovery_email_sent) {
            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: openInc.id,
              incidentRef: incRef,
              eventType: "email_queued",
              title: alertsEnabled ? `Recovery email queued for ${recipient ?? "configured recipient"}` : "Recovery email skipped — notifications disabled",
            });
            const mailRes = await dispatchEmailAndLog(adminClient, {
              domain,
              incidentId: openInc.id,
              incidentRef: incRef,
              alertType: "website_recovered",
              previousStatus: "down",
              newStatus: "up",
              recipient,
              alertsEnabled,
              subject,
              html,
            });
            if (mailRes.delivered) {
              await adminClient.from("monitoring_incidents").update({ recovery_email_sent: true }).eq("id", openInc.id);
            }
            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: openInc.id,
              incidentRef: incRef,
              eventType: mailRes.status === "disabled" ? "email_skipped_disabled" : "recovery_email_dispatched",
              title: mailRes.delivered
                ? `Recovery email accepted by provider for ${recipient}`
                : `Recovery email ${mailRes.status}: ${mailRes.error ?? mailRes.status}`,
              details: { recipient, delivery_status: mailRes.status, provider_message_id: mailRes.messageId, error: mailRes.error },
            });
          }
        }
      } else {
        // Probe failed (result.status === "down")
        const nextFailures = (domain.consecutive_failures ?? 0) + 1;
        const confirmedOffline = nextFailures >= threshold || domain.last_status === "down";

        await supabase
          .from("domains")
          .update({
            last_status: confirmedOffline ? "down" : (domain.last_status ?? "unknown"),
            last_status_code: result.status_code,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            last_failure_at: nowIso,
            consecutive_failures: nextFailures,
            downtime_started_at: confirmedOffline ? (domain.downtime_started_at ?? nowIso) : domain.downtime_started_at ?? null,
            last_error: result.error,
          })
          .eq("id", domain.id);

        if (!confirmedOffline) {
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: result.attempt_count > 1 ? "retry_failed" : "check_failed",
            title: `Check failed (${nextFailures}/${threshold} before downtime alert): ${result.error ?? "Unavailable"}`,
            details: { http_status: result.status_code, attempt_count: result.attempt_count, dns: result.dns_status, tls: result.tls_status },
          });
        } else {
          // Confirmed OFFLINE: check if OPEN incident already exists
          const { data: existingIncData } = await adminClient
            .from("monitoring_incidents")
            .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, screenshot_path")
            .eq("domain_id", domain.id)
            .eq("status", "OPEN")
            .order("detected_at", { ascending: false })
            .limit(1)
            .maybeSingle();

          const existingInc = existingIncData as IncidentRow | null;
          if (existingInc) {
            const elapsedSec = Math.max(1, Math.round((Date.now() - new Date(existingInc.detected_at).getTime()) / 1000));
            await adminClient
              .from("monitoring_incidents")
              .update({
                duration_seconds: elapsedSec,
                http_status: result.status_code,
                failure_reason: result.error,
                updated_at: nowIso,
              })
              .eq("id", existingInc.id);

            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: existingInc.id,
              incidentRef: existingInc.incident_ref,
              eventType: "repeated_failure",
              title: `Repeated failure #${nextFailures} (${formatDurationHuman(elapsedSec)} offline): ${result.error ?? "Unavailable"}`,
              details: { consecutive_failures: nextFailures, http_status: result.status_code },
            });
          } else if (domain.user_id) {
            // Find any prior successful screenshot as optional historical evidence
            const { data: prevShot } = await adminClient
              .from("monitoring_incidents")
              .select("last_good_screenshot_path, last_good_screenshot_at")
              .eq("domain_id", domain.id)
              .not("last_good_screenshot_path", "is", null)
              .order("detected_at", { ascending: false })
              .limit(1)
              .maybeSingle();

            const prevGood = prevShot as { last_good_screenshot_path?: string | null; last_good_screenshot_at?: string | null } | null;

            const { data: insertedInc, error: insertIncErr } = await adminClient
              .from("monitoring_incidents")
              .insert({
                user_id: domain.user_id,
                domain_id: domain.id,
                domain_name: domain.name,
                status: "OPEN",
                detected_at: nowIso,
                last_success_at: domain.last_success_at ?? null,
                http_status: result.status_code,
                response_time_ms: result.response_time_ms,
                dns_status: result.dns_status,
                tls_status: result.tls_status,
                failure_reason: result.error,
                screenshot_status: "pending",
                last_good_screenshot_path: prevGood?.last_good_screenshot_path ?? null,
                last_good_screenshot_at: prevGood?.last_good_screenshot_at ?? null,
              })
              .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, screenshot_path")
              .maybeSingle();

            if (insertIncErr && insertIncErr.code === "23505") {
              // Concurrent worker already opened the single active incident for this domain
              return result;
            }

            const incident = insertedInc as IncidentRow | null;
            if (incident) {
              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "downtime_confirmed",
                title: `Downtime confirmed (${nextFailures} failed check(s)): ${result.error ?? "Unavailable"}`,
                details: {
                  http_status: result.status_code,
                  response_time_ms: result.response_time_ms,
                  dns: result.dns_status,
                  tls: result.tls_status,
                },
              });

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "screenshot_initiated",
                title: `Screenshot capture initiated for ${domain.name}`,
              });

              const shot = await captureOfflineScreenshot(adminClient, domain, incident);
              await adminClient
                .from("monitoring_incidents")
                .update({
                  screenshot_status: shot.status,
                  screenshot_path: shot.path,
                  screenshot_captured_at: shot.capturedAt,
                  screenshot_error: shot.error,
                  ...(shot.status === "captured" && shot.path
                    ? { last_good_screenshot_path: shot.path, last_good_screenshot_at: shot.capturedAt }
                    : {}),
                  updated_at: new Date().toISOString(),
                })
                .eq("id", incident.id);

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: shot.path ? "screenshot_captured" : "screenshot_failed",
                title: shot.path
                  ? `Downtime screenshot captured (${shot.status})`
                  : `Screenshot capture ${shot.status}: ${shot.error ?? "Unavailable"}`,
                details: { screenshot_status: shot.status, screenshot_path: shot.path, error: shot.error },
              });

              const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
              const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
              const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incident.incident_ref)}`;
              const subject = `[DomainPulses Alert] Website Offline – ${domain.name}`;
              const screenshotSection = shot.signedUrl
                ? `<p><strong>Screenshot Evidence:</strong> Captured at ${shot.capturedAt}. <a href="${shot.signedUrl}">View authenticated screenshot</a></p>`
                : `<p><strong>Screenshot Evidence:</strong> ${shot.error ?? "Website unreachable for screenshot capture."}</p>`;

              const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #fecaca;border-radius:12px">
                <h2 style="color:#dc2626;margin-top:0">DomainPulses – Website Downtime Alert</h2>
                <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
                <p style="color:#334155;font-size:14px">Your monitored website has been detected as unavailable.</p>
                <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
                  <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Status:</td><td><strong>OFFLINE</strong></td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Incident ID:</td><td>${incident.incident_ref}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Detected At:</td><td>${nowIso}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Last Successful Check:</td><td>${domain.last_success_at ?? "Never recorded"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">HTTP Status:</td><td>${result.status_code ?? "Unavailable"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Response Time:</td><td>${result.response_time_ms !== null ? `${result.response_time_ms}ms` : "Unavailable"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">DNS Status:</td><td>${result.dns_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">SSL/TLS Status:</td><td>${result.tls_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Failure Reason:</td><td>${result.error ?? "Connection failed"}</td></tr>
                </table>
                ${screenshotSection}
                <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#dc2626;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incident.incident_ref}</a></p>
                <p style="color:#334155;font-size:13px"><strong>Recommended Action:</strong> Investigate the hosting provider, DNS configuration, web server availability, and SSL/TLS configuration.</p>
                <p style="color:#64748b;font-size:12px">Regards,<br/>DomainPulses Security Monitoring</p>
              </div>`;

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "email_queued",
                title: alertsEnabled ? `Downtime email alert queued for ${recipient ?? "configured recipient"}` : "Downtime email alert skipped — notifications disabled",
              });

              const mailRes = await dispatchEmailAndLog(adminClient, {
                domain,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                alertType: "website_offline",
                previousStatus: domain.last_status ?? "up",
                newStatus: "down",
                recipient,
                alertsEnabled,
                subject,
                html,
                attachments: shot.base64Png
                  ? [{ filename: `${domain.name}-${incident.incident_ref}.png`, content: shot.base64Png }]
                  : undefined,
              });

              if (mailRes.delivered) {
                await adminClient.from("monitoring_incidents").update({ downtime_email_sent: true }).eq("id", incident.id);
              }
              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: mailRes.status === "disabled" ? "email_skipped_disabled" : "email_dispatched",
                title: mailRes.delivered
                  ? `Downtime email alert accepted by provider for ${recipient}`
                  : `Downtime email alert ${mailRes.status}: ${mailRes.error ?? "not delivered"}`,
                details: { recipient, delivery_status: mailRes.status, provider_message_id: mailRes.messageId, error: mailRes.error },
              });
            }
          }
        }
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
