import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import {
  captureIncidentScreenshot,
  safePublicHttpFetch,
} from "../_shared/screenshot.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

type MonitorState = "UP" | "DOWN" | "UNKNOWN" | "PAUSED" | "RECOVERED";
type HealthStatus = "HEALTHY" | "RESTRICTED" | "DEGRADED" | "ERROR" | "UNKNOWN";

interface DomainRow {
  id: string;
  name: string;
  url: string;
  alert_email?: string | null;
  enabled: boolean;
  user_id: string | null;
  last_status: string | null;
  last_status_code?: number | null;
  first_monitored_at?: string | null;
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
  http_status?: number | null;
  downtime_email_sent: boolean;
  recovery_email_sent?: boolean;
  screenshot_path: string | null;
  screenshot_status?: string;
}

interface ResendError {
  message?: string;
}

interface ProbeOutcome {
  domain_id: string;
  status: "up" | "down";
  transport_status: string;
  health_status: HealthStatus;
  status_code: number | null;
  initial_status_code: number | null;
  response_time_ms: number | null;
  dns_status: string;
  tls_status: string;
  error_kind: string;
  attempt_count: number;
  error: string | null;
}

function classifyNetworkFailure(message: string): { kind: string; transport: string; tlsStatus: string; readable: string } {
  const lower = message.toLowerCase();
  if (lower.includes("timed out") || lower.includes("abort") || lower.includes("timeout")) {
    return { kind: "timeout", transport: "TIMEOUT", tlsStatus: "Unverified (connection timed out)", readable: "Request timed out" };
  }
  if (/tls|ssl|cert|handshake|x509|self[- ]signed|certificate/.test(lower)) {
    return { kind: "tls", transport: "TLS_ERROR", tlsStatus: `TLS/SSL error: ${message.slice(0, 120)}`, readable: `SSL/TLS error: ${message.slice(0, 160)}` };
  }
  if (/dns|resolve|name or service|getaddrinfo|nxdomain/.test(lower)) {
    const isNx = lower.includes("nxdomain");
    return { kind: "dns", transport: isNx ? "DNS_FAILURE" : "DNS_ERROR", tlsStatus: "Unavailable (DNS failure)", readable: `DNS resolution error: ${message.slice(0, 160)}` };
  }
  return { kind: "network", transport: "CONNECTION_FAILURE", tlsStatus: "Unverified (connection failed)", readable: message.slice(0, 180) };
}

function classifyHttpResponse(code: number): {
  status: "up" | "down";
  transport: string;
  health: HealthStatus;
  errorKind: string;
  error: string | null;
} {
  if (code >= 200 && code <= 299) {
    return { status: "up", transport: "REACHABLE", health: "HEALTHY", errorKind: "ok", error: null };
  }
  if (code >= 300 && code <= 399) {
    return { status: "up", transport: "REACHABLE_REDIRECTED", health: "DEGRADED", errorKind: "redirect", error: `HTTP ${code} (Redirected)` };
  }
  if (code === 400) {
    return { status: "up", transport: "REACHABLE_BAD_REQUEST", health: "ERROR", errorKind: "http_4xx", error: "HTTP 400 (Bad Request)" };
  }
  if (code === 401) {
    return { status: "up", transport: "REACHABLE_AUTH_REQUIRED", health: "RESTRICTED", errorKind: "restricted", error: "HTTP 401 (Authentication Required)" };
  }
  if (code === 403) {
    return { status: "up", transport: "REACHABLE_RESTRICTED", health: "RESTRICTED", errorKind: "restricted", error: "HTTP 403 (Access Restricted)" };
  }
  if (code === 404) {
    return { status: "up", transport: "REACHABLE_NOT_FOUND", health: "ERROR", errorKind: "http_4xx", error: "HTTP 404 (Page Not Found)" };
  }
  if (code === 405) {
    return { status: "up", transport: "REACHABLE_METHOD_NOT_ALLOWED", health: "RESTRICTED", errorKind: "restricted", error: "HTTP 405 (Method Not Allowed)" };
  }
  if (code === 429) {
    return { status: "up", transport: "REACHABLE_RATE_LIMITED", health: "RESTRICTED", errorKind: "rate_limited", error: "HTTP 429 (Rate Limited)" };
  }
  if (code >= 400 && code <= 499) {
    return { status: "up", transport: "REACHABLE_CLIENT_ERROR", health: "ERROR", errorKind: "http_4xx", error: `HTTP ${code} (Client Error)` };
  }
  // HTTP 500-599: Server error / degraded — requires sustained consecutive failures before declaring DOWN
  return { status: "down", transport: "SERVER_ERROR", health: "ERROR", errorKind: "http_5xx", error: `HTTP ${code} (Server Error)` };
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

function dbStatusToPolicyState(domain: DomainRow): MonitorState {
  if (!domain.enabled) return "PAUSED";
  if (domain.last_status === "up") return "UP";
  if (domain.last_status === "down") return "DOWN";
  return "UNKNOWN";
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

  const { data: existingAlert } = await admin
    .from("email_alerts")
    .select("id, delivery_status, provider_message_id")
    .eq("idempotency_key", idempotencyKey)
    .maybeSingle();

  const prev = existingAlert as { id?: string; delivery_status?: string; provider_message_id?: string | null } | null;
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
    const msg = "Email notifications are disabled in account settings.";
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

async function recordStatusTransition(
  db: ReturnType<typeof createClient>,
  params: {
    userId: string | null;
    domainId: string;
    domainName: string;
    incidentId?: string | null;
    incidentRef?: string | null;
    previousStatus: MonitorState;
    newStatus: MonitorState;
    previousHttpStatus: number | null;
    newHttpStatus: number | null;
    failureReason?: string | null;
  },
): Promise<void> {
  if (!params.userId) return;
  await db.from("domain_status_transitions").insert({
    user_id: params.userId,
    domain_id: params.domainId,
    domain_name: params.domainName,
    incident_id: params.incidentId ?? null,
    incident_ref: params.incidentRef ?? null,
    previous_status: params.previousStatus,
    new_status: params.newStatus,
    previous_http_status: params.previousHttpStatus,
    new_http_status: params.newHttpStatus,
    failure_reason: params.failureReason ?? null,
  });
}

async function probeDomainAvailability(domain: DomainRow): Promise<ProbeOutcome> {
  const outcome: ProbeOutcome = {
    domain_id: domain.id,
    status: "down",
    transport_status: "CONNECTION_FAILURE",
    health_status: "ERROR",
    status_code: null,
    initial_status_code: null,
    response_time_ms: null,
    dns_status: "Pending",
    tls_status: "Unverified",
    error_kind: "network",
    attempt_count: 0,
    error: null,
  };

  const maxAttempts = 2;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    outcome.attempt_count = attempt;
    const started = Date.now();
    try {
      let fetchRes = await safePublicHttpFetch(domain.url, "GET", 12000, 5);
      if (fetchRes.ssrfError) {
        outcome.response_time_ms = Date.now() - started;
        outcome.dns_status = fetchRes.dnsSummary;
        outcome.transport_status = fetchRes.dnsSummary.includes("NXDOMAIN") ? "DNS_FAILURE" : "CONNECTION_FAILURE";
        outcome.health_status = "ERROR";
        outcome.error_kind = "ssrf_blocked";
        outcome.error = fetchRes.ssrfError;
        return outcome;
      }

      if ((!fetchRes.response || fetchRes.response.status === 405) && attempt === 1) {
        try {
          const headRes = await safePublicHttpFetch(domain.url, "HEAD", 10000, 5);
          if (headRes.ssrfError) {
            outcome.response_time_ms = Date.now() - started;
            outcome.dns_status = headRes.dnsSummary;
            outcome.error_kind = "ssrf_blocked";
            outcome.error = headRes.ssrfError;
            return outcome;
          }
          if (headRes.response) fetchRes = headRes;
        } catch {
          // Handled cleanly below
        }
      }

      outcome.response_time_ms = Date.now() - started;
      outcome.dns_status = fetchRes.dnsSummary;

      if (fetchRes.response) {
        const resp = fetchRes.response;
        outcome.status_code = resp.status;
        outcome.initial_status_code = fetchRes.initialStatusCode;
        outcome.tls_status = fetchRes.finalUrl.startsWith("https://") ? "Valid HTTPS handshake" : "HTTP (no TLS)";

        const classified = classifyHttpResponse(resp.status);
        outcome.status = classified.status;
        outcome.transport_status = classified.transport;
        outcome.health_status = classified.health;
        outcome.error_kind = classified.errorKind;
        outcome.error = classified.error;

        if (resp.status >= 500 && attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 600));
          continue;
        }
        return outcome;
      }

      const dnsFailed = fetchRes.dnsSummary.includes("NXDOMAIN") || fetchRes.dnsSummary.includes("No A/AAAA");
      const classified = classifyNetworkFailure(dnsFailed ? `DNS NXDOMAIN (${fetchRes.dnsSummary})` : "Request failed");
      outcome.status = "down";
      outcome.transport_status = classified.transport;
      outcome.health_status = "ERROR";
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
      outcome.transport_status = classified.transport;
      outcome.health_status = "ERROR";
      outcome.error_kind = classified.kind;
      outcome.tls_status = classified.tlsStatus;
      outcome.error = classified.readable;
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
    }
  }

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
  } catch { /* fall through */ }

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

    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    let scopedUserId: string | null = null;
    if (token && token !== serviceRoleKey && token !== anonKey) {
      scopedUserId = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    }

    if (!scopedUserId && token !== serviceRoleKey && reqBody.trigger !== "cron") {
      return new Response(
        JSON.stringify({ error: "Authentication required" }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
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
        .select("id, name, url, alert_email, enabled, user_id, last_status, last_status_code, first_monitored_at, consecutive_failures, failure_threshold, last_success_at, downtime_started_at")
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
      const prevState = dbStatusToPolicyState(domain);
      const threshold = Math.max(1, domain.failure_threshold ?? 2);

      if (result.status === "up") {
        const { data: openIncData } = await adminClient
          .from("monitoring_incidents")
          .select("id, incident_ref, detected_at, last_success_at, http_status, downtime_email_sent, recovery_email_sent, screenshot_path, screenshot_status")
          .eq("domain_id", domain.id)
          .eq("status", "OPEN")
          .order("detected_at", { ascending: false })
          .limit(1)
          .maybeSingle();

        const openInc = openIncData as IncidentRow | null;
        const isRecovery = Boolean(openInc) || prevState === "DOWN";
        const newState: MonitorState = isRecovery ? "RECOVERED" : "UP";

        await supabase.from("checks").insert({
          domain_id: result.domain_id,
          status: "up",
          transport_status: result.transport_status,
          health_status: result.health_status,
          status_code: result.status_code,
          initial_status_code: result.initial_status_code,
          previous_status: prevState,
          new_status: newState,
          response_time_ms: result.response_time_ms,
          dns_status: result.dns_status,
          tls_status: result.tls_status,
          error_kind: result.error_kind,
          attempt_count: result.attempt_count,
          error: result.error,
        });

        await supabase
          .from("domains")
          .update({
            last_status: "up",
            transport_status: result.transport_status,
            health_status: result.health_status,
            last_status_code: result.status_code,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            first_monitored_at: domain.first_monitored_at ?? nowIso,
            last_success_at: nowIso,
            consecutive_failures: 0,
            downtime_started_at: null,
            last_error: result.error,
          })
          .eq("id", domain.id);

        if (prevState === "UNKNOWN") {
          await recordStatusTransition(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            previousStatus: "UNKNOWN",
            newStatus: "UP",
            previousHttpStatus: domain.last_status_code ?? null,
            newHttpStatus: result.status_code,
          });
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: "initial_check",
            title: `Initial HTTP ${result.status_code} check completed — UP`,
            details: { status_code: result.status_code, response_time_ms: result.response_time_ms, dns: result.dns_status },
          });
        } else if (isRecovery) {
          const startedAtMs = new Date(openInc?.detected_at ?? domain.downtime_started_at ?? nowIso).getTime();
          const durationSec = Math.max(1, Math.round((Date.now() - startedAtMs) / 1000));
          const durationLabel = formatDurationHuman(durationSec);
          const incRef = openInc?.incident_ref ?? `DP-INC-${domain.id.slice(0, 6).toUpperCase()}`;

          if (openInc) {
            await adminClient
              .from("monitoring_incidents")
              .update({
                status: "RESOLVED",
                new_status: "RECOVERED",
                recovered_at: nowIso,
                duration_seconds: durationSec,
                recovery_http_status: result.status_code,
                recovery_response_time_ms: result.response_time_ms,
                updated_at: nowIso,
              })
              .eq("id", openInc.id);
          }

          await recordStatusTransition(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            incidentId: openInc?.id ?? null,
            incidentRef: incRef,
            previousStatus: "DOWN",
            newStatus: "RECOVERED",
            previousHttpStatus: openInc?.http_status ?? domain.last_status_code ?? null,
            newHttpStatus: result.status_code,
          });

          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            incidentId: openInc?.id ?? null,
            incidentRef: incRef,
            eventType: "recovered",
            title: `Website recovered — HTTP ${result.status_code} UP after ${durationLabel}`,
            details: { duration_seconds: durationSec, http_status: result.status_code, response_time_ms: result.response_time_ms },
          });

          if (openInc && !openInc.recovery_email_sent) {
            const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
            const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
            const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incRef)}`;
            const subject = `[DomainPulses Recovery] Website Online – ${domain.name}`;
            const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px">
              <h2 style="color:#059669;margin-top:0">DomainPulses – Website Recovery Notice</h2>
              <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
              <p style="color:#334155;font-size:14px">Your monitored website has recovered to <strong>HTTP ${result.status_code ?? 200} (UP)</strong>.</p>
              <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
                <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Transition:</td><td>DOWN → RECOVERED (UP)</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Incident ID:</td><td>${incRef}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Recovery Timestamp:</td><td>${nowIso}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Downtime Duration:</td><td>${durationLabel}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Recovery HTTP Status:</td><td>HTTP ${result.status_code ?? 200}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Response Time:</td><td>${result.response_time_ms ?? 0}ms</td></tr>
              </table>
              <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#059669;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incRef}</a></p>
              <p style="color:#64748b;font-size:12px">Incident ${incRef} has been marked RESOLVED in your Email Alert Center.</p>
            </div>`;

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
              previousStatus: "DOWN",
              newStatus: "RECOVERED",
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
        // Probe returned non-200 or network/DNS/TLS failure
        const nextFailures = (domain.consecutive_failures ?? 0) + 1;
        const confirmedOffline = nextFailures >= threshold || domain.last_status === "down";
        const newState: MonitorState = confirmedOffline ? "DOWN" : prevState;

        await supabase.from("checks").insert({
          domain_id: result.domain_id,
          status: "down",
          transport_status: result.transport_status,
          health_status: result.health_status,
          status_code: result.status_code,
          initial_status_code: result.initial_status_code,
          previous_status: prevState,
          new_status: newState,
          response_time_ms: result.response_time_ms,
          dns_status: result.dns_status,
          tls_status: result.tls_status,
          error_kind: result.error_kind,
          attempt_count: result.attempt_count,
          error: result.error,
        });

        await supabase
          .from("domains")
          .update({
            last_status: confirmedOffline ? "down" : (domain.last_status ?? "unknown"),
            transport_status: result.transport_status,
            health_status: result.health_status,
            last_status_code: result.status_code,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            first_monitored_at: domain.first_monitored_at ?? nowIso,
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
            title: `Check failed (${nextFailures}/${threshold} before DOWN transition): ${result.error ?? "Unavailable"}`,
            details: { http_status: result.status_code, attempt_count: result.attempt_count, dns: result.dns_status, tls: result.tls_status },
          });
        } else {
          const { data: existingIncData } = await adminClient
            .from("monitoring_incidents")
            .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, screenshot_path, screenshot_status")
            .eq("domain_id", domain.id)
            .eq("status", "OPEN")
            .order("detected_at", { ascending: false })
            .limit(1)
            .maybeSingle();

          const existingInc = existingIncData as IncidentRow | null;
          if (existingInc) {
            const elapsedSec = Math.max(1, Math.round((Date.now() - new Date(existingInc.detected_at).getTime()) / 1000));
            const patch: Record<string, unknown> = {
              duration_seconds: elapsedSec,
              http_status: result.status_code,
              failure_reason: result.error,
              updated_at: nowIso,
            };

            // Bounded screenshot retry once if previously marked retry_scheduled
            if (existingInc.screenshot_status === "retry_scheduled" && !existingInc.screenshot_path) {
              try {
                const retryShot = await captureIncidentScreenshot(adminClient, {
                  domainUrl: domain.url,
                  domainName: domain.name,
                  ownerId: domain.user_id,
                  incidentRef: existingInc.incident_ref,
                  targetHttpStatus: result.status_code,
                });
                patch.screenshot_provider = retryShot.provider;
                patch.screenshot_requested_at = retryShot.requestedAt;
                patch.screenshot_completed_at = retryShot.completedAt;
                patch.screenshot_status = retryShot.status === "retry_scheduled" ? "failed" : retryShot.status;
                patch.screenshot_path = retryShot.path;
                patch.screenshot_captured_at = retryShot.path ? retryShot.completedAt : null;
                patch.screenshot_error = retryShot.error;
                if (retryShot.status === "captured" && retryShot.path) {
                  patch.last_good_screenshot_path = retryShot.path;
                  patch.last_good_screenshot_at = retryShot.completedAt;
                }
              } catch {
                patch.screenshot_status = "failed";
                patch.screenshot_error = "Screenshot retry failed safely without blocking monitor.";
              }
            }

            await adminClient.from("monitoring_incidents").update(patch).eq("id", existingInc.id);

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
            const { data: prevShot } = await adminClient
              .from("monitoring_incidents")
              .select("last_good_screenshot_path, last_good_screenshot_at")
              .eq("domain_id", domain.id)
              .not("last_good_screenshot_path", "is", null)
              .order("detected_at", { ascending: false })
              .limit(1)
              .maybeSingle();

            const prevGood = prevShot as { last_good_screenshot_path?: string | null; last_good_screenshot_at?: string | null } | null;
            const prevHttp = domain.last_status_code ?? (prevState === "UP" ? 200 : null);

            const { data: insertedInc, error: insertIncErr } = await adminClient
              .from("monitoring_incidents")
              .insert({
                user_id: domain.user_id,
                domain_id: domain.id,
                domain_name: domain.name,
                status: "OPEN",
                previous_status: prevState === "PAUSED" ? "UNKNOWN" : prevState,
                new_status: "DOWN",
                previous_http_status: prevHttp,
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
              return result;
            }

            const incident = insertedInc as IncidentRow | null;
            if (incident) {
              await recordStatusTransition(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                previousStatus: prevState === "PAUSED" ? "UNKNOWN" : prevState,
                newStatus: "DOWN",
                previousHttpStatus: prevHttp,
                newHttpStatus: result.status_code,
                failureReason: result.error,
              });

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "downtime_confirmed",
                title: `Transition ${prevState} (HTTP ${prevHttp ?? "N/A"}) → DOWN (${result.error ?? "Unavailable"})`,
                details: {
                  previous_status: prevState,
                  previous_http_status: prevHttp,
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

              let shot;
              try {
                shot = await captureIncidentScreenshot(adminClient, {
                  domainUrl: domain.url,
                  domainName: domain.name,
                  ownerId: domain.user_id,
                  incidentRef: incident.incident_ref,
                  targetHttpStatus: result.status_code,
                });
              } catch (shotErr) {
                const nowErrIso = new Date().toISOString();
                shot = {
                  status: "failed" as const,
                  provider: "none" as const,
                  path: null,
                  requestedAt: nowIso,
                  completedAt: nowErrIso,
                  error: shotErr instanceof Error ? shotErr.message : String(shotErr),
                  signedUrl: null,
                  base64Png: null,
                  transientRetryable: false,
                };
              }

              await adminClient
                .from("monitoring_incidents")
                .update({
                  screenshot_provider: shot.provider,
                  screenshot_requested_at: shot.requestedAt,
                  screenshot_completed_at: shot.completedAt,
                  screenshot_status: shot.status,
                  screenshot_path: shot.path,
                  screenshot_captured_at: shot.path ? shot.completedAt : null,
                  screenshot_error: shot.error,
                  ...(shot.status === "captured" && shot.path
                    ? { last_good_screenshot_path: shot.path, last_good_screenshot_at: shot.completedAt }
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
                  ? `Downtime screenshot captured via ${shot.provider} (${shot.status})`
                  : `Screenshot ${shot.status} (${shot.provider}): ${shot.error ?? "Unavailable"}`,
                details: {
                  screenshot_provider: shot.provider,
                  screenshot_status: shot.status,
                  screenshot_path: shot.path,
                  error: shot.error,
                },
              });

              const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
              const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
              const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incident.incident_ref)}`;
              const subject = `[DomainPulses Alert] Website Offline – ${domain.name}`;
              const screenshotSection = shot.signedUrl
                ? `<p><strong>Screenshot Evidence (${shot.provider}):</strong> Captured at ${shot.completedAt}. <a href="${shot.signedUrl}">View authenticated screenshot</a></p>`
                : `<p><strong>Screenshot Evidence:</strong> ${shot.error ?? "Website unreachable for screenshot capture."}</p>`;

              const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #fecaca;border-radius:12px">
                <h2 style="color:#dc2626;margin-top:0">DomainPulses – Website Downtime Alert</h2>
                <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
                <p style="color:#334155;font-size:14px">Your monitored website has transitioned from <strong>${prevState}</strong> to <strong>DOWN</strong>.</p>
                <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
                  <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Previous Status:</td><td>${prevState}${prevHttp ? ` (HTTP ${prevHttp})` : ""}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">New Status:</td><td><strong>DOWN</strong></td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Incident ID:</td><td>${incident.incident_ref}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Last Successful HTTP 200 Check:</td><td>${domain.last_success_at ?? "Never recorded"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Failure Detected At:</td><td>${nowIso}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">HTTP Response:</td><td>${result.status_code !== null ? `HTTP ${result.status_code}` : "No HTTP response"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">DNS Status:</td><td>${result.dns_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">SSL/TLS Status:</td><td>${result.tls_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Failure Reason:</td><td>${result.error ?? "Connection failed"}</td></tr>
                </table>
                ${screenshotSection}
                <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#dc2626;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incident.incident_ref}</a></p>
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
                previousStatus: prevState,
                newStatus: "DOWN",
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
                  ? `Downtime email accepted by provider for ${recipient}`
                  : `Downtime email ${mailRes.status}: ${mailRes.error ?? "not delivered"}`,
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
        policy: "Two-layer availability & health (HTTP 200-499 transport REACHABLE with exact health status; confirmed DOWN only on sustained 5xx or DNS/TCP/TLS failure)",
        checked: results.length,
        up: upCount,
        down: downCount,
        results,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return new Response(
      JSON.stringify({ error: message }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }
});
