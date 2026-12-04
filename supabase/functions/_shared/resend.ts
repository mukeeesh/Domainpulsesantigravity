import type { SupabaseClient } from "npm:@supabase/supabase-js@2.57.4";

export type DeliveryLifecycleStatus =
  | "pending"
  | "queued"
  | "accepted"
  | "delivered"
  | "bounced"
  | "failed"
  | "retry_scheduled"
  | "not_configured"
  | "disabled";

export interface ResendDomainStatus {
  name: string;
  status: string;
  region?: string;
}

export interface ResendConfigDiagnostic {
  provider: "resend";
  apiKeyConfigured: boolean;
  webhookSecretConfigured: boolean;
  fromEmail: string;
  usingDefaultOnboarding: boolean;
  senderDomain: string | null;
  domainVerified: boolean;
  domainStatus: string;
  domains: ResendDomainStatus[];
  diagnosticError: string | null;
}

export function extractSenderEmailAddress(fromHeader: string): string {
  const match = fromHeader.match(/<([^>]+)>/);
  return (match ? match[1] : fromHeader).trim().toLowerCase();
}

export function extractEmailDomain(emailOrFrom: string): string | null {
  const addr = extractSenderEmailAddress(emailOrFrom);
  const at = addr.lastIndexOf("@");
  if (at <= 0 || at === addr.length - 1) return null;
  return addr.slice(at + 1).toLowerCase();
}

export function resolveResendSender(): {
  from: string;
  senderEmail: string;
  senderDomain: string | null;
  usingDefaultOnboarding: boolean;
} {
  const raw = Deno.env.get("RESEND_FROM_EMAIL")?.trim() ?? "";
  const from = raw || "Domain Monitor <onboarding@resend.dev>";
  const senderEmail = extractSenderEmailAddress(from);
  const senderDomain = extractEmailDomain(senderEmail);
  const usingDefaultOnboarding = !raw || senderDomain === "resend.dev";
  return { from, senderEmail, senderDomain, usingDefaultOnboarding };
}

export async function inspectResendConfiguration(
  admin?: SupabaseClient,
): Promise<ResendConfigDiagnostic> {
  const apiKey = Deno.env.get("RESEND_API_KEY")?.trim() ?? "";
  const webhookSecret = Deno.env.get("RESEND_WEBHOOK_SECRET")?.trim() ?? "";
  const { from, senderDomain, usingDefaultOnboarding } = resolveResendSender();

  const base: ResendConfigDiagnostic = {
    provider: "resend",
    apiKeyConfigured: Boolean(apiKey),
    webhookSecretConfigured: Boolean(webhookSecret),
    fromEmail: from,
    usingDefaultOnboarding,
    senderDomain,
    domainVerified: false,
    domainStatus: !apiKey ? "missing_api_key" : usingDefaultOnboarding ? "onboarding_sandbox" : "unknown",
    domains: [],
    diagnosticError: !apiKey
      ? "RESEND_API_KEY is not configured in Supabase Edge Function Secrets."
      : usingDefaultOnboarding
      ? "RESEND_FROM_EMAIL is not configured (currently using onboarding@resend.dev). Verify your domain at https://resend.com/domains and set RESEND_FROM_EMAIL."
      : null,
  };

  if (apiKey) {
    try {
      const resp = await fetch("https://api.resend.com/domains", {
        method: "GET",
        headers: { Authorization: `Bearer ${apiKey}` },
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) {
        const json = await resp.json() as { data?: Array<{ name?: string; status?: string; region?: string }> };
        const domains: ResendDomainStatus[] = (json.data ?? [])
          .filter((d) => typeof d?.name === "string")
          .map((d) => ({
            name: d.name!,
            status: String(d.status ?? "unknown"),
            region: d.region,
          }));
        base.domains = domains;

        if (senderDomain && !usingDefaultOnboarding) {
          const matched = domains.find((d) => d.name.toLowerCase() === senderDomain);
          if (matched) {
            base.domainStatus = matched.status;
            base.domainVerified = matched.status.toLowerCase() === "verified";
            if (!base.domainVerified) {
              base.diagnosticError = `Sender domain "${senderDomain}" status in Resend is "${matched.status}". Complete DNS verification at https://resend.com/domains.`;
            }
          } else {
            base.domainStatus = "not_found_in_resend";
            base.domainVerified = false;
            base.diagnosticError = `Sender domain "${senderDomain}" is not added to this Resend account. Add and verify it at https://resend.com/domains.`;
          }
        } else if (domains.length > 0 && usingDefaultOnboarding) {
          const firstVerified = domains.find((d) => d.status.toLowerCase() === "verified");
          if (firstVerified) {
            base.diagnosticError = `Verified domain "${firstVerified.name}" found in Resend, but RESEND_FROM_EMAIL is unset (still falling back to onboarding@resend.dev).`;
          } else {
            base.diagnosticError = `Domain "${domains[0].name}" in Resend has status "${domains[0].status}". Verify DNS records at https://resend.com/domains and set RESEND_FROM_EMAIL.`;
          }
        }
      } else {
        const txt = await resp.text().catch(() => "");
        if (resp.status === 401 || resp.status === 403) {
          // Some restricted Resend sending-only API keys cannot list /domains; don't block sending if from domain was configured
          base.domainStatus = usingDefaultOnboarding ? "onboarding_sandbox" : "key_send_only";
          base.domainVerified = !usingDefaultOnboarding;
        } else {
          base.diagnosticError = `Resend /domains returned HTTP ${resp.status}: ${txt.slice(0, 140)}`;
        }
      }
    } catch (err) {
      base.diagnosticError = `Failed to inspect Resend domains: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  if (admin) {
    try {
      await admin
        .from("email_provider_config")
        .upsert(
          {
            id: 1,
            provider: "resend",
            from_email: base.fromEmail,
            sender_domain: base.senderDomain,
            domain_verified: base.domainVerified,
            domain_status: base.domainStatus,
            webhook_configured: base.webhookSecretConfigured,
            last_error: base.diagnosticError,
            domains_snapshot: base.domains,
            updated_at: new Date().toISOString(),
          },
          { onConflict: "id" },
        );
    } catch { /* non-blocking diagnostics sync */ }
  }

  return base;
}

export interface SendResendParams {
  to: string[];
  subject: string;
  html: string;
  attachments?: Array<{ filename: string; content: string }>;
  idempotencyHeaderKey?: string;
}

export interface SendResendOutcome {
  accepted: boolean;
  status: DeliveryLifecycleStatus;
  permanentFailure: boolean;
  httpStatus: number | null;
  messageId: string | null;
  fromEmail: string;
  error: string | null;
  providerResponse: Record<string, unknown> | null;
}

export function classifyResendHttpFailure(status: number, parsed: Record<string, unknown> | null, rawText: string): {
  permanent: boolean;
  deliveryStatus: DeliveryLifecycleStatus;
  error: string;
} {
  const apiMsg = typeof parsed?.message === "string"
    ? parsed.message.trim()
    : typeof parsed?.error === "string"
    ? parsed.error.trim()
    : rawText.replace(/\s+/g, " ").trim().slice(0, 220);

  if (status === 401 || status === 403 || status === 422 || status === 400) {
    let hint = "";
    if (status === 403 && /testing emails|verify a domain|not verified/i.test(apiMsg)) {
      hint = " — verify your sending domain at https://resend.com/domains and configure RESEND_FROM_EMAIL.";
    }
    return {
      permanent: true,
      deliveryStatus: "failed",
      error: `Email API error ${status}${apiMsg ? `: ${apiMsg}` : ""}${hint}`,
    };
  }

  if (status === 429 || status >= 500) {
    return {
      permanent: false,
      deliveryStatus: "retry_scheduled",
      error: `Email API error ${status}${apiMsg ? `: ${apiMsg}` : ""}`,
    };
  }

  return {
    permanent: status >= 400 && status < 500,
    deliveryStatus: "failed",
    error: `Email API error ${status}${apiMsg ? `: ${apiMsg}` : ""}`,
  };
}

/**
 * Sends a real email via Resend REST API (`POST https://api.resend.com/emails`).
 * - Never logs/returns secrets
 * - Never automatically retries permanent 4xx errors (400/401/403/422)
 * - Retries transient 429 (honoring Retry-After) and 5xx once with bounded backoff
 * - Maps HTTP 2xx purely to `accepted` (true delivery confirmation comes from webhook)
 */
export async function sendViaResend(params: SendResendParams): Promise<SendResendOutcome> {
  const apiKey = Deno.env.get("RESEND_API_KEY")?.trim() ?? "";
  const { from } = resolveResendSender();

  if (!apiKey) {
    return {
      accepted: false,
      status: "not_configured",
      permanentFailure: true,
      httpStatus: null,
      messageId: null,
      fromEmail: from,
      error: "RESEND_API_KEY is not configured in Supabase Edge Function Secrets.",
      providerResponse: { error: "missing_resend_api_key" },
    };
  }

  let lastOutcome: SendResendOutcome = {
    accepted: false,
    status: "failed",
    permanentFailure: false,
    httpStatus: null,
    messageId: null,
    fromEmail: from,
    error: "Email send did not complete.",
    providerResponse: null,
  };

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      };
      if (params.idempotencyHeaderKey) {
        headers["Idempotency-Key"] = params.idempotencyHeaderKey;
      }

      const resp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers,
        body: JSON.stringify({
          from,
          to: params.to,
          subject: params.subject,
          html: params.html,
          ...(params.attachments && params.attachments.length > 0 ? { attachments: params.attachments } : {}),
        }),
        signal: AbortSignal.timeout(10000),
      });

      const rawText = await resp.text();
      let parsed: Record<string, unknown> | null = null;
      try {
        if (rawText) parsed = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        parsed = null;
      }

      if (resp.ok) {
        const messageId = typeof parsed?.id === "string" ? parsed.id : null;
        return {
          accepted: true,
          status: "accepted",
          permanentFailure: false,
          httpStatus: resp.status,
          messageId,
          fromEmail: from,
          error: null,
          providerResponse: {
            http_status: resp.status,
            ...(parsed ?? {}),
            accepted_at: new Date().toISOString(),
          },
        };
      }

      const classified = classifyResendHttpFailure(resp.status, parsed, rawText);
      lastOutcome = {
        accepted: false,
        status: classified.deliveryStatus,
        permanentFailure: classified.permanent,
        httpStatus: resp.status,
        messageId: null,
        fromEmail: from,
        error: classified.error,
        providerResponse: {
          http_status: resp.status,
          ...(parsed ?? { raw: rawText.slice(0, 300) }),
          failed_at: new Date().toISOString(),
        },
      };

      // NEVER retry permanent 4xx failures (e.g. unverified domain 403)
      if (classified.permanent || attempt === 2) {
        return lastOutcome;
      }

      const retryAfterRaw = resp.headers.get("retry-after");
      const retryMs = retryAfterRaw && /^\d+$/.test(retryAfterRaw)
        ? Math.min(Math.max(Number(retryAfterRaw) * 1000, 300), 3000)
        : 1000;
      await new Promise((r) => setTimeout(r, retryMs));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      lastOutcome = {
        accepted: false,
        status: "retry_scheduled",
        permanentFailure: false,
        httpStatus: null,
        messageId: null,
        fromEmail: from,
        error: `Email request network error: ${msg}`,
        providerResponse: { error: msg, failed_at: new Date().toISOString() },
      };
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 800));
        continue;
      }
    }
  }

  return lastOutcome;
}
