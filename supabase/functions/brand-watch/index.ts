import { createClient } from "npm:@supabase/supabase-js@2.57.4";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

interface WatchFinding {
  domain: string;
  matched_keyword: string;
  discovered_via: string;
  classification: "likely-legitimate" | "suspicious" | "unknown";
  abuse_type: "typosquatting" | "keyword" | "impersonation" | "homoglyph" | null;
  risk_severity: "low" | "medium" | "high" | "critical";
  whois: Record<string, unknown> | null;
  evidence: Record<string, unknown>;
}

const BRAND = "morningstar";

// Subdomains/properties owned by the brand — exact matches here are legitimate
const LEGITIMATE_SUFFIXES = [
  "morningstar.com", "morningstar.co.uk", "morningstar.ca", "morningstar.de",
  "morningstar.fr", "morningstar.es", "morningstar.it", "morningstar.nl",
  "morningstar.in", "morningstar.com.au", "morningstar.com.br", "morningstar.co.in",
  "morningstar.se", "morningstar.ch", "morningstar.ae", "morningstar.sg",
  "morningstar.jp", "morningstar.hk", "morningstar.mx", "morningstar.za",
  "morningstarquest.com", "morningstarindex.com", "morningstarcredit.com",
  "pitchbook.com", "morningstar.systems", "morningstaritplanning.com",
];

function isLegitimate(domain: string): boolean {
  const d = domain.toLowerCase();
  return LEGITIMATE_SUFFIXES.some((sfx) => d === sfx || d.endsWith(`.${sfx}`));
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const prev = new Array(n + 1).fill(0).map((_, j) => j);
  const curr = new Array(n + 1).fill(0);
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    for (let j = 0; j <= n; j++) prev[j] = curr[j];
  }
  return prev[n];
}

// Fetch hostnames from public certificate-transparency logs (crt.sh).
// Every TLS certificate issued for a public domain is logged here, so newly
// registered brand-bearing domains appear without any paid feed.
async function fetchCrtShHostnames(keyword: string): Promise<Array<{ name: string; issuer: string | null; notBefore: string | null }>> {
  const results: Array<{ name: string; issuer: string | null; notBefore: string | null }> = [];
  // Identity query: crt.sh's wildcard form (%.kw%) 404s from some networks,
  // while the bare term matches any name containing the keyword.
  const q = keyword.replace(/\s+/g, "");
  try {
    const url = `https://crt.sh/json?q=${encodeURIComponent(q)}&exclude=expired`;
    const resp = await fetch(url, {
      headers: { "User-Agent": "DomainPulses/1.0 (brand monitoring)" },
      signal: AbortSignal.timeout(25000),
    });
    if (!resp.ok) return results;
    const raw = await resp.text();
    // crt.sh can return malformed JSON on large result sets; parse defensively
    let entries: Array<{ name_value?: string; issuer_name?: string; not_before?: string }>;
    try {
      entries = JSON.parse(raw);
    } catch {
      // try newline-delimited JSON objects
      for (const line of raw.split("\n")) {
        try {
          const e = JSON.parse(line);
          if (e.name_value) entries.push(e);
        } catch { /* skip */ }
      }
      return results;
    }
    for (const e of entries.slice(0, 300)) {
      const issuerMatch = e.issuer_name?.match(/O=([^,]+)/);
      for (const name of (e.name_value ?? "").split("\n")) {
        const clean = name.trim().toLowerCase().replace(/^\*\./, "");
        // must be a plausible hostname (org names like "Morningstar, Inc." appear in cert entries)
        if (clean && clean.includes(".") && /^[a-z0-9.-]+$/.test(clean) && !clean.includes(" ")) {
          results.push({ name: clean, issuer: issuerMatch?.[1]?.trim() ?? null, notBefore: e.not_before ?? null });
        }
      }
    }
  } catch (err) {
    console.error(`crt.sh fetch failed for ${keyword}:`, err);
  }
  return results;
}

async function fetchRdap(domain: string): Promise<Record<string, unknown> | null> {
  try {
    const resp = await fetch(`https://rdap.org/domain/${domain}`, {
      headers: { "Accept": "application/rdap+json" },
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const registrar = data.entities?.find((e: { roles?: string[] }) => e.roles?.includes("registrar"))?.vcardArray?.[1]
      ?.find((v: unknown[]) => v[0] === "fn")?.[3] ?? null;
    const registrationDate = data.events?.find((ev: { eventAction: string }) => ev.eventAction === "registration")?.eventDate ?? null;
    const expiryDate = data.events?.find((ev: { eventAction: string }) => ev.eventAction === "expiration")?.eventDate ?? null;
    return {
      registrar,
      registration_date: registrationDate,
      expiry_date: expiryDate,
      status: data.status ?? [],
      name_servers: (data.nameservers ?? []).map((ns: { ldhName: string }) => ns.ldhName).filter(Boolean),
    };
  } catch {
    return null;
  }
}

function classify(
  hostname: string,
  keyword: string,
  cert: { issuer: string | null; notBefore: string | null } | null,
): { classification: WatchFinding["classification"]; abuse_type: WatchFinding["abuse_type"]; risk_severity: WatchFinding["risk_severity"]; edit_distance: number } {
  if (isLegitimate(hostname)) {
    return { classification: "likely-legitimate", abuse_type: null, risk_severity: "low", edit_distance: 0 };
  }

  const label = hostname.split(".")[0].replace(/[-_.]/g, "");
  const brandCompact = keyword.replace(/\s+/g, "");
  const dist = levenshtein(label, brandCompact);
  const containsBrand = label.includes(brandCompact);
  // Lookalikes that do NOT contain the brand (typos like morningtstar)
  const isLookalike = !containsBrand && dist <= 3;

  // Recently issued cert => recently touched => higher interest
  const certDate = cert?.notBefore ? new Date(cert.notBefore) : null;
  const daysSinceCert = certDate ? Math.floor((Date.now() - certDate.getTime()) / 86400000) : null;
  const freshCert = daysSinceCert !== null && daysSinceCert <= 60;

  let abuseType: WatchFinding["abuse_type"];
  if (isLookalike) abuseType = dist <= 2 ? "typosquatting" : "homoglyph";
  else if (containsBrand && /[-_.]/.test(hostname.split(".")[0])) abuseType = "keyword";
  else if (containsBrand) abuseType = "impersonation";
  else abuseType = "keyword";

  // Risk: close lookalike on a fresh cert = critical; brand-bearing third-party = lower
  let severity: WatchFinding["risk_severity"];
  if (isLookalike && dist <= 2) severity = "critical";
  else if (isLookalike || (containsBrand && freshCert)) severity = "high";
  else if (containsBrand && dist <= 2) severity = "medium";
  else severity = "low";

  // Known brand subdomain patterns (e.g. investor-relations.morningstar.com on
  // a brand-owned TLD) stay legitimate regardless of freshness
  const classification: WatchFinding["classification"] = containsBrand && hostname.endsWith(`.${brandCompact}.com`)
    ? "likely-legitimate"
    : severity === "low" && containsBrand ? "unknown" : severity === "low" ? "unknown" : "suspicious";

  return { classification, abuse_type: abuseType, risk_severity: severity, edit_distance: dist };
}

async function sendBrandWatchEmail(findings: WatchFinding[], runId: string): Promise<{ sent: boolean; error: string | null }> {
  const resendKey = Deno.env.get("RESEND_API_KEY");
  if (!resendKey) return { sent: false, error: "RESEND_API_KEY not configured" };

  const admin = createClient(Deno.env.get("SUPABASE_URL") as string, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string);
  const { data: setting } = await admin.from("app_settings").select("email").eq("id", "alert_email").maybeSingle();
  const recipient = (setting as { email: string | null } | null)?.email;
  if (!recipient) return { sent: false, error: "No alert email configured" };

  const rows = findings.map((f) => `<tr>
    <td style="padding:6px;border:1px solid #ddd;font-family:monospace">${f.domain}</td>
    <td style="padding:6px;border:1px solid #ddd">${f.matched_keyword}</td>
    <td style="padding:6px;border:1px solid #ddd">${f.discovered_via}</td>
    <td style="padding:6px;border:1px solid #ddd;font-weight:bold">${f.risk_severity}</td>
    <td style="padding:6px;border:1px solid #ddd">${f.classification}</td>
  </tr>`).join("");

  const html = `
    <h2 style="font-family:sans-serif">New Brand Watch Findings — ${BRAND}</h2>
    <p style="font-family:sans-serif">${findings.length} new domain(s) discovered containing or resembling your brand keywords.</p>
    <table style="border-collapse:collapse;font-family:sans-serif;font-size:13px">
      <thead><tr><th style="padding:6px;border:1px solid #ddd">Domain</th><th style="padding:6px;border:1px solid #ddd">Keyword</th><th style="padding:6px;border:1px solid #ddd">Source</th><th style="padding:6px;border:1px solid #ddd">Risk</th><th style="padding:6px;border:1px solid #ddd">Class</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <p style="font-family:sans-serif;font-size:12px;color:#666">Run ID: ${runId}</p>`;

  try {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: Deno.env.get("RESEND_FROM_EMAIL") ?? "Domain Monitor <onboarding@resend.dev>",
        to: [recipient],
        subject: `[Brand Watch] ${findings.length} new Morningstar-related domain(s)`,
        html,
      }),
      signal: AbortSignal.timeout(10000),
    });
    if (!resp.ok) {
      const text = await resp.text();
      let reason = `Email API error ${resp.status}`;
      try {
        const errJson = JSON.parse(text);
        if (errJson?.message) reason += `: ${errJson.message}`;
      } catch { /* keep base reason */ }
      if (resp.status === 403) {
        reason += " — verify your sending domain in Resend or set RESEND_FROM_EMAIL";
      }
      return { sent: false, error: reason };
    }
    return { sent: true, error: null };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  const admin = createClient(Deno.env.get("SUPABASE_URL") as string, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string);
  let runId: string | null = null;

  try {
    // Allow triggering a run for a specific keyword (from the UI) or all active keywords
    let body: { keyword?: string } = {};
    try {
      const text = await req.text();
      if (text) body = JSON.parse(text);
    } catch { /* empty body is fine */ }

    const { data: keywords, error: kwError } = body.keyword
      ? { data: [{ keyword: body.keyword }], error: null }
      : await admin.from("brand_keywords").select("keyword").eq("active", true);
    if (kwError) throw kwError;

    const { data: run, error: runError } = await admin
      .from("brand_watch_runs")
      .insert({ status: "running" })
      .select()
      .single();
    if (runError) throw runError;
    runId = (run as { id: string }).id;

    const allFindings: WatchFinding[] = [];
    let scanned = 0;

    for (const kw of keywords ?? []) {
      const keyword = (kw as { keyword: string }).keyword;
      const hosts = await fetchCrtShHostnames(keyword);
      scanned += hosts.length;

      // Deduplicate within this run
      const seen = new Set<string>();
      for (const cert of hosts) {
        if (seen.has(cert.name)) continue;
        seen.add(cert.name);

        const cls = classify(cert.name, keyword, cert);
        const { data: existing } = await admin
          .from("brand_watch_domains")
          .select("id, first_seen, risk_severity")
          .eq("domain", cert.name)
          .maybeSingle();

        if (existing) {
          // Known domain: refresh last_seen; upgrade severity if risk increased
          const update: Record<string, unknown> = { last_seen: new Date().toISOString() };
          const sevRank: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 };
          if (sevRank[cls.risk_severity] > sevRank[(existing as { risk_severity: string }).risk_severity]) {
            update.risk_severity = cls.risk_severity;
            update.abuse_type = cls.abuse_type;
          }
          await admin.from("brand_watch_domains").update(update).eq("id", (existing as { id: string }).id);
          continue;
        }

        // New finding: pull WHOIS/RDAP and store
        const rdap = await fetchRdap(cert.name);
        allFindings.push({
          domain: cert.name,
          matched_keyword: keyword,
          discovered_via: "crt.sh",
          classification: cls.classification,
          abuse_type: cls.abuse_type,
          risk_severity: cls.risk_severity,
          whois: rdap,
          evidence: {
            edit_distance: cls.edit_distance,
            certificate_issuer: cert.issuer,
            certificate_not_before: cert.notBefore,
            source: "certificate-transparency logs (crt.sh)",
          },
        });

        await admin.from("brand_watch_domains").insert({
          domain: cert.name,
          matched_keyword: keyword,
          discovered_via: "crt.sh",
          classification: cls.classification,
          abuse_type: cls.abuse_type,
          risk_severity: cls.risk_severity,
          whois: rdap,
          evidence: {
            edit_distance: cls.edit_distance,
            certificate_issuer: cert.issuer,
            certificate_not_before: cert.notBefore,
            source: "certificate-transparency logs (crt.sh)",
          },
        });
      }
    }

    // Email alert for new high/critical-risk findings
    let emailResult = { sent: false, error: "No new high-risk findings" };
    const highRisk = allFindings.filter((f) => f.risk_severity === "high" || f.risk_severity === "critical");
    if (highRisk.length > 0) {
      emailResult = await sendBrandWatchEmail(highRisk, runId);
      if (allFindings.length > 0) {
        await admin
          .from("brand_watch_domains")
          .update({ email_sent: emailResult.sent, email_error: emailResult.error })
          .in("domain", highRisk.map((f) => f.domain));
      }
    }

    await admin
      .from("brand_watch_runs")
      .update({
        finished_at: new Date().toISOString(),
        domains_scanned: scanned,
        new_findings: allFindings.length,
        status: "completed",
      })
      .eq("id", runId);

    return new Response(
      JSON.stringify({
        run_id: runId,
        domains_scanned: scanned,
        new_findings: allFindings.length,
        high_risk: highRisk.length,
        email: emailResult,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    console.error("brand-watch error:", err);
    if (runId) {
      await admin
        .from("brand_watch_runs")
        .update({ finished_at: new Date().toISOString(), status: "failed", error: message })
        .eq("id", runId);
    }
    return new Response(
      JSON.stringify({ error: message }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});
