import { supabase, type Domain, type DomainIntel, type BrandAbuseAlert, type CveFinding, type BrandKeyword, type BrandWatchDomain, type BrandWatchRun, type SupportTicket, type TicketMessage, type TicketPriority, type TicketStatus, type EmailAlert, type FounderProfile, type Profile, type MembershipStatus } from '@/lib/supabase';
import { normalizeUrl, normalizeDomainName } from '@/lib/format';

export function userFacingError(error: unknown, fallback = 'Something went wrong. Please try again.'): string {
  const value = error as { message?: unknown; code?: unknown } | null;
  const message = typeof value?.message === 'string' ? value.message : '';
  const code = typeof value?.code === 'string' ? value.code : '';
  const lower = message.toLowerCase();
  if (
    code === '23505' ||
    lower.includes('domains_user_name_ci_unique_idx') ||
    lower.includes('already monitoring this domain')
  ) {
    return 'You are already monitoring this domain in your account.';
  }
  if (lower.includes('duplicate') || lower.includes('unique')) return 'This record already exists.';
  if (lower.includes('row-level security') || lower.includes('permission denied')) return 'You can only manage domains in your own account. Please sign in again and retry.';
  if (lower.includes('valid email')) return 'Enter a valid email address.';
  return message || fallback;
}

export async function signUpWithPolicy(email: string, password: string, fullName: string): Promise<void> {
  const response = await fetch(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/auth-signup`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${import.meta.env.VITE_SUPABASE_ANON_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ email, password, full_name: fullName }),
  });
  let body: { error?: unknown } = {};
  try {
    body = await response.json() as { error?: unknown };
  } catch {
    // The response status still determines the outcome.
  }
  if (!response.ok) {
    throw new Error(typeof body.error === 'string' ? body.error : 'Unable to create the account. Please try again.');
  }
}

function normalizeOptionalEmail(rawEmail?: string | null): string | null {
  const trimmed = rawEmail?.trim().toLowerCase() ?? '';
  if (!trimmed) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    throw new Error('Enter a valid alert email address.');
  }
  return trimmed;
}

export async function addDomain(rawUrl: string, alertEmail?: string | null): Promise<Domain> {
  const normalizedAlertEmail = normalizeOptionalEmail(alertEmail);
  const trimmed = rawUrl.trim();
  const url = normalizeUrl(trimmed);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('Enter a valid domain such as example.com.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    throw new Error('Enter a valid HTTP or HTTPS domain URL.');
  }
  const name = parsed.hostname.trim().toLowerCase().replace(/^www\./, '');
  if (!name || !name.includes('.') || !/^[a-z0-9.-]+$/.test(name) || name.startsWith('.') || name.endsWith('.') || name.includes('..')) {
    throw new Error('Enter a valid domain such as example.com.');
  }

  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in before adding a domain.');

  // User-scoped duplicate check (never relies on global domain existence)
  const { data: existing, error: existingErr } = await supabase
    .from('domains')
    .select('id')
    .eq('user_id', user.id)
    .eq('name', name)
    .limit(1)
    .maybeSingle();

  if (existingErr) throw existingErr;
  if (existing) {
    throw new Error(`You are already monitoring ${name} in your account (${user.email ?? 'current user'}).`);
  }

  const insertPayload: { name: string; url: string; alert_email?: string | null } = {
    name,
    url: parsed.toString(),
  };
  if (normalizedAlertEmail !== null) {
    insertPayload.alert_email = normalizedAlertEmail;
  }

  const { data, error } = await supabase
    .from('domains')
    .insert(insertPayload)
    .select()
    .maybeSingle();

  if (error) {
    if (error.code === '23505') {
      throw new Error(`You are already monitoring ${name} in your account (${user.email ?? 'current user'}).`);
    }
    throw error;
  }
  if (!data) throw new Error('The domain could not be saved. Please try again.');
  if (data.user_id && data.user_id !== user.id) {
    throw new Error('Domain ownership verification failed.');
  }
  return data as Domain;
}

export interface BulkAddResult {
  added: string[];
  failed: Array<{ name: string; error: string }>;
}

export async function addDomainsBulk(rawUrls: string[]): Promise<BulkAddResult> {
  const result: BulkAddResult = { added: [], failed: [] };
  const seen = new Set<string>();

  for (const raw of rawUrls) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const url = normalizeUrl(trimmed);
    const name = normalizeDomainName(url);
    if (!name) continue;
    if (seen.has(name)) {
      result.failed.push({ name, error: 'Duplicate domain in this submission.' });
      continue;
    }
    seen.add(name);

    try {
      await addDomain(url);
      result.added.push(name);
    } catch (err) {
      result.failed.push({ name, error: userFacingError(err, 'Could not add this domain.') });
    }
  }

  return result;
}

export async function deleteDomain(id: string): Promise<void> {
  const { error } = await supabase.from('domains').delete().eq('id', id);
  if (error) throw error;
}

export async function updateDomainAlertEmail(domainId: string, alertEmail: string | null): Promise<Domain> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to update alert settings.');
  const normalized = normalizeOptionalEmail(alertEmail);
  const { data, error } = await supabase
    .from('domains')
    .update({ alert_email: normalized })
    .eq('id', domainId)
    .eq('user_id', user.id)
    .select()
    .single();
  if (error) throw error;
  return data as Domain;
}

export async function toggleDomain(id: string, enabled: boolean): Promise<void> {
  const { error } = await supabase.from('domains').update({ enabled }).eq('id', id);
  if (error) throw error;
}

export async function fetchDomains(): Promise<Domain[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  const { data, error } = await supabase
    .from('domains')
    .select('*')
    .eq('user_id', user.id)
    .order('created_at', { ascending: false });
  if (error) throw error;
  return (data ?? []) as Domain[];
}

export async function fetchDomainChecks(domainId: string, limit = 50) {
  const { data, error } = await supabase
    .from('checks')
    .select('*')
    .eq('domain_id', domainId)
    .order('checked_at', { ascending: false })
    .limit(limit);
  if (error) throw error;
  return data ?? [];
}

async function getEdgeFunctionHeaders(requireAuth = false): Promise<Record<string, string>> {
  const { data: { session } } = await supabase.auth.getSession();
  const token = session?.access_token;
  if (requireAuth && !token) {
    throw new Error('Please sign in again to perform this action.');
  }
  return {
    Authorization: `Bearer ${token ?? import.meta.env.VITE_SUPABASE_ANON_KEY}`,
    apikey: import.meta.env.VITE_SUPABASE_ANON_KEY,
    'Content-Type': 'application/json',
  };
}

async function parseEdgeError(response: Response, fallbackPrefix: string): Promise<string> {
  let detail = '';
  try {
    const text = await response.text();
    try {
      const parsed = JSON.parse(text) as { error?: unknown; message?: unknown };
      if (typeof parsed.error === 'string' && parsed.error.trim()) detail = parsed.error.trim();
      else if (typeof parsed.message === 'string' && parsed.message.trim()) detail = parsed.message.trim();
      else detail = text.slice(0, 200);
    } catch {
      detail = text.slice(0, 200);
    }
  } catch {
    // ignore body read error
  }
  if (response.status === 401) return detail || 'Your session has expired. Please sign in again.';
  if (response.status === 403) return detail || 'Permission denied for this domain.';
  if (response.status === 429) return detail || 'Rate limit exceeded. Please wait a moment and try again.';
  return detail ? `${fallbackPrefix} (${response.status}): ${detail}` : `${fallbackPrefix} (${response.status})`;
}

export async function runChecks(domainId?: string): Promise<{ checked: number; up: number; down: number }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/check-domains`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(true),
    body: JSON.stringify(domainId ? { domain_id: domainId } : {}),
    signal: AbortSignal.timeout(45000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Check failed'));
  }
  const json = await response.json();
  if (json && typeof json.checked === 'number') {
    return { checked: json.checked, up: json.up, down: json.down };
  }
  throw new Error('Unexpected response from check function');
}

export async function fetchDomainIntel(domainId: string): Promise<DomainIntel | null> {
  const { data, error } = await supabase
    .from('domain_intel')
    .select('*')
    .eq('domain_id', domainId)
    .maybeSingle();
  if (error) throw error;
  return data as DomainIntel | null;
}

const inflightIntelLookups = new Map<string, Promise<DomainIntel>>();

export async function lookupDomainIntel(
  domain: Domain,
  options: { force?: boolean } = {},
): Promise<DomainIntel> {
  const key = `${domain.id}:${options.force ? 'force' : 'normal'}`;
  const existing = inflightIntelLookups.get(key);
  if (existing) return existing;

  const task = (async () => {
    const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/domain-lookup`;
    const headers = await getEdgeFunctionHeaders(true);
    let response: Response;
    try {
      response = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          domain_id: domain.id,
          domain_name: domain.name,
          domain_url: domain.url,
          force: options.force === true,
        }),
        signal: AbortSignal.timeout(60000),
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'TimeoutError') {
        throw new Error('Intelligence lookup timed out. Please try again.');
      }
      throw new Error(err instanceof Error ? err.message : 'Network error during intelligence lookup.');
    }

    if (!response.ok) {
      throw new Error(await parseEdgeError(response, 'Lookup failed'));
    }
    const json = await response.json();
    if (json?.error && !json?.whois && !json?.reputation) {
      throw new Error(String(json.error));
    }
    return {
      ...json,
      id: json.id ?? domain.id,
      domain_id: json.domain_id ?? domain.id,
      domain_name: json.domain_name ?? domain.name,
      updated_at: json.updated_at ?? new Date().toISOString(),
    } as DomainIntel;
  })();

  inflightIntelLookups.set(key, task);
  try {
    return await task;
  } finally {
    inflightIntelLookups.delete(key);
  }
}

// ---------- Support tickets ----------

export interface NewTicketInput {
  subject: string;
  category: string;
  priority: TicketPriority;
  description: string;
  attachment_url?: string | null;
}

export async function fetchTickets(): Promise<SupportTicket[]> {
  const { data, error } = await supabase
    .from('support_tickets')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) throw error;
  return (data ?? []) as SupportTicket[];
}

export async function createTicket(input: NewTicketInput): Promise<SupportTicket> {
  const { data, error } = await supabase
    .from('support_tickets')
    .insert({
      subject: input.subject.trim(),
      category: input.category,
      priority: input.priority,
      description: input.description.trim(),
      attachment_url: input.attachment_url?.trim() || null,
    })
    .select()
    .single();
  if (error) throw error;
  const ticket = data as SupportTicket;
  // Best-effort email notification — ticket creation must not fail on mail error
  try {
    await fetch(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/notify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${import.meta.env.VITE_SUPABASE_ANON_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ kind: 'ticket_created', ticket_id: ticket.id }),
    });
  } catch { /* notification is best-effort */ }
  return ticket;
}

export async function fetchTicketMessages(ticketId: string): Promise<TicketMessage[]> {
  const { data, error } = await supabase
    .from('ticket_messages')
    .select('*')
    .eq('ticket_id', ticketId)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as TicketMessage[];
}

export async function addTicketMessage(ticketId: string, body: string, isAdmin = false): Promise<TicketMessage> {
  const { data, error } = await supabase
    .from('ticket_messages')
    .insert({ ticket_id: ticketId, body, is_admin: isAdmin })
    .select()
    .single();
  if (error) throw error;
  return data as TicketMessage;
}

export async function updateTicketStatus(ticketId: string, status: TicketStatus, adminResponse?: string): Promise<void> {
  const { error } = await supabase
    .from('support_tickets')
    .update({ status, admin_response: adminResponse ?? null, updated_at: new Date().toISOString() })
    .eq('id', ticketId);
  if (error) throw error;
}

// ---------- Email alert log (admin dashboard) ----------

export async function fetchEmailAlerts(): Promise<EmailAlert[]> {
  const { data, error } = await supabase
    .from('email_alerts')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(200);
  if (error) throw error;
  return (data ?? []) as EmailAlert[];
}

// ---------- Profiles / membership (admin) ----------

export async function fetchProfiles(): Promise<Profile[]> {
  const { data, error } = await supabase
    .from('profiles')
    .select('*')
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as Profile[];
}

export async function setMembership(profileId: string, status: MembershipStatus, paidUntil: string | null): Promise<void> {
  // Admin-only privileged mutation via security-definer RPC
  const { error } = await supabase.rpc('set_membership', {
    p_profile_id: profileId,
    p_status: status,
    p_paid_until: paidUntil,
  });
  if (error) throw error;
}

// ---------- Founder profile (About page) ----------

export async function fetchFounderProfile(): Promise<FounderProfile | null> {
  const { data, error } = await supabase
    .from('founder_profile')
    .select('*')
    .eq('id', 1)
    .maybeSingle();
  if (error) throw error;
  return (data as FounderProfile | null) ?? null;
}

export async function updateFounderProfile(patch: Partial<Pick<FounderProfile, 'full_name' | 'title' | 'bio' | 'photo_url' | 'skills' | 'focus_areas' | 'email'>>): Promise<void> {
  const { error } = await supabase
    .from('founder_profile')
    .update({ ...patch, updated_at: new Date().toISOString() })
    .eq('id', 1);
  if (error) throw error;
}

// ---------- AI support chatbot ----------

export async function sendChatMessage(messages: Array<{ role: 'user' | 'assistant'; content: string }>): Promise<{ reply: string; source: 'ai' | 'rules' }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/ai-chat`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(false),
    body: JSON.stringify({ messages }),
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Chat failed'));
  }
  const json = await response.json();
  if (!json?.reply) throw new Error('Chat returned no reply');
  return { reply: json.reply, source: json.source === 'ai' ? 'ai' : 'rules' };
}

export async function fetchBrandAbuseAlerts(domainId: string): Promise<BrandAbuseAlert[]> {
  const { data, error } = await supabase
    .from('brand_abuse_alerts')
    .select('*')
    .eq('domain_id', domainId)
    .order('detected_at', { ascending: false });
  if (error) throw error;
  return (data ?? []) as BrandAbuseAlert[];
}

export async function getAlertEmail(): Promise<string | null> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return null;
  const { data, error } = await supabase
    .from('profiles')
    .select('alert_email')
    .eq('id', user.id)
    .maybeSingle();
  if (error) throw error;
  return (data as { alert_email: string | null } | null)?.alert_email ?? null;
}

export async function setAlertEmail(email: string | null): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to save alert settings.');
  const normalized = normalizeOptionalEmail(email);
  const { error } = await supabase
    .from('profiles')
    .update({ alert_email: normalized, updated_at: new Date().toISOString() })
    .eq('id', user.id);
  if (error) throw error;
}

export interface EmailTestResult {
  sent: boolean;
  recipient?: string;
  error: string | null;
}

export async function sendTestAlertEmail(options?: { email?: string | null; domainId?: string }): Promise<EmailTestResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/email-test`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(true),
    body: JSON.stringify({
      ...(options?.email ? { email: options.email } : {}),
      ...(options?.domainId ? { domain_id: options.domainId } : {}),
    }),
    signal: AbortSignal.timeout(20000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Email test failed'));
  }
  const json = await response.json();
  return { sent: !!json.sent, recipient: json.recipient, error: json.error ?? null };
}

export async function scanCves(domain: Domain): Promise<{ found: number }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/cve-scan`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(true),
    body: JSON.stringify({ domain_id: domain.id, domain_name: domain.name }),
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'CVE scan failed'));
  }
  const json = await response.json();
  if (json.error) throw new Error(json.error);
  return { found: typeof json.found === 'number' ? json.found : 0 };
}

export async function fetchCveFindings(domainIds: string[]): Promise<CveFinding[]> {
  if (domainIds.length === 0) return [];
  const { data, error } = await supabase
    .from('cve_findings')
    .select('*')
    .in('domain_id', domainIds)
    .order('cvss_score', { ascending: false, nullsFirst: false });
  if (error) throw error;
  return (data ?? []) as CveFinding[];
}

export async function fetchBrandKeywords(): Promise<BrandKeyword[]> {
  const { data, error } = await supabase
    .from('brand_keywords')
    .select('*')
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as BrandKeyword[];
}

export async function addBrandKeyword(keyword: string): Promise<void> {
  const { error } = await supabase.from('brand_keywords').insert({ keyword: keyword.trim().toLowerCase() });
  if (error) {
    if (error.message.includes('duplicate') || error.message.includes('unique')) {
      throw new Error('That keyword is already being watched');
    }
    throw error;
  }
}

export async function deleteBrandKeyword(id: string): Promise<void> {
  const { error } = await supabase.from('brand_keywords').delete().eq('id', id);
  if (error) throw error;
}

export async function fetchBrandWatchDomains(): Promise<BrandWatchDomain[]> {
  const { data, error } = await supabase
    .from('brand_watch_domains')
    .select('*')
    .order('last_seen', { ascending: false })
    .limit(200);
  if (error) throw error;
  return (data ?? []) as BrandWatchDomain[];
}

export async function updateInvestigationStatus(id: string, status: BrandWatchDomain['investigation_status']): Promise<void> {
  const { error } = await supabase.from('brand_watch_domains').update({ investigation_status: status }).eq('id', id);
  if (error) throw error;
}

export async function fetchLatestWatchRun(): Promise<BrandWatchRun | null> {
  const { data, error } = await supabase
    .from('brand_watch_runs')
    .select('*')
    .order('started_at', { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw error;
  return (data as BrandWatchRun | null) ?? null;
}

export async function runBrandWatch(keyword?: string): Promise<{ scanned: number; newFindings: number; highRisk: number; email: { sent: boolean; error: string | null } }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/brand-watch`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(true),
    body: JSON.stringify(keyword ? { keyword } : {}),
    signal: AbortSignal.timeout(45000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Brand watch scan failed'));
  }
  const json = await response.json();
  if (json.error) throw new Error(json.error);
  return {
    scanned: json.domains_scanned ?? 0,
    newFindings: json.new_findings ?? 0,
    highRisk: json.high_risk ?? 0,
    email: json.email ?? { sent: false, error: null },
  };
}
