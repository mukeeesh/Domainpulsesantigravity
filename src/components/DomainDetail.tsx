import { useEffect, useMemo, useState } from 'react';
import { X, Trash2, ExternalLink, Clock, Server, ShieldCheck, Activity, Bug, Loader2, RefreshCw, FileSpreadsheet, FileText as FileTextIcon, ShieldOff, Tag, Mail, CheckCircle2, AlertCircle, Wifi, WifiOff, Camera, SlidersHorizontal } from 'lucide-react';
import type { Domain, Check, CveFinding, DomainIntel } from '@/lib/supabase';
import { fetchDomainChecks, fetchCveFindings, scanCves, fetchDomainIntel, lookupDomainIntel, updateDomainAlertEmail, updateDomainMonitorConfig, getAlertEmail, sendTestAlertEmail, getIncidentScreenshotSignedUrl, userFacingError } from '@/lib/api';
import { buildCveRows, rowsToCsv, rowsToXlsx, downloadFile } from '@/lib/cveExport';
import { DomainIntelPanel } from '@/components/DomainIntelPanel';
import { ReputationBadgeBadge, ReputationReportModal } from '@/components/ReputationBadge';
import { deriveReputationBadge } from '@/lib/reputation';
import { formatRelativeTime, formatResponseTime, formatTimestampShort, computeDowntimePeriods, formatDuration } from '@/lib/format';
import { deriveSslDisplayState } from '@/lib/sslDisplay';
import { computeLayerUptimeMetrics, deriveDomainMonitorPresentation, getHttpStatusBadgeStyle } from '@/lib/domainStatus';
import { useApp } from '@/lib/theme';

interface DomainDetailProps {
  domain: Domain;
  onClose: () => void;
  onDelete: (id: string) => void;
  onIntelUpdated?: (domainId: string, intel: DomainIntel) => void;
  onDomainUpdated?: (domain: Domain) => void;
}

export function DomainDetail({ domain, onClose, onDelete, onIntelUpdated, onDomainUpdated }: DomainDetailProps) {
  const [checks, setChecks] = useState<Check[]>([]);
  const [loading, setLoading] = useState(true);
  const [cves, setCves] = useState<CveFinding[]>([]);
  const [cveLoading, setCveLoading] = useState(true);
  const [cveScanning, setCveScanning] = useState(false);
  const [cveError, setCveError] = useState<string | null>(null);
  const [headerIntel, setHeaderIntel] = useState<DomainIntel | null>(null);
  const [repScanning, setRepScanning] = useState(false);
  const [repScanError, setRepScanError] = useState<string | null>(null);
  const [showRepModal, setShowRepModal] = useState(false);
  const [domainEmailDraft, setDomainEmailDraft] = useState(domain.alert_email ?? '');
  const [consoleAlertEmail, setConsoleAlertEmail] = useState<string | null>(null);
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailSaved, setEmailSaved] = useState(false);
  const [emailDirty, setEmailDirty] = useState(false);
  const [emailAck, setEmailAck] = useState<{ ok: boolean; text: string } | null>(null);
  const [latestShotUrl, setLatestShotUrl] = useState<string | null>(null);
  const [showMonitorCfg, setShowMonitorCfg] = useState(false);
  const [healthCheckUrlDraft, setHealthCheckUrlDraft] = useState(domain.health_check_url ?? '');
  const [customHeadersDraft, setCustomHeadersDraft] = useState(() =>
    domain.custom_headers ? JSON.stringify(domain.custom_headers, null, 2) : '',
  );
  const [cfgSaving, setCfgSaving] = useState(false);
  const [cfgAck, setCfgAck] = useState<{ ok: boolean; text: string } | null>(null);
  const { timeZone, profile } = useApp();

  useEffect(() => {
    setDomainEmailDraft(domain.alert_email ?? '');
    setEmailDirty(false);
    setEmailAck(null);
    setHealthCheckUrlDraft(domain.health_check_url ?? '');
    setCustomHeadersDraft(domain.custom_headers ? JSON.stringify(domain.custom_headers, null, 2) : '');
    setCfgAck(null);
  }, [domain.id, domain.alert_email, domain.health_check_url, domain.custom_headers]);

  useEffect(() => {
    let active = true;
    const p = domain.latest_screenshot_path?.trim();
    if (!p) {
      setLatestShotUrl(null);
      return;
    }
    (async () => {
      try {
        const url = await getIncidentScreenshotSignedUrl(p);
        if (active) setLatestShotUrl(url);
      } catch {
        if (active) setLatestShotUrl(null);
      }
    })();
    return () => { active = false; };
  }, [domain.id, domain.latest_screenshot_path]);

  const handleSaveMonitorConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setCfgSaving(true);
    setCfgAck(null);
    try {
      let parsedHeaders: Record<string, string> | null = null;
      const rawHeaders = customHeadersDraft.trim();
      if (rawHeaders) {
        const obj = JSON.parse(rawHeaders);
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
          throw new Error('Custom headers must be a JSON object, e.g. {"Accept": "text/html"}');
        }
        parsedHeaders = obj as Record<string, string>;
      }
      const updated = await updateDomainMonitorConfig(domain.id, {
        health_check_url: healthCheckUrlDraft.trim() || null,
        custom_headers: parsedHeaders,
      });
      onDomainUpdated?.(updated);
      setCfgAck({ ok: true, text: 'Health-check URL and request headers saved.' });
    } catch (err) {
      setCfgAck({ ok: false, text: err instanceof Error ? err.message : 'Failed to save monitoring configuration' });
    } finally {
      setCfgSaving(false);
    }
  };

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const email = await getAlertEmail();
        if (active) setConsoleAlertEmail(email);
      } catch { /* ignore */ }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleSaveDomainEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = domainEmailDraft.trim();
    if (trimmed && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setEmailAck({ ok: false, text: 'Enter a valid alert email address.' });
      return;
    }
    setEmailSaving(true);
    setEmailAck(null);
    try {
      const updated = await updateDomainAlertEmail(domain.id, trimmed || null);
      onDomainUpdated?.(updated);
      setEmailSaved(true);
      setEmailDirty(false);
      setTimeout(() => setEmailSaved(false), 2000);
      if (trimmed) {
        const test = await sendTestAlertEmail({ email: trimmed, domainId: domain.id });
        setEmailAck(
          test.sent
            ? { ok: true, text: `Saved and confirmation sent to ${test.recipient ?? trimmed}.` }
            : { ok: false, text: `Saved for ${domain.name}, but confirmation delivery failed: ${test.error ?? 'unknown reason'}` },
        );
      } else {
        setEmailAck({ ok: true, text: `Cleared custom email — ${domain.name} now uses your console default.` });
      }
    } catch (err) {
      setEmailAck({ ok: false, text: userFacingError(err, err instanceof Error ? err.message : 'Failed to save domain alert email.') });
    } finally {
      setEmailSaving(false);
    }
  };

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await fetchDomainIntel(domain.id);
        if (active) setHeaderIntel(data);
      } catch { /* ignore */ }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleHeaderRescan = async () => {
    setRepScanning(true);
    setRepScanError(null);
    try {
      const data = await lookupDomainIntel(domain, { force: true });
      setHeaderIntel(data);
      onIntelUpdated?.(domain.id, data);
    } catch (err) {
      setRepScanError(err instanceof Error ? err.message : 'Reputation scan failed');
    } finally {
      setRepScanning(false);
    }
  };

  const headerBadge = deriveReputationBadge(headerIntel, domain.reputation_badge, repScanning);
  const headerParked = headerIntel?.parked_check?.is_parked === true || (domain.is_parked === true && headerIntel?.parked_check?.is_parked !== false);
  const headerForSale =
    headerIntel?.parked_check?.is_for_sale === true ||
    /for sale|marketplace|dan\.com|afternic|sedo|hugedomains/i.test(headerIntel?.parked_check?.reason ?? domain.parked_reason ?? '');

  useEffect(() => {
    let active = true;
    (async () => {
      setLoading(true);
      const data = await fetchDomainChecks(domain.id, 50);
      if (active) {
        setChecks(data as Check[]);
        setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [domain.id]);

  useEffect(() => {
    let active = true;
    (async () => {
      setCveLoading(true);
      setCveError(null);
      try {
        const data = await fetchCveFindings([domain.id]);
        if (active) setCves(data);
      } catch (err) {
        if (active) setCveError(err instanceof Error ? err.message : 'Failed to load CVE findings');
      } finally {
        if (active) setCveLoading(false);
      }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleCveScan = async () => {
    setCveScanning(true);
    setCveError(null);
    try {
      await scanCves(domain);
      const data = await fetchCveFindings([domain.id]);
      setCves(data);
    } catch (err) {
      setCveError(err instanceof Error ? err.message : 'CVE scan failed');
    } finally {
      setCveScanning(false);
    }
  };

  const handleCveExport = (format: 'csv' | 'xlsx') => {
    const rows = buildCveRows(cves, [domain]);
    if (rows.length === 0) return;
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === 'csv') {
      downloadFile(rowsToCsv(rows), `cve-${domain.name}-${stamp}.csv`, 'text/csv;charset=utf-8');
    } else {
      downloadFile(rowsToXlsx(rows), `cve-${domain.name}-${stamp}.xlsx`,
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    }
  };

  const monitor = useMemo(
    () => deriveDomainMonitorPresentation(domain, { showParked: headerParked, showForSale: headerForSale }),
    [domain, headerParked, headerForSale],
  );

  const layerMetrics = useMemo(() => computeLayerUptimeMetrics(checks), [checks]);
  const sslState = useMemo(
    () => deriveSslDisplayState(domain, headerIntel, { loading: repScanning, error: repScanError, timeZone }),
    [domain, headerIntel, repScanning, repScanError, timeZone],
  );

  const avgResponseTime = useMemo(() => {
    const valid = checks.filter((c) => c.response_time_ms !== null);
    if (valid.length === 0) return null;
    return Math.round(valid.reduce((sum, c) => sum + (c.response_time_ms ?? 0), 0) / valid.length);
  }, [checks]);

  const downtimePeriods = useMemo(() => computeDowntimePeriods(checks as Array<{ status: string; checked_at: string }>), [checks]);

  const statusColor = monitor.dot;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 p-6">
          <div className="flex min-w-0 items-start gap-3">
            <div className={`mt-2 h-3 w-3 shrink-0 rounded-full ${statusColor} ${domain.last_status === 'down' ? 'animate-pulse-ring' : ''}`} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="break-all text-lg font-semibold text-white">{domain.name}</h2>
                <ReputationBadgeBadge badge={headerBadge} size="sm" onClick={() => setShowRepModal(true)} />
                {headerParked && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-warning-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-warning-700 dark:text-warning-400 ring-1 ring-warning-500/30">
                    <ShieldOff className="h-3 w-3" />
                    Parked
                  </span>
                )}
                {headerForSale && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-indigo-700 dark:text-indigo-300 ring-1 ring-indigo-500/30">
                    <Tag className="h-3 w-3" />
                    On Sale
                  </span>
                )}
              </div>
              <a
                href={domain.url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-sm text-slate-400 hover:text-primary-400"
              >
                {domain.url}
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => onDelete(domain.id)}
              className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-error-500/10 hover:text-error-400"
              title="Delete domain"
            >
              <Trash2 className="h-4 w-4" />
            </button>
            <button
              onClick={onClose}
              className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="p-6">
          {monitor.diagnosticNote && (
            <div className={`mb-5 flex items-start gap-3 rounded-xl border px-4 py-3 ${
              monitor.isOffline
                ? 'border-error-500/30 bg-error-500/10'
                : 'border-amber-500/30 bg-amber-500/10'
            }`}>
              <AlertCircle className={`mt-0.5 h-5 w-5 shrink-0 ${monitor.isOffline ? 'text-error-400' : 'text-amber-400'}`} />
              <div>
                <p className={`text-sm font-semibold ${monitor.isOffline ? 'text-error-400' : 'text-amber-300'}`}>
                  Network Status: {monitor.networkStatus} · HTTP Status: {monitor.httpStatusLabel}
                  {monitor.httpLabel ? ` (${monitor.httpLabel})` : ''}
                </p>
                <p className="mt-1 text-xs text-slate-300">{monitor.diagnosticNote}</p>
              </div>
            </div>
          )}

          {/* 3-Layer Real-Time Diagnostics Bar */}
          <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MetricTile
              icon={monitor.networkStatus === 'OFFLINE' ? <WifiOff className="h-4 w-4 text-error-400" /> : <Wifi className="h-4 w-4 text-accent-400" />}
              label="Network Status"
              value={monitor.networkStatus}
              valueColor={
                monitor.networkStatus === 'ONLINE'
                  ? 'text-accent-400'
                  : monitor.networkStatus === 'OFFLINE'
                  ? 'text-error-400'
                  : 'text-slate-400'
              }
            />
            <MetricTile
              icon={<Server className="h-4 w-4" />}
              label="HTTP Status"
              value={domain.last_status_code ? `${monitor.httpStatusLabel} (${domain.last_status_code})` : monitor.httpStatusLabel}
              valueColor={getHttpStatusBadgeStyle(domain.last_status_code).textClass}
            />
            <MetricTile
              icon={<Clock className="h-4 w-4" />}
              label="Response Time"
              value={formatResponseTime(avgResponseTime ?? domain.last_response_time_ms)}
            />
            <MetricTile
              icon={<Clock className="h-4 w-4" />}
              label="Last Checked"
              value={domain.last_checked_at ? formatTimestampShort(domain.last_checked_at, timeZone) : 'Never'}
              valueColor="text-slate-200 text-xs"
            />
          </div>

          {/* 4 Independent Layer Uptime & Health Metrics */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MetricTile
              icon={<Wifi className="h-4 w-4" />}
              label="Network Availability"
              value={`${layerMetrics.networkAvailabilityPct}%`}
              valueColor={layerMetrics.networkAvailabilityPct >= 95 ? 'text-accent-400' : layerMetrics.networkAvailabilityPct >= 80 ? 'text-warning-400' : 'text-error-400'}
            />
            <MetricTile
              icon={<Activity className="h-4 w-4" />}
              label="HTTP Success Rate"
              value={`${layerMetrics.httpSuccessRatePct}%`}
              valueColor={layerMetrics.httpSuccessRatePct >= 95 ? 'text-accent-400' : layerMetrics.httpSuccessRatePct >= 70 ? 'text-warning-400' : 'text-error-400'}
            />
            <MetricTile
              icon={<AlertCircle className="h-4 w-4" />}
              label="Restricted Rate (401/403/429)"
              value={`${layerMetrics.restrictedResponseRatePct}%`}
              valueColor={layerMetrics.restrictedResponseRatePct === 0 ? 'text-slate-400' : 'text-amber-400'}
            />
            <MetricTile
              icon={<ShieldCheck className="h-4 w-4" />}
              label="SSL Health"
              value={sslState.daysLeft !== null ? `${sslState.badge} (${sslState.subtext})` : sslState.badge}
              valueColor={
                sslState.kind === 'active'
                  ? 'text-accent-400'
                  : sslState.kind === 'expiring_soon' || sslState.kind === 'no_ssl'
                  ? 'text-amber-400'
                  : sslState.kind === 'expired'
                  ? 'text-error-400'
                  : 'text-slate-400'
              }
            />
          </div>

          {/* Latest Transition Screenshot Preview */}
          {(latestShotUrl || domain.latest_screenshot_error) && (
            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Camera className="h-3.5 w-3.5 text-primary-400" />
                  Latest Transition Screenshot
                  {domain.latest_screenshot_event && (
                    <span className="rounded bg-primary-500/15 px-1.5 py-0.5 text-[10px] uppercase text-primary-300">
                      {domain.latest_screenshot_event}
                    </span>
                  )}
                </div>
                {domain.latest_screenshot_at && (
                  <span className="text-[11px] text-slate-500">
                    {formatTimestampShort(domain.latest_screenshot_at, timeZone)} {timeZone.id}
                  </span>
                )}
              </div>
              {latestShotUrl ? (
                <a
                  href={latestShotUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-3 block overflow-hidden rounded-lg border border-slate-800"
                >
                  <img
                    src={latestShotUrl}
                    alt={`Latest snapshot for ${domain.name}`}
                    className="max-h-56 w-full object-cover object-top"
                  />
                </a>
              ) : (
                <p className="mt-2 text-xs text-slate-400">
                  Screenshot status: {domain.latest_screenshot_status ?? 'unavailable'} — {domain.latest_screenshot_error}
                </p>
              )}
            </div>
          )}

          {/* Optional Custom Health-Check URL & Request Headers */}
          <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/40 p-4">
            <button
              type="button"
              onClick={() => setShowMonitorCfg((v) => !v)}
              className="flex w-full items-center justify-between text-xs font-semibold text-slate-300 hover:text-white"
            >
              <span className="flex items-center gap-1.5">
                <SlidersHorizontal className="h-3.5 w-3.5 text-primary-400" />
                Health-Check Endpoint &amp; Custom Headers (Optional)
              </span>
              <span className="text-[11px] text-slate-500">
                {domain.health_check_url ? 'Custom URL configured' : showMonitorCfg ? 'Hide' : 'Configure'}
              </span>
            </button>
            {showMonitorCfg && (
              <form onSubmit={handleSaveMonitorConfig} className="mt-3 space-y-3">
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
                    Custom Health-Check URL (optional, defaults to {domain.url})
                  </label>
                  <input
                    type="url"
                    value={healthCheckUrlDraft}
                    onChange={(e) => setHealthCheckUrlDraft(e.target.value)}
                    placeholder={`https://${domain.name}/health`}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-primary-500"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
                    Legitimate Custom Request Headers (JSON object, optional)
                  </label>
                  <textarea
                    rows={3}
                    value={customHeadersDraft}
                    onChange={(e) => setCustomHeadersDraft(e.target.value)}
                    placeholder={'{\n  "Accept": "text/html,application/xhtml+xml"\n}'}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-primary-500"
                  />
                </div>
                {cfgAck && (
                  <p className={`text-xs ${cfgAck.ok ? 'text-accent-400' : 'text-error-400'}`}>
                    {cfgAck.text}
                  </p>
                )}
                <button
                  type="submit"
                  disabled={cfgSaving}
                  className="rounded-lg bg-primary-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  {cfgSaving ? 'Saving...' : 'Save Monitor Settings'}
                </button>
              </form>
            )}
          </div>

          {/* Domain-specific alert email */}
          <form onSubmit={handleSaveDomainEmail} className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                <Mail className="h-3.5 w-3.5 text-primary-400" />
                Domain Alert Email
              </div>
              <span className="text-[11px] text-slate-500">
                {domain.alert_email
                  ? `Custom override: ${domain.alert_email}`
                  : `Fallback: ${consoleAlertEmail || profile?.email || 'account email'}`}
              </span>
            </div>
            <div className="mt-2.5 flex flex-col gap-2 sm:flex-row">
              <input
                type="email"
                value={domainEmailDraft}
                onChange={(e) => { setDomainEmailDraft(e.target.value); setEmailDirty(true); }}
                placeholder={consoleAlertEmail || profile?.email || 'alerts@yourcompany.com'}
                aria-label="Domain Alert Email"
                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none transition-colors focus:border-primary-500"
              />
              <button
                type="submit"
                disabled={emailSaving || !emailDirty}
                className="rounded-lg bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {emailSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : emailSaved ? 'Saved' : domainEmailDraft.trim() ? 'Save & Confirm' : 'Use Default'}
              </button>
            </div>
            {emailAck && (
              <div
                role="status"
                className={`mt-2 flex items-start gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs ${
                  emailAck.ok
                    ? 'border-accent-500/30 bg-accent-500/10 text-accent-300'
                    : 'border-warning-500/30 bg-warning-500/10 text-warning-300'
                }`}
              >
                {emailAck.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                <span className="break-words">{emailAck.text}</span>
              </div>
            )}
            <p className="mt-1.5 text-[11px] text-slate-500">
              Uptime transitions and brand abuse findings for {domain.name} go here. Leave blank to use your console alert email.
            </p>
          </form>

          <div className="mt-6">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Check History</h3>
              <span className="text-xs text-slate-500">{checks.length} records</span>
            </div>

            {loading ? (
              <div className="flex items-center justify-center py-8">
                <div className="h-6 w-6 animate-spin rounded-full border-2 border-slate-700 border-t-primary-400" />
              </div>
            ) : checks.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-8 text-center text-sm text-slate-500">
                No checks recorded yet. Run a check to see history.
              </div>
            ) : (
              <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                {checks.map((check) => (
                  <div
                    key={check.id}
                    className="flex items-center justify-between rounded-lg border border-slate-800/50 bg-slate-950/30 px-3 py-2.5"
                  >
                    <div className="flex items-center gap-3">
                      <div
                        className={`h-2 w-2 rounded-full ${
                          check.status === 'up' ? 'bg-accent-500' : 'bg-error-500'
                        }`}
                      />
                      <div>
                        <div className="flex items-center gap-2 text-sm text-white">
                          <span className="font-medium">{check.status.toUpperCase()}</span>
                          {check.status_code && (
                            <span
                              className={`font-mono text-xs font-semibold ${
                                getHttpStatusBadgeStyle(check.status_code).textClass
                              }`}
                            >
                              HTTP {check.status_code}
                            </span>
                          )}
                        </div>
                        {check.error && (
                          <p className="text-xs text-error-400/80">{check.error}</p>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-4 text-xs text-slate-500">
                      {check.response_time_ms !== null && (
                        <span className="font-mono">{formatResponseTime(check.response_time_ms)}</span>
                      )}
                      <span>{formatRelativeTime(check.checked_at)}</span>
                      <span className="font-mono dark:text-slate-600 text-slate-400" title="Exact timestamp">
                        {formatTimestampShort(check.checked_at, timeZone)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
          {/* Downtime timeline */}
          <div className="mt-6">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Downtime Timeline</h3>
              <span className="text-xs text-slate-500">{downtimePeriods.length} event{downtimePeriods.length === 1 ? '' : 's'}</span>
            </div>

            {downtimePeriods.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-8 text-center text-sm text-accent-400">
                No downtime detected — domain has been operational throughout recorded history.
              </div>
            ) : (
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {downtimePeriods.map((period, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-error-500/20 bg-error-500/5 px-3 py-3"
                  >
                    <div className="flex items-center gap-2">
                      <div className="h-2 w-2 rounded-full bg-error-500" />
                      {period.isOngoing && (
                        <span className="rounded bg-error-500/20 px-1.5 py-0.5 text-xs font-bold text-error-400">ONGOING</span>
                      )}
                      <span className="text-sm font-medium text-error-400">
                        {formatDuration(period.durationSeconds)} downtime
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-col gap-0.5 text-xs text-slate-400">
                      <span className="font-mono">
                        Down: {formatTimestampShort(period.startTime, timeZone)} {timeZone.id}
                      </span>
                      {period.endTime ? (
                        <span className="font-mono">
                          Recovered: {formatTimestampShort(period.endTime, timeZone)} {timeZone.id}
                        </span>
                      ) : (
                        <span className="font-mono text-error-400/80">
                          Still down as of {formatTimestampShort(new Date().toISOString(), timeZone)} {timeZone.id}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* CVE Findings */}
          <div className="mt-6">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Bug className="h-4 w-4 text-warning-400" />
                <h3 className="text-sm font-semibold text-white">CVE Findings</h3>
                {cves.length > 0 && <span className="text-xs text-slate-500">{cves.length} stored</span>}
              </div>
              <div className="flex items-center gap-2">
                {cves.length > 0 && (
                  <>
                    <button
                      onClick={() => handleCveExport('csv')}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                    >
                      <FileTextIcon className="h-3.5 w-3.5" /> CSV
                    </button>
                    <button
                      onClick={() => handleCveExport('xlsx')}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                    >
                      <FileSpreadsheet className="h-3.5 w-3.5" /> XLSX
                    </button>
                  </>
                )}
                <button
                  onClick={handleCveScan}
                  disabled={cveScanning}
                  className="flex items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-700 disabled:opacity-50"
                >
                  {cveScanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  {cveScanning ? 'Scanning NVD...' : 'Scan for CVEs'}
                </button>
              </div>
            </div>

            {cveError && (
              <div className="mb-3 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-400">
                {cveError}
              </div>
            )}

            {cveLoading ? (
              <div className="flex items-center justify-center py-6">
                <Loader2 className="h-5 w-5 animate-spin text-slate-600" />
              </div>
            ) : cves.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-6 text-center text-sm text-slate-500">
                No CVE findings stored. Run a scan to search the NIST vulnerability database
                for this domain and its IP.
              </div>
            ) : (
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {cves.map((cve) => (
                  <div key={cve.id} className="rounded-lg border border-slate-800/50 bg-slate-950/30 px-3 py-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-white">{cve.cve_id}</span>
                        {cve.severity && (
                          <span
                            className={`rounded px-1.5 py-0.5 text-xs font-bold ${
                              cve.severity === 'CRITICAL' ? 'bg-error-500/15 text-error-400'
                              : cve.severity === 'HIGH' ? 'bg-warning-500/15 text-warning-400'
                              : cve.severity === 'MEDIUM' ? 'bg-slate-700 text-slate-300'
                              : 'bg-slate-800 text-slate-400'
                            }`}
                          >
                            {cve.severity}{cve.cvss_score !== null ? ` ${cve.cvss_score}` : ''}
                          </span>
                        )}
                      </div>
                      {cve.published_date && (
                        <span className="font-mono text-xs text-slate-500">{cve.published_date.slice(0, 10)}</span>
                      )}
                    </div>
                    {cve.description && (
                      <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-slate-400" title={cve.description}>
                        {cve.description}
                      </p>
                    )}
                    {(cve.reference_links ?? []).length > 0 && (
                      <a
                        href={(cve.reference_links ?? [])[0]}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-1.5 inline-flex items-center gap-1 text-xs text-primary-400 hover:underline"
                      >
                        View advisory <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Domain Intelligence Panel */}
          <div className="mt-6">
            <DomainIntelPanel
              domain={domain}
              onIntelUpdated={(id, data) => {
                setHeaderIntel(data);
                onIntelUpdated?.(id, data);
              }}
            />
          </div>
        </div>
      </div>
      {showRepModal && (
        <ReputationReportModal
          domain={domain}
          intel={headerIntel}
          badge={headerBadge}
          scanning={repScanning}
          scanError={repScanError}
          onRescan={handleHeaderRescan}
          onClose={() => setShowRepModal(false)}
        />
      )}
    </div>
  );
}

function MetricTile({
  icon,
  label,
  value,
  valueColor = 'text-white',
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  valueColor?: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
      <div className="flex items-center gap-1.5 text-slate-500">
        {icon}
        <span className="text-xs font-medium">{label}</span>
      </div>
      <p className={`mt-2 text-lg font-semibold tabular-nums ${valueColor}`}>{value}</p>
    </div>
  );
}
