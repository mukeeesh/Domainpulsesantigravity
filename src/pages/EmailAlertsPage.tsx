import { useEffect, useMemo, useState } from 'react';
import {
  Bell, Search, Loader2, AlertCircle, CheckCircle2, XCircle, Camera,
  Clock, ShieldAlert, Globe, ExternalLink, Download, RefreshCw, X, Activity, Mail,
} from 'lucide-react';
import {
  fetchEmailAlerts,
  fetchMonitoringIncidents,
  fetchIncidentEvents,
  getIncidentScreenshotSignedUrl,
} from '@/lib/api';
import type { EmailAlert, MonitoringIncident, IncidentEvent } from '@/lib/supabase';
import { useApp } from '@/lib/theme';
import { formatDuration, formatTimestamp } from '@/lib/format';

type SubTab = 'notifications' | 'incidents' | 'screenshots';
type CategoryFilter = 'all' | 'downtime' | 'recovery' | 'additions' | 'threat' | 'ssl' | 'failed';
type DateFilter = 'all' | '24h' | '7d' | '30d';
type DeliveryFilter = 'all' | 'delivered' | 'failed' | 'not_configured';

const ALERT_TYPE_LABELS: Record<string, string> = {
  domain_added: 'Domain Added',
  domain_duplicate: 'Domain Already Monitored',
  website_offline: 'Website Offline',
  status_change: 'Status Change',
  website_recovered: 'Website Recovered',
  ssl_expiry: 'SSL Certificate Expiry',
  ssl_expired: 'SSL Certificate Expired',
  check_failed: 'Monitoring Check Failed',
  threat_intel: 'Threat Intelligence Alert',
  brand_abuse: 'Threat Intelligence Alert',
};

function matchesDateFilter(iso: string, dateFilter: DateFilter): boolean {
  if (dateFilter === 'all') return true;
  const ms = new Date(iso).getTime();
  if (Number.isNaN(ms)) return true;
  const hours = dateFilter === '24h' ? 24 : dateFilter === '7d' ? 24 * 7 : 24 * 30;
  return Date.now() - ms <= hours * 3600 * 1000;
}

function getEffectiveDeliveryStatus(a: EmailAlert): 'delivered' | 'failed' | 'not_configured' {
  if (a.delivery_status === 'delivered' || a.delivery_status === 'failed' || a.delivery_status === 'not_configured') {
    return a.delivery_status;
  }
  return a.sent_ok ? 'delivered' : 'failed';
}

function matchesCategory(alert: EmailAlert, cat: CategoryFilter): boolean {
  if (cat === 'all') return true;
  const t = alert.alert_type;
  if (cat === 'downtime') return t === 'website_offline' || (t === 'status_change' && alert.new_status === 'down');
  if (cat === 'recovery') return t === 'website_recovered' || (t === 'status_change' && alert.new_status === 'up');
  if (cat === 'additions') return t === 'domain_added' || t === 'domain_duplicate';
  if (cat === 'threat') return t === 'threat_intel' || t === 'brand_abuse';
  if (cat === 'ssl') return t === 'ssl_expiry' || t === 'ssl_expired';
  if (cat === 'failed') return getEffectiveDeliveryStatus(alert) !== 'delivered';
  return true;
}

export function EmailAlertsPage() {
  const { timeZone } = useApp();
  const [subTab, setSubTab] = useState<SubTab>('notifications');
  const [category, setCategory] = useState<CategoryFilter>('all');
  const [dateFilter, setDateFilter] = useState<DateFilter>('all');
  const [deliveryFilter, setDeliveryFilter] = useState<DeliveryFilter>('all');
  const [search, setSearch] = useState('');

  const [alerts, setAlerts] = useState<EmailAlert[]>([]);
  const [incidents, setIncidents] = useState<MonitoringIncident[]>([]);
  const [events, setEvents] = useState<IncidentEvent[]>([]);
  const [signedUrls, setSignedUrls] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<MonitoringIncident | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [alertRows, incRows, eventRows] = await Promise.all([
        fetchEmailAlerts(false),
        fetchMonitoringIncidents(false),
        fetchIncidentEvents(undefined, false),
      ]);
      setAlerts(alertRows);
      setIncidents(incRows);
      setEvents(eventRows);

      // Load time-limited signed URLs only for the authenticated user's own screenshot paths
      const paths = new Set<string>();
      for (const inc of incRows) {
        if (inc.screenshot_path) paths.add(inc.screenshot_path);
        if (inc.last_good_screenshot_path) paths.add(inc.last_good_screenshot_path);
      }
      if (paths.size > 0) {
        const entries = await Promise.all(
          [...paths].slice(0, 30).map(async (p) => [p, await getIncidentScreenshotSignedUrl(p)] as const),
        );
        const map: Record<string, string> = {};
        for (const [p, url] of entries) {
          if (url) map[p] = url;
        }
        setSignedUrls(map);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load alert history');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const searchLower = search.trim().toLowerCase();

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (!matchesCategory(a, category)) return false;
      if (!matchesDateFilter(a.created_at, dateFilter)) return false;
      const status = getEffectiveDeliveryStatus(a);
      if (deliveryFilter !== 'all' && status !== deliveryFilter) return false;
      if (searchLower) {
        const hay = `${a.domain_name ?? ''} ${a.subject ?? ''} ${a.incident_ref ?? ''} ${a.recipient ?? ''}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [alerts, category, dateFilter, deliveryFilter, searchLower]);

  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (!matchesDateFilter(inc.detected_at, dateFilter)) return false;
      if (category === 'recovery' && inc.status !== 'RESOLVED') return false;
      if (category === 'downtime' && inc.status !== 'OPEN' && !inc.failure_reason) return false;
      if (searchLower) {
        const hay = `${inc.domain_name} ${inc.incident_ref} ${inc.failure_reason ?? ''}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [incidents, category, dateFilter, searchLower]);

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (!matchesDateFilter(ev.created_at, dateFilter)) return false;
      if (category === 'additions' && !['domain_added', 'domain_duplicate', 'domain_removed'].includes(ev.event_type)) return false;
      if (category === 'downtime' && !['downtime_confirmed', 'check_failed', 'retry_failed', 'repeated_failure', 'screenshot_captured', 'screenshot_failed', 'email_dispatched'].includes(ev.event_type)) return false;
      if (category === 'recovery' && !['recovered', 'recovery_email_dispatched'].includes(ev.event_type)) return false;
      if (searchLower) {
        const hay = `${ev.domain_name} ${ev.incident_ref ?? ''} ${ev.title}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [events, category, dateFilter, searchLower]);

  const openIncidentByRef = (ref?: string | null, id?: string | null) => {
    const match = incidents.find((i) => (id && i.id === id) || (ref && i.incident_ref === ref));
    if (match) setSelectedIncident(match);
  };

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold dark:text-white text-slate-900">
            <Bell className="h-6 w-6 text-primary-500" />
            Email Alerts &amp; Incident History
          </h1>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-600">
            User-isolated audit log of domain additions, uptime/downtime incidents, captured screenshots, and email delivery status.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Sub-navigation */}
      <div className="mt-6 flex flex-wrap gap-2 border-b dark:border-slate-800 border-slate-200 pb-3">
        {([
          { id: 'notifications', label: `Email Notification History (${filteredAlerts.length})`, icon: Mail },
          { id: 'incidents', label: `Monitoring Incidents & Log (${filteredIncidents.length})`, icon: Activity },
          { id: 'screenshots', label: `Screenshot Evidence (${filteredIncidents.length})`, icon: Camera },
        ] as const).map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
                active
                  ? 'bg-primary-600 text-white'
                  : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Icon className="h-4 w-4" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Filters & search */}
      <div className="mt-4 space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {([
            { id: 'all', label: 'All notifications' },
            { id: 'downtime', label: 'Downtime alerts' },
            { id: 'recovery', label: 'Recovery alerts' },
            { id: 'additions', label: 'Domain additions' },
            { id: 'threat', label: 'Threat intelligence' },
            { id: 'ssl', label: 'SSL alerts' },
            { id: 'failed', label: 'Failed notifications' },
          ] as const).map((pill) => (
            <button
              key={pill.id}
              type="button"
              onClick={() => setCategory(pill.id)}
              className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                category === pill.id
                  ? 'dark:bg-slate-800 dark:text-white bg-slate-900 text-white'
                  : 'dark:text-slate-400 dark:hover:bg-slate-800/60 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {pill.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search domain, subject, or incident ID (DP-INC-...)..."
              className="w-full rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-white border-slate-300 bg-white py-2 pl-9 pr-3 text-sm outline-none focus:border-primary-500"
            />
          </div>
          <select
            aria-label="Date range filter"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value as DateFilter)}
            className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-medium outline-none focus:border-primary-500"
          >
            <option value="all">All dates</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
          </select>
          <select
            aria-label="Delivery status filter"
            value={deliveryFilter}
            onChange={(e) => setDeliveryFilter(e.target.value as DeliveryFilter)}
            className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-medium outline-none focus:border-primary-500"
          >
            <option value="all">All delivery statuses</option>
            <option value="delivered">Delivered</option>
            <option value="failed">Failed</option>
            <option value="not_configured">Not configured</option>
          </select>
        </div>
      </div>

      {error && (
        <div className="mt-4 flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-500">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center py-16">
          <Loader2 className="h-7 w-7 animate-spin text-primary-500" />
        </div>
      ) : (
        <div className="mt-6">
          {/* A. Email Notification History */}
          {subTab === 'notifications' && (
            filteredAlerts.length === 0 ? (
              <EmptyBox text="No notifications match your current filters." />
            ) : (
              <div className="overflow-x-auto rounded-2xl border dark:border-slate-800 border-slate-200">
                <table className="w-full text-left text-sm">
                  <thead className="dark:bg-slate-900 bg-slate-50 text-xs font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
                    <tr>
                      <th className="px-4 py-3">Subject</th>
                      <th className="px-4 py-3">Domain</th>
                      <th className="px-4 py-3">Type</th>
                      <th className="px-4 py-3">Recipient</th>
                      <th className="px-4 py-3">Delivery</th>
                      <th className="px-4 py-3">Incident</th>
                      <th className="px-4 py-3">Sent At</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
                    {filteredAlerts.map((a) => {
                      const dStatus = getEffectiveDeliveryStatus(a);
                      const typeLabel = ALERT_TYPE_LABELS[a.alert_type] ?? a.alert_type;
                      const subject = a.subject || `${typeLabel}${a.domain_name ? ` — ${a.domain_name}` : ''}`;
                      return (
                        <tr key={a.id} className="dark:bg-slate-900/50 bg-white">
                          <td className="px-4 py-3 text-xs font-medium dark:text-white text-slate-900 max-w-xs">
                            <div className="truncate" title={subject}>{subject}</div>
                            {a.error && (
                              <div className="mt-0.5 truncate text-[11px] text-error-400" title={a.error}>{a.error}</div>
                            )}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs dark:text-slate-300 text-slate-700">{a.domain_name ?? '—'}</td>
                          <td className="px-4 py-3">
                            <span className="inline-flex rounded-md dark:bg-slate-800 bg-slate-100 px-2 py-0.5 text-[11px] font-medium dark:text-slate-300 text-slate-700">
                              {typeLabel}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-600">{a.recipient ?? '—'}</td>
                          <td className="px-4 py-3 text-xs">
                            {dStatus === 'delivered' ? (
                              <span className="inline-flex items-center gap-1 text-accent-500 font-medium">
                                <CheckCircle2 className="h-3.5 w-3.5" /> Delivered
                              </span>
                            ) : dStatus === 'not_configured' ? (
                              <span className="inline-flex items-center gap-1 text-amber-400 font-medium" title={a.error ?? undefined}>
                                <AlertCircle className="h-3.5 w-3.5" /> Not configured
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-error-400 font-medium" title={a.error ?? undefined}>
                                <XCircle className="h-3.5 w-3.5" /> Failed
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs">
                            {a.incident_ref ? (
                              <button
                                type="button"
                                onClick={() => openIncidentByRef(a.incident_ref, a.incident_id)}
                                className="text-primary-400 hover:underline"
                              >
                                {a.incident_ref}
                              </button>
                            ) : '—'}
                          </td>
                          <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500 whitespace-nowrap">
                            {formatTimestamp(a.created_at, timeZone)} {timeZone.id}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          )}

          {/* B. Monitoring Incidents & Chronological Activity Log */}
          {subTab === 'incidents' && (
            <div className="space-y-6">
              <div>
                <h2 className="mb-3 text-sm font-semibold dark:text-slate-200 text-slate-800">
                  Downtime &amp; Recovery Incidents ({filteredIncidents.length})
                </h2>
                {filteredIncidents.length === 0 ? (
                  <EmptyBox text="No downtime incidents recorded for this filter." />
                ) : (
                  <div className="grid gap-3 sm:grid-cols-2">
                    {filteredIncidents.map((inc) => (
                      <button
                        key={inc.id}
                        type="button"
                        onClick={() => setSelectedIncident(inc)}
                        className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 dark:hover:border-slate-700 border-slate-200 bg-white p-4 text-left transition-all hover:shadow-md"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs font-bold text-primary-400">{inc.incident_ref}</span>
                              <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                                inc.status === 'OPEN'
                                  ? 'bg-error-500/15 text-error-400'
                                  : 'bg-accent-500/15 text-accent-400'
                              }`}>
                                {inc.status}
                              </span>
                            </div>
                            <div className="mt-1 font-semibold dark:text-white text-slate-900">{inc.domain_name}</div>
                          </div>
                          <span className="text-xs dark:text-slate-400 text-slate-500">
                            {inc.duration_seconds !== null ? formatDuration(inc.duration_seconds) : 'Active'}
                          </span>
                        </div>
                        <p className="mt-2 truncate text-xs dark:text-slate-400 text-slate-600">
                          {inc.failure_reason ?? 'Availability check failure'}
                        </p>
                        <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] dark:text-slate-500 text-slate-500">
                          <span>Detected: {formatTimestamp(inc.detected_at, timeZone)}</span>
                          <span>Screenshot: {inc.screenshot_status}</span>
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <h2 className="mb-3 text-sm font-semibold dark:text-slate-200 text-slate-800">
                  Chronological Monitoring Event Log ({filteredEvents.length})
                </h2>
                {filteredEvents.length === 0 ? (
                  <EmptyBox text="No monitoring lifecycle events recorded yet." />
                ) : (
                  <div className="divide-y dark:divide-slate-800 divide-slate-200 overflow-hidden rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white">
                    {filteredEvents.map((ev) => (
                      <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="rounded bg-slate-800/80 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                            {ev.event_type}
                          </span>
                          <span className="font-mono font-semibold dark:text-primary-400 text-primary-600">{ev.domain_name}</span>
                          <span className="dark:text-slate-200 text-slate-700 truncate">{ev.title}</span>
                          {ev.incident_ref && (
                            <button
                              type="button"
                              onClick={() => openIncidentByRef(ev.incident_ref, ev.incident_id)}
                              className="font-mono text-primary-400 hover:underline shrink-0"
                            >
                              {ev.incident_ref}
                            </button>
                          )}
                        </div>
                        <span className="dark:text-slate-500 text-slate-400 whitespace-nowrap">
                          {formatTimestamp(ev.created_at, timeZone)} {timeZone.id}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* C. Screenshot Evidence */}
          {subTab === 'screenshots' && (
            filteredIncidents.length === 0 ? (
              <EmptyBox text="No downtime incidents with screenshot checks yet." />
            ) : (
              <div className="grid gap-4 md:grid-cols-2">
                {filteredIncidents.map((inc) => {
                  const liveShotUrl = inc.screenshot_path ? signedUrls[inc.screenshot_path] : null;
                  const histShotUrl = inc.last_good_screenshot_path ? signedUrls[inc.last_good_screenshot_path] : null;
                  const displayUrl = liveShotUrl || histShotUrl;
                  return (
                    <div key={inc.id} className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-primary-400">{inc.incident_ref}</span>
                            <span className="font-semibold dark:text-white text-slate-900">{inc.domain_name}</span>
                          </div>
                          <div className="mt-0.5 text-[11px] dark:text-slate-400 text-slate-500">
                            Capture status: <strong>{inc.screenshot_status}</strong>
                            {inc.screenshot_captured_at && ` · ${formatTimestamp(inc.screenshot_captured_at, timeZone)}`}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setSelectedIncident(inc)}
                          className="rounded-lg border dark:border-slate-700 border-slate-300 px-2.5 py-1 text-xs font-medium dark:text-slate-300 text-slate-700 hover:bg-slate-800/40"
                        >
                          Timeline
                        </button>
                      </div>

                      {displayUrl ? (
                        <div className="space-y-2">
                          {!liveShotUrl && histShotUrl && (
                            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-300">
                              Historical reference screenshot (captured {inc.last_good_screenshot_at ? formatTimestamp(inc.last_good_screenshot_at, timeZone) : 'earlier'}) — live offline capture unavailable.
                            </div>
                          )}
                          <img
                            src={displayUrl}
                            alt={`Screenshot evidence for ${inc.domain_name} (${inc.incident_ref})`}
                            className="w-full max-h-64 rounded-xl border dark:border-slate-800 border-slate-200 object-cover object-top"
                          />
                          <div className="flex items-center gap-3 text-xs">
                            <a
                              href={displayUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-primary-400 hover:underline"
                            >
                              <ExternalLink className="h-3.5 w-3.5" /> Open full view
                            </a>
                            <a
                              href={displayUrl}
                              download={`${inc.domain_name}-${inc.incident_ref}.png`}
                              className="inline-flex items-center gap-1 text-slate-400 hover:text-white"
                            >
                              <Download className="h-3.5 w-3.5" /> Download PNG
                            </a>
                          </div>
                        </div>
                      ) : (
                        <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-4 text-xs dark:text-slate-400 text-slate-600 space-y-1">
                          <div className="font-semibold dark:text-amber-300 text-amber-700">
                            No website screenshot captured ({inc.screenshot_status})
                          </div>
                          <p>{inc.screenshot_error ?? 'Target website was unreachable or screenshot microservice was unavailable.'}</p>
                          <p className="text-[11px] dark:text-slate-500 text-slate-500">
                            Diagnostics preserved: HTTP {inc.http_status ?? 'N/A'} · DNS: {inc.dns_status ?? 'N/A'} · TLS: {inc.tls_status ?? 'N/A'}
                          </p>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )
          )}
        </div>
      )}

      {selectedIncident && (
        <IncidentDetailModal
          incident={selectedIncident}
          signedUrl={
            selectedIncident.screenshot_path
              ? signedUrls[selectedIncident.screenshot_path] ?? null
              : selectedIncident.last_good_screenshot_path
              ? signedUrls[selectedIncident.last_good_screenshot_path] ?? null
              : null
          }
          onClose={() => setSelectedIncident(null)}
        />
      )}
    </div>
  );
}

function EmptyBox({ text }: { text: string }) {
  return (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/40 border-slate-200 bg-white py-12 text-center text-sm dark:text-slate-400 text-slate-500">
      {text}
    </div>
  );
}

function IncidentDetailModal({
  incident,
  signedUrl,
  onClose,
}: {
  incident: MonitoringIncident;
  signedUrl: string | null;
  onClose: () => void;
}) {
  const { timeZone } = useApp();
  const [timeline, setTimeline] = useState<IncidentEvent[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    fetchIncidentEvents(incident.id, false)
      .then((rows) => { if (active) setTimeline(rows); })
      .catch(() => { /* ignore */ })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [incident.id]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b dark:border-slate-800 border-slate-200 px-6 py-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-bold text-primary-400">{incident.incident_ref}</span>
              <span className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                incident.status === 'OPEN' ? 'bg-error-500/15 text-error-400' : 'bg-accent-500/15 text-accent-400'
              }`}>
                {incident.status}
              </span>
            </div>
            <h3 className="mt-1 flex items-center gap-2 text-lg font-bold dark:text-white text-slate-900">
              <Globe className="h-4 w-4 text-primary-400" />
              {incident.domain_name}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 text-xs">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            <DiagTile label="Detected At" value={`${formatTimestamp(incident.detected_at, timeZone)} ${timeZone.id}`} />
            <DiagTile label="Last Success" value={incident.last_success_at ? formatTimestamp(incident.last_success_at, timeZone) : 'Never recorded'} />
            <DiagTile label="Duration" value={incident.duration_seconds !== null ? formatDuration(incident.duration_seconds) : 'Ongoing'} />
            <DiagTile label="HTTP Status" value={incident.http_status !== null ? `HTTP ${incident.http_status}` : 'Unavailable'} />
            <DiagTile label="DNS Status" value={incident.dns_status ?? 'Unavailable'} />
            <DiagTile label="TLS Status" value={incident.tls_status ?? 'Unavailable'} />
          </div>

          {incident.failure_reason && (
            <div className="rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-error-400">
              <div className="font-semibold flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5" /> Failure Reason
              </div>
              <p className="mt-1">{incident.failure_reason}</p>
            </div>
          )}

          {/* Chronological Timeline */}
          <div>
            <h4 className="mb-2 flex items-center gap-1.5 text-sm font-semibold dark:text-white text-slate-900">
              <Clock className="h-4 w-4 text-primary-400" />
              Incident Timeline
            </h4>
            {loading ? (
              <div className="py-4 text-slate-400">Loading timeline...</div>
            ) : timeline.length === 0 ? (
              <p className="text-slate-500">No timeline events stored for this incident.</p>
            ) : (
              <ol className="space-y-2 rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-4">
                {timeline.map((step, i) => (
                  <li key={step.id} className="flex items-start gap-3">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-primary-600/20 font-mono text-[10px] font-bold text-primary-400">
                      {i + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="font-medium dark:text-slate-200 text-slate-800">{step.title}</div>
                      <div className="text-[11px] dark:text-slate-500 text-slate-500">
                        {formatTimestamp(step.created_at, timeZone)} {timeZone.id}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </div>

          {/* Screenshot */}
          <div>
            <h4 className="mb-2 flex items-center gap-1.5 text-sm font-semibold dark:text-white text-slate-900">
              <Camera className="h-4 w-4 text-primary-400" />
              Screenshot Evidence
            </h4>
            {signedUrl ? (
              <img
                src={signedUrl}
                alt={`Screenshot for ${incident.domain_name}`}
                className="w-full rounded-xl border dark:border-slate-800 border-slate-200"
              />
            ) : (
              <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-3 dark:text-slate-400 text-slate-600">
                Status: <strong>{incident.screenshot_status}</strong> — {incident.screenshot_error ?? 'No screenshot available.'}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function DiagTile({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/50 border-slate-200 bg-slate-50 p-3">
      <div className="text-[10px] font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">{label}</div>
      <div className="mt-1 font-medium dark:text-slate-200 text-slate-800 break-words">{value}</div>
    </div>
  );
}
