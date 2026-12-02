import { useEffect, useMemo, useState } from 'react';
import { X, Trash2, ExternalLink, Clock, Server, ShieldCheck, Activity, Ban, Bug, Loader2, RefreshCw, Download, FileSpreadsheet, FileText as FileTextIcon } from 'lucide-react';
import type { Domain, Check, CveFinding, DomainIntel } from '@/lib/supabase';
import { fetchDomainChecks, fetchCveFindings, scanCves, fetchDomainIntel, lookupDomainIntel } from '@/lib/api';
import { buildCveRows, rowsToCsv, rowsToXlsx, downloadFile } from '@/lib/cveExport';
import { DomainIntelPanel } from '@/components/DomainIntelPanel';
import { ReputationBadgeBadge, ReputationReportModal } from '@/components/ReputationBadge';
import { deriveReputationBadge } from '@/lib/reputation';
import { formatRelativeTime, formatResponseTime, formatSSLExpiry, getUptimePercentage, formatTimestampShort, computeDowntimePeriods, formatDuration } from '@/lib/format';
import { useApp } from '@/lib/theme';

interface DomainDetailProps {
  domain: Domain;
  onClose: () => void;
  onDelete: (id: string) => void;
  onIntelUpdated?: (domainId: string, intel: DomainIntel) => void;
}

export function DomainDetail({ domain, onClose, onDelete, onIntelUpdated }: DomainDetailProps) {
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
  const { timeZone } = useApp();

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

  const is403 = domain.last_status_code === 403;

  const uptime = useMemo(() => getUptimePercentage(checks), [checks]);
  const ssl = useMemo(() => formatSSLExpiry(domain.ssl_expires_at), [domain.ssl_expires_at]);

  const avgResponseTime = useMemo(() => {
    const valid = checks.filter((c) => c.response_time_ms !== null);
    if (valid.length === 0) return null;
    return Math.round(valid.reduce((sum, c) => sum + (c.response_time_ms ?? 0), 0) / valid.length);
  }, [checks]);

  const downtimePeriods = useMemo(() => computeDowntimePeriods(checks as Array<{ status: string; checked_at: string }>), [checks]);

  const statusColor =
    domain.last_status === 'up'
      ? 'bg-accent-500'
      : domain.last_status === 'down'
      ? 'bg-error-500'
      : 'bg-slate-500';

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
          {is403 && (
            <div className="mb-6 flex items-start gap-3 rounded-xl border border-error-500/30 bg-error-500/10 px-4 py-3">
              <Ban className="mt-0.5 h-5 w-5 shrink-0 text-error-400" />
              <div>
                <p className="text-sm font-semibold text-error-400">HTTP 403 – Forbidden</p>
                <p className="mt-1 text-xs text-slate-400">
                  {domain.last_status === 'up'
                    ? 'The site is live but blocks automated checks. Uptime may still be real — verify manually if unexpected.'
                    : 'Access is forbidden. The server refuses to serve content.'}
                </p>
              </div>
            </div>
          )}
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <MetricTile
              icon={<Activity className="h-4 w-4" />}
              label="Uptime"
              value={`${uptime}%`}
              valueColor={uptime >= 95 ? 'text-accent-400' : uptime >= 80 ? 'text-warning-400' : 'text-error-400'}
            />
            <MetricTile
              icon={<Clock className="h-4 w-4" />}
              label="Avg Response"
              value={formatResponseTime(avgResponseTime)}
            />
            <MetricTile
              icon={<Server className="h-4 w-4" />}
              label="Status Code"
              value={domain.last_status_code?.toString() ?? '—'}
            />
            <MetricTile
              icon={<ShieldCheck className="h-4 w-4" />}
              label="SSL"
              value={ssl.label}
              valueColor={
                ssl.status === 'ok'
                  ? 'text-accent-400'
                  : ssl.status === 'warning'
                  ? 'text-warning-400'
                  : ssl.status === 'expired'
                  ? 'text-error-400'
                  : 'text-slate-400'
              }
            />
          </div>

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
                            <span className="text-xs text-slate-500">HTTP {check.status_code}</span>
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
