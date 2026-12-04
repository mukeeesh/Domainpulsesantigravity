import { useEffect, useState } from 'react';
import {
  Loader2, RefreshCw, AlertCircle, FileText, Network, Server, Route,
  ShieldAlert, Eye, Building2, Calendar, Globe2, MapPin, Tag,
  Mail, Bug, ExternalLink, Radar, Plus, Trash2, Search, CheckCircle2, ShieldOff, ShieldCheck, Lock,
} from 'lucide-react';
import type { Domain, DomainIntel, BrandAbuseAlert, BrandKeyword, BrandWatchDomain, BrandWatchRun } from '@/lib/supabase';
import { fetchDomainIntel, lookupDomainIntel, fetchBrandAbuseAlerts, getAlertEmail, setAlertEmail, sendTestAlertEmail, fetchBrandKeywords, addBrandKeyword, deleteBrandKeyword, fetchBrandWatchDomains, updateInvestigationStatus, fetchLatestWatchRun, runBrandWatch } from '@/lib/api';
import { useApp, type TimeZoneOption } from '@/lib/theme';
import { formatTimestamp, formatTimestampShort } from '@/lib/format';
import { ReputationBadgeBadge, ReputationReportModal } from './ReputationBadge';
import { deriveReputationBadge, deriveThreatIndicators } from '@/lib/reputation';
import { getHttpStatusBadgeStyle } from '@/lib/domainStatus';

interface DomainIntelPanelProps {
  domain: Domain;
  defaultTab?: string;
  onIntelUpdated?: (domainId: string, intel: DomainIntel) => void;
}

type TabId = 'whois' | 'ssl' | 'dns' | 'network' | 'scan' | 'traceroute' | 'reputation' | 'brand' | 'watch' | 'preview';

const TABS: Array<{ id: TabId; label: string; icon: typeof FileText }> = [
  { id: 'whois', label: 'WHOIS', icon: FileText },
  { id: 'ssl', label: 'SSL/TLS', icon: Lock },
  { id: 'dns', label: 'DNS', icon: Network },
  { id: 'network', label: 'Network', icon: Server },
  { id: 'scan', label: 'Port Scan', icon: Server },
  { id: 'traceroute', label: 'Traceroute', icon: Route },
  { id: 'reputation', label: 'Reputation', icon: ShieldAlert },
  { id: 'brand', label: 'Brand Abuse', icon: Bug },
  { id: 'watch', label: 'Brand Watch', icon: Radar },
  { id: 'preview', label: 'Preview', icon: Eye },
];

export function DomainIntelPanel({ domain, defaultTab = 'whois', onIntelUpdated }: DomainIntelPanelProps) {
  const [intel, setIntel] = useState<DomainIntel | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>(defaultTab as TabId);
  const [showRepModal, setShowRepModal] = useState(false);
  const { timeZone } = useApp();

  useEffect(() => {
    let active = true;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await fetchDomainIntel(domain.id);
        if (active) setIntel(data);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load intel');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleRefresh = async () => {
    setRefreshing(true);
    setError(null);
    try {
      const data = await lookupDomainIntel(domain, { force: true });
      setIntel(data);
      onIntelUpdated?.(domain.id, data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Lookup failed');
    } finally {
      setRefreshing(false);
    }
  };

  const liveBadge = deriveReputationBadge(intel, domain.reputation_badge, refreshing);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-12">
        <Loader2 className="h-6 w-6 animate-spin text-slate-600" />
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <Globe2 className="h-4 w-4 text-primary-400" />
          <span className="text-sm font-semibold text-white">Domain Intelligence</span>
          <ReputationBadgeBadge badge={liveBadge} size="sm" onClick={() => setShowRepModal(true)} />
          {intel && (
            <span className="text-xs text-slate-500">
              · updated {formatTimestamp(intel.updated_at, timeZone)} {timeZone.id}
            </span>
          )}
        </div>
        <button
          onClick={handleRefresh}
          disabled={refreshing}
          className="flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-400 transition-colors hover:bg-slate-800 hover:text-white disabled:opacity-50"
        >
          {refreshing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
          {refreshing ? 'Scanning...' : 'Refresh Intel'}
        </button>
      </div>

      {error && (
        <div className="mx-4 mt-3 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-400">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          {error}
        </div>
      )}

      {/* Tab bar */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800 px-3 py-2">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === tab.id
                  ? 'bg-slate-800 text-white'
                  : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Tab content */}
      <div className="p-4">
        {!intel ? (
          <div className="py-8 text-center">
            <p className="text-sm text-slate-500">No intelligence data yet.</p>
            <button
              onClick={handleRefresh}
              className="mt-3 flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-primary-700"
            >
              <RefreshCw className="h-4 w-4" />
              Run Domain Lookup
            </button>
          </div>
        ) : (
          <>
            {activeTab === 'whois' && <WhoisTab data={intel.whois} tz={timeZone} intel={intel} />}
            {activeTab === 'ssl' && <SslTab data={intel.ssl_info ?? null} tz={timeZone} />}
            {activeTab === 'dns' && <DnsTab data={intel.dns_records} />}
            {activeTab === 'network' && <NetworkTab data={intel.network_whois} />}
            {activeTab === 'scan' && <ScanTab data={intel.service_scan} />}
            {activeTab === 'traceroute' && <TracerouteTab data={intel.traceroute} />}
            {activeTab === 'reputation' && <ReputationTab intel={intel} domain={domain} tz={timeZone} />}
            {activeTab === 'brand' && <BrandAbuseTab domain={domain} />}
            {activeTab === 'watch' && <BrandWatchTab />}
            {activeTab === 'preview' && <PreviewTab data={intel.site_preview} domainName={domain.name} />}
          </>
        )}
      </div>
      {showRepModal && (
        <ReputationReportModal
          domain={domain}
          intel={intel}
          badge={liveBadge}
          scanning={refreshing}
          scanError={error}
          onRescan={handleRefresh}
          onClose={() => setShowRepModal(false)}
        />
      )}
    </div>
  );
}

function SslTab({ data, tz }: { data: DomainIntel['ssl_info']; tz: TimeZoneOption }) {
  if (!data) {
    return (
      <div className="py-6 text-center">
        <p className="text-sm text-slate-500">No SSL/TLS scan recorded yet.</p>
        <p className="mt-1 text-xs text-slate-600">Run a full intelligence scan to inspect the certificate.</p>
      </div>
    );
  }

  const statusStyles: Record<string, string> = {
    VALID: 'bg-accent-500/15 text-accent-400 ring-accent-500/30',
    EXPIRED: 'bg-error-500/15 text-error-400 ring-error-500/30',
    INVALID: 'bg-warning-500/15 text-warning-400 ring-warning-500/30',
    UNAVAILABLE: 'bg-slate-500/15 text-slate-400 ring-slate-500/30',
  };

  return (
    <div className="divide-y divide-slate-800/50">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-primary-400" />
          <span className="text-sm font-semibold text-white">Certificate Status</span>
        </div>
        <span className={`rounded px-2 py-0.5 text-xs font-bold ring-1 ${statusStyles[data.status] ?? statusStyles.UNAVAILABLE}`}>
          {data.status}
        </span>
      </div>
      {data.error && (
        <p className="py-2 text-xs text-warning-400">{data.error}</p>
      )}
      <DataRow icon={<Building2 className="h-3.5 w-3.5" />} label="Issuer" value={data.issuer ? [data.issuer.organization, data.issuer.common_name].filter(Boolean).join(' · ') || null : null} />
      <DataRow icon={<Tag className="h-3.5 w-3.5" />} label="Subject (CN)" value={data.subject?.common_name} />
      <DataRow icon={<Building2 className="h-3.5 w-3.5" />} label="Subject Organization" value={data.subject?.organization} />
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Issued On" value={data.valid_from ? formatTimestampShort(data.valid_from, tz) : null} />
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Expires" value={data.valid_to ? formatTimestampShort(data.valid_to, tz) : null} />
      <DataRow
        icon={<ShieldAlert className="h-3.5 w-3.5" />}
        label="Days Remaining"
        value={data.days_left !== null ? `${data.days_left} day${data.days_left === 1 ? '' : 's'}` : null}
      />
      <DataRow icon={<Lock className="h-3.5 w-3.5" />} label="Key" value={data.key_algorithm ? `${data.key_algorithm}${data.key_size ? ` ${data.key_size} bit` : ''}` : null} />
      <DataRow icon={<FileText className="h-3.5 w-3.5" />} label="Signature" value={data.signature_type} />
      <DataRow
        icon={<ShieldCheck className="h-3.5 w-3.5" />}
        label="Hostname Match"
        value={data.name_match === null ? null : data.name_match ? 'Match' : 'MISMATCH'}
      />
      <DataRow
        icon={<ShieldAlert className="h-3.5 w-3.5" />}
        label="Self-Signed"
        value={data.self_signed === null ? null : data.self_signed ? 'Yes' : 'No'}
      />
      {data.fingerprint_sha256 && (
        <div className="py-2">
          <div className="mb-1 text-xs font-semibold text-slate-400">SHA-256 Fingerprint</div>
          <div className="break-all font-mono text-xs text-slate-300">{data.fingerprint_sha256}</div>
        </div>
      )}
      {data.alternative_names && data.alternative_names.length > 0 && (
        <div className="py-2">
          <div className="mb-1.5 text-xs font-semibold text-slate-400">Subject Alternative Names ({data.alternative_names.length})</div>
          <div className="flex flex-wrap gap-1.5">
            {data.alternative_names.slice(0, 20).map((n, i) => (
              <span key={i} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-slate-300">{n}</span>
            ))}
            {data.alternative_names.length > 20 && (
              <span className="text-xs text-slate-500">+{data.alternative_names.length - 20} more</span>
            )}
          </div>
        </div>
      )}
      <div className="flex items-center justify-between py-2 text-xs text-slate-500">
        <span>
          Source:{' '}
          {data.source === 'apivoid'
            ? 'APIVoid SSL Info'
            : data.source === 'virustotal'
            ? 'VirusTotal HTTPS Certificate'
            : 'crt.sh certificate logs'}
        </span>
        <span>Last scan: {formatTimestampShort(data.checked_at, tz)} {tz.id}</span>
      </div>
    </div>
  );
}

function DataRow({ icon, label, value }: { icon: React.ReactNode; label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between py-2">
      <div className="flex items-center gap-2 text-sm text-slate-400">
        {icon}
        <span>{label}</span>
      </div>
      <span className="text-sm font-medium text-white text-right max-w-[60%] break-all">{value ?? '—'}</span>
    </div>
  );
}

function WhoisTab({ data, tz, intel }: { data: DomainIntel['whois']; tz: TimeZoneOption; intel: DomainIntel | null }) {
  if (!data) return <EmptyTab text="No WHOIS data available." />;
  const parked = intel?.parked_check;
  const sourceBadge = parked
    ? parked.source === 'apivoid' && parked.cached
      ? `Cached APIVoid · ${formatTimestampShort(parked.cached_at ?? parked.checked_at, tz)}`
      : parked.source === 'apivoid'
      ? 'APIVoid Verified'
      : 'Built-in Fallback'
    : null;

  return (
    <div className="divide-y divide-slate-800/50">
      {parked && (
        <div className="pb-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm text-slate-400">
              <ShieldOff className="h-3.5 w-3.5" />
              <span>Parked Check</span>
            </div>
            {sourceBadge && (
              <span
                className={`rounded px-1.5 py-0.5 text-xs ${
                  parked.source === 'apivoid' && !parked.cached
                    ? 'bg-accent-500/15 text-accent-400'
                    : parked.cached
                    ? 'bg-amber-500/15 text-amber-300'
                    : 'bg-slate-800 text-slate-400'
                }`}
              >
                {sourceBadge}
              </span>
            )}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
            {parked.is_parked === true ? (
              <span className="font-medium text-warning-400">Parked: Yes</span>
            ) : parked.is_parked === false ? (
              <span className="font-medium text-accent-400">Parked: No</span>
            ) : (
              <span className="font-medium text-amber-400">Parked Domain Check Unavailable</span>
            )}
            {parked.is_inactive !== null && (
              <span className={parked.is_inactive ? 'text-warning-400' : 'text-slate-500'}>
                Inactive: {parked.is_inactive ? 'Yes' : 'No'}
              </span>
            )}
            {parked.is_for_sale === true && (
              <span className="text-warning-400">For sale: Yes</span>
            )}
            {typeof parked.elapsed_ms === 'number' && (
              <span className="text-slate-500">{parked.elapsed_ms}ms</span>
            )}
          </div>
          {typeof parked.a_records_found === 'boolean' && (
            <div className="mt-1.5 flex flex-wrap gap-2 text-[11px] text-slate-400">
              <span>A: {parked.a_records_found ? 'Found' : 'None'}</span>
              <span>NS: {parked.ns_records_found ? 'Found' : 'None'}</span>
              <span>MX: {parked.mx_records_found ? 'Found' : 'None'}</span>
              <span>TXT: {parked.txt_records_found ? 'Found' : 'None'}</span>
            </div>
          )}
          {parked.reason && <p className="mt-1.5 text-xs text-slate-400">Evidence: {parked.reason}</p>}
          {parked.fallback_used && parked.fallback_note && !parked.reason && (
            <p className="mt-1.5 text-xs text-slate-400">Built-in Fallback: {parked.fallback_note}</p>
          )}
          {parked.dns && (parked.dns.A.length + parked.dns.NS.length + parked.dns.MX.length + parked.dns.TXT.length > 0) && (
            <div className="mt-2 space-y-1">
              {(['A', 'NS', 'MX', 'TXT'] as const).map((type) => {
                const recs = parked.dns![type];
                if (recs.length === 0) return null;
                return (
                  <div key={type} className="flex gap-2">
                    <span className="w-8 shrink-0 text-xs font-bold text-slate-500">{type}</span>
                    <span className="break-all font-mono text-xs text-slate-300">{recs.slice(0, 3).join(', ')}{recs.length > 3 ? ` +${recs.length - 3} more` : ''}</span>
                  </div>
                );
              })}
            </div>
          )}
          {parked.error && (
            <p className="mt-1.5 text-xs text-warning-400">
              {parked.cached
                ? `Cached APIVoid result preserved (latest refresh failed: ${parked.error})`
                : `${parked.error} — built-in fallback used`}
            </p>
          )}
        </div>
      )}
      <DataRow icon={<Building2 className="h-3.5 w-3.5" />} label="Registrar" value={data.registrar} />
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Registered" value={data.registration_date ? formatTimestampShort(data.registration_date, tz) : null} />
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Expires" value={data.expiry_date ? formatTimestampShort(data.expiry_date, tz) : null} />
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Last Updated" value={data.updated_date ? formatTimestampShort(data.updated_date, tz) : null} />
      <DataRow icon={<MapPin className="h-3.5 w-3.5" />} label="Registrant Country" value={data.registrant_country} />
      <div className="py-2">
        <div className="flex items-center gap-2 text-sm text-slate-400 mb-2">
          <Tag className="h-3.5 w-3.5" />
          <span>Domain Status</span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {data.status.length > 0 ? data.status.map((s, i) => (
            <span key={i} className="rounded-md bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{s}</span>
          )) : <span className="text-sm text-slate-600">—</span>}
        </div>
      </div>
      <div className="py-2">
        <div className="flex items-center gap-2 text-sm text-slate-400 mb-2">
          <Network className="h-3.5 w-3.5" />
          <span>Name Servers</span>
        </div>
        <div className="space-y-1">
          {data.name_servers.length > 0 ? data.name_servers.map((ns, i) => (
            <div key={i} className="font-mono text-xs text-slate-300">{ns}</div>
          )) : <span className="text-sm text-slate-600">—</span>}
        </div>
      </div>
    </div>
  );
}

function DnsTab({ data }: { data: DomainIntel['dns_records'] }) {
  if (!data) return <EmptyTab text="No DNS data available." />;
  return (
    <div className="space-y-4">
      <DnsSection title="A Records (IPv4)" records={data.A} />
      <DnsSection title="AAAA Records (IPv6)" records={data.AAAA} />
      <div>
        <h4 className="mb-2 text-xs font-semibold text-slate-400">MX Records</h4>
        {data.MX.length > 0 ? (
          <div className="space-y-1">
            {data.MX.map((mx, i) => (
              <div key={i} className="flex items-center gap-2 font-mono text-xs text-slate-300">
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-500">{mx.priority}</span>
                {mx.host}
              </div>
            ))}
          </div>
        ) : <p className="text-sm text-slate-600">—</p>}
      </div>
      <DnsSection title="NS Records" records={data.NS} />
      <div>
        <h4 className="mb-2 text-xs font-semibold text-slate-400">TXT Records</h4>
        {data.TXT.length > 0 ? (
          <div className="space-y-1">
            {data.TXT.map((txt, i) => (
              <div key={i} className="font-mono text-xs text-slate-300 break-all">{txt}</div>
            ))}
          </div>
        ) : <p className="text-sm text-slate-600">—</p>}
      </div>
      <DataRow icon={<Network className="h-3.5 w-3.5" />} label="CNAME" value={data.CNAME} />
      {data.SOA && (
        <div>
          <h4 className="mb-2 text-xs font-semibold text-slate-400">SOA Record</h4>
          <div className="space-y-1 font-mono text-xs text-slate-300">
            <div>MNAME: {data.SOA.mname}</div>
            <div>RNAME: {data.SOA.rname}</div>
            <div>Serial: {data.SOA.serial}</div>
          </div>
        </div>
      )}
    </div>
  );
}

function DnsSection({ title, records }: { title: string; records: string[] }) {
  return (
    <div>
      <h4 className="mb-2 text-xs font-semibold text-slate-400">{title}</h4>
      {records.length > 0 ? (
        <div className="space-y-1">
          {records.map((r, i) => (
            <div key={i} className="font-mono text-xs text-slate-300">{r}</div>
          ))}
        </div>
      ) : <p className="text-sm text-slate-600">—</p>}
    </div>
  );
}

function NetworkTab({ data }: { data: DomainIntel['network_whois'] }) {
  if (!data) return <EmptyTab text="No network data available." />;
  return (
    <div className="divide-y divide-slate-800/50">
      <DataRow icon={<Globe2 className="h-3.5 w-3.5" />} label="IP Address" value={<span className="font-mono">{data.ip}</span>} />
      <DataRow icon={<Tag className="h-3.5 w-3.5" />} label="ASN" value={data.asn} />
      <DataRow icon={<Building2 className="h-3.5 w-3.5" />} label="Organization" value={data.organization} />
      <DataRow icon={<MapPin className="h-3.5 w-3.5" />} label="Country" value={data.country} />
      <DataRow icon={<MapPin className="h-3.5 w-3.5" />} label="City" value={data.city} />
      <DataRow icon={<MapPin className="h-3.5 w-3.5" />} label="Region" value={data.region} />
      {data.latitude !== null && data.longitude !== null && (
        <DataRow icon={<MapPin className="h-3.5 w-3.5" />} label="Coordinates" value={`${data.latitude}, ${data.longitude}`} />
      )}
    </div>
  );
}

function ScanTab({ data }: { data: DomainIntel['service_scan'] }) {
  if (!data || data.length === 0) return <EmptyTab text="No open ports detected on common ports (22, 80, 443, 21, 25, 53, 8080, 8443, 3306, 5432, 6379, 27017, 9200)." />;
  return (
    <div className="space-y-1.5">
      <div className="grid grid-cols-3 gap-2 text-xs font-semibold text-slate-400 pb-1 border-b border-slate-800/50">
        <span>Port</span>
        <span>Service</span>
        <span>State</span>
      </div>
      {data.map((s, i) => (
        <div key={i} className="grid grid-cols-3 gap-2 items-center py-1.5">
          <span className="font-mono text-sm text-white">{s.port}/{s.protocol}</span>
          <span className="text-sm text-slate-300">{s.service}</span>
          <span className="inline-flex w-fit rounded-md bg-accent-500/10 px-2 py-0.5 text-xs font-medium text-accent-400">{s.state}</span>
        </div>
      ))}
    </div>
  );
}

function TracerouteTab({ data }: { data: DomainIntel['traceroute'] }) {
  if (!data || data.length === 0) return <EmptyTab text="No traceroute data available." />;
  return (
    <div className="space-y-1">
      {data.map((hop, i) => (
        <div key={i} className="flex items-center gap-3 py-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-full bg-slate-800 text-xs font-medium text-slate-400">{hop.hop}</span>
          <div className="flex-1">
            <div className="text-sm text-white">{hop.host}</div>
            <div className="font-mono text-xs text-slate-500">{hop.ip}</div>
          </div>
          {hop.rtt !== null && <span className="font-mono text-xs text-slate-400">{hop.rtt}ms</span>}
        </div>
      ))}
    </div>
  );
}

function ReputationTab({ intel, domain, tz }: { intel: DomainIntel; domain: Domain; tz: TimeZoneOption }) {
  const data = intel.reputation;
  const threat = intel.threat_intel;
  if (!data) return <EmptyTab text="No reputation data available." />;

  const badge = deriveReputationBadge(intel, domain.reputation_badge, false);
  const verified = !data.error && data.total_engines > 0;
  const indicators = deriveThreatIndicators(data, threat);
  const repColor = !verified || data.reputation === null
    ? 'text-slate-400'
    : data.reputation > 0
    ? 'text-accent-400'
    : data.reputation < 0
    ? 'text-error-400'
    : 'text-warning-400';

  const statusPill =
    badge === 'MALICIOUS'
      ? { label: 'Malicious', cls: 'bg-error-500/10 text-error-400' }
      : badge === 'SUSPICIOUS'
      ? { label: 'Suspicious', cls: 'bg-warning-500/10 text-warning-400' }
      : badge === 'CLEAN'
      ? { label: 'Clean / No Threat Detected', cls: 'bg-accent-500/10 text-accent-400' }
      : { label: 'Unable to Verify', cls: 'bg-slate-500/15 text-slate-400' };

  const ipRep = threat?.ip_reputation ?? null;

  return (
    <div className="space-y-4">
      {data.error && (
        <div className="rounded-lg border border-warning-500/20 bg-warning-500/10 px-4 py-3">
          <div className="flex items-center gap-2 text-sm text-warning-400">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{data.error}</span>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <div>
          <div className="text-xs text-slate-400">
            Domain Reputation Score {data.source ? `(${data.source})` : ''}
          </div>
          <div className={`text-2xl font-bold ${repColor}`}>{verified ? (data.reputation ?? '—') : 'Unverified'}</div>
        </div>
        <div className="flex flex-col items-end gap-1">
          <div className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ${statusPill.cls}`}>
            <ShieldAlert className="h-4 w-4" />
            {statusPill.label}
          </div>
          {threat?.risk_classification && (
            <span className="text-xs text-slate-500">Risk classification: <strong className="text-slate-300">{threat.risk_classification}</strong></span>
          )}
        </div>
      </div>

      {data.total_engines > 0 && (
        <div className="grid grid-cols-4 gap-2">
          <RepStat label="Malicious" value={data.malicious} color="text-error-400" bg="bg-error-500/10" />
          <RepStat label="Suspicious" value={data.suspicious} color="text-warning-400" bg="bg-warning-500/10" />
          <RepStat label="Harmless" value={data.harmless} color="text-accent-400" bg="bg-accent-500/10" />
          <RepStat label="Undetected" value={data.undetected} color="text-slate-400" bg="bg-slate-500/10" />
        </div>
      )}

      {/* Malware & Phishing Indicators */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
          <div className="text-xs font-semibold text-slate-400">Malware Associations</div>
          {indicators.malware.length > 0 ? (
            <ul className="mt-1.5 space-y-1 text-xs text-error-400">
              {indicators.malware.map((m, i) => (
                <li key={i} className="truncate" title={m}>• {m}</li>
              ))}
            </ul>
          ) : (
            <p className={`mt-1 text-xs ${!verified ? 'text-slate-500' : data.malicious > 0 ? 'text-error-400 font-medium' : 'text-accent-400'}`}>
              {indicators.malwareSummary}
            </p>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
          <div className="text-xs font-semibold text-slate-400">Phishing Indicators</div>
          {indicators.phishing.length > 0 ? (
            <ul className="mt-1.5 space-y-1 text-xs text-error-400">
              {indicators.phishing.map((p, i) => (
                <li key={i} className="truncate" title={p}>• {p}</li>
              ))}
            </ul>
          ) : (
            <p className={`mt-1 text-xs ${!verified ? 'text-slate-500' : data.malicious > 0 ? 'text-warning-400 font-medium' : 'text-accent-400'}`}>
              {indicators.phishingSummary}
            </p>
          )}
        </div>
      </div>

      {/* IP Reputation */}
      {ipRep && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-400">IP Reputation {ipRep.ip ? `(${ipRep.ip})` : ''}</span>
            <span className="text-slate-500">{ipRep.source ?? 'Unavailable'}</span>
          </div>
          {ipRep.status === 'verified' ? (
            <div className="mt-1.5 flex flex-wrap gap-3 text-xs">
              <span className={ipRep.malicious > 0 ? 'text-error-400 font-medium' : 'text-accent-400'}>
                {ipRep.malicious} malicious · {ipRep.suspicious} suspicious · {ipRep.harmless} harmless
              </span>
              {ipRep.as_owner && <span className="text-slate-400">{ipRep.as_owner}</span>}
            </div>
          ) : (
            <p className="mt-1 text-xs text-slate-500">{ipRep.error ?? 'IP reputation unavailable'}</p>
          )}
        </div>
      )}

      {/* Flagged Engines */}
      {data.flagged_engines && data.flagged_engines.length > 0 && (
        <div>
          <h4 className="mb-2 text-xs font-semibold text-slate-400">Flagged Engine Findings</h4>
          <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/40 p-2.5">
            {data.flagged_engines.map((f, i) => (
              <div key={`${f.engine}-${i}`} className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">{f.engine}</span>
                <span className={`rounded px-1.5 py-0.5 text-[11px] ${
                  f.category === 'malicious' ? 'bg-error-500/15 text-error-400' : 'bg-warning-500/15 text-warning-400'
                }`}>
                  {f.result}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {data.last_analysis_date && (
        <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Last Engine Analysis" value={`${formatTimestampShort(data.last_analysis_date, tz)} ${tz.id}`} />
      )}
      <DataRow icon={<Calendar className="h-3.5 w-3.5" />} label="Intel Last Updated" value={`${formatTimestampShort(intel.updated_at, tz)} ${tz.id}`} />

      {data.categories.length > 0 && (
        <div>
          <h4 className="mb-2 text-xs font-semibold text-slate-400">Categories</h4>
          <div className="flex flex-wrap gap-1.5">
            {data.categories.map((cat, i) => (
              <span key={i} className="rounded-md bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{cat}</span>
            ))}
          </div>
        </div>
      )}

      {threat?.sources && threat.sources.length > 0 && (
        <div>
          <h4 className="mb-2 text-xs font-semibold text-slate-400">Threat Intelligence Sources</h4>
          <div className="space-y-1.5">
            {threat.sources.map((src, i) => (
              <div key={`${src.name}-${i}`} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/70 bg-slate-950/30 px-3 py-1.5 text-xs">
                <div>
                  <span className="font-medium text-slate-200">{src.name}</span>
                  <span className="ml-2 text-slate-500">{src.role}</span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-right">
                  <span className={
                    src.status === 'ok' ? 'text-accent-400'
                    : src.status === 'error' ? 'text-error-400'
                    : 'text-slate-400'
                  }>
                    {src.detail ?? src.status}
                  </span>
                  {src.checked_at && (
                    <span className="text-[11px] text-slate-500">
                      {formatTimestampShort(src.checked_at, tz)}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-error-500/15 text-error-400 ring-error-500/30',
  high: 'bg-warning-500/15 text-warning-400 ring-warning-500/30',
  medium: 'bg-slate-700/50 text-slate-300 ring-slate-600/50',
  low: 'bg-slate-800 text-slate-400 ring-slate-700/50',
};

function BrandAbuseTab({ domain }: { domain: Domain }) {
  const [alerts, setAlerts] = useState<BrandAbuseAlert[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [email, setEmail] = useState<string | null>(null);
  const [emailDraft, setEmailDraft] = useState('');
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailSaved, setEmailSaved] = useState(false);
  const [emailAck, setEmailAck] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const [alertData, emailData] = await Promise.all([
          fetchBrandAbuseAlerts(domain.id),
          getAlertEmail(),
        ]);
        if (active) {
          setAlerts(alertData);
          setEmail(emailData);
          setEmailDraft(emailData ?? '');
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load alerts');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleSaveEmail = async () => {
    const trimmed = emailDraft.trim();
    if (trimmed && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setError('Enter a valid email address');
      return;
    }
    setEmailSaving(true);
    setError(null);
    setEmailAck(null);
    try {
      await setAlertEmail(trimmed || null);
      setEmail(trimmed || null);
      setEmailSaved(true);
      setTimeout(() => setEmailSaved(false), 2000);
      if (trimmed) {
        const test = await sendTestAlertEmail({ email: trimmed, domainId: domain.id });
        setEmailAck(
          test.sent
            ? { ok: true, text: `Confirmation email sent to ${test.recipient ?? trimmed} — check the inbox to verify delivery works.` }
            : { ok: false, text: `Saved, but the confirmation email could not be delivered: ${test.error ?? 'unknown reason'}` },
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save email');
    } finally {
      setEmailSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader2 className="h-5 w-5 animate-spin text-slate-600" />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Alert email destination */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-400">
          <Mail className="h-3.5 w-3.5" />
          Alert email destination
        </div>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row">
          <input
            type="email"
            value={emailDraft}
            onChange={(e) => setEmailDraft(e.target.value)}
            placeholder="security@yourcompany.com"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-600 outline-none transition-colors focus:border-primary-500"
          />
          <button
            onClick={handleSaveEmail}
            disabled={emailSaving}
            className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {emailSaved ? 'Saved' : emailSaving ? 'Saving...' : 'Save & Confirm'}
          </button>
        </div>
        {emailAck && (
          <div
            role="status"
            className={`mt-2 flex items-start gap-1.5 rounded-lg border px-3 py-2 text-xs ${
              emailAck.ok
                ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
                : 'border-warning-500/30 bg-warning-500/10 text-warning-700 dark:text-warning-300'
            }`}
          >
            {emailAck.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
            <span className="break-words">{emailAck.text}</span>
            <button onClick={() => setEmailAck(null)} className="ml-auto shrink-0 opacity-60 hover:opacity-100">×</button>
          </div>
        )}
        <p className="mt-2 text-xs text-slate-500">
          {email
            ? 'Emails are sent via Resend when new brand abuse findings are detected during lookups.'
            : 'Set an email to receive automated brand abuse alerts. Findings are always stored here even without email.'}
        </p>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-400">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          {error}
        </div>
      )}

      {alerts === null ? (
        <p className="py-4 text-center text-sm text-slate-500">Run a lookup to scan for brand abuse.</p>
      ) : alerts.length === 0 ? (
        <div className="rounded-lg border border-accent-500/20 bg-accent-500/5 py-6 text-center">
          <ShieldAlert className="mx-auto h-6 w-6 text-accent-400" />
          <p className="mt-2 text-sm text-slate-400">No brand abuse detected for this domain.</p>
          <p className="mt-1 text-xs text-slate-600">
            Typosquatting, keyword, and impersonation checks run on every domain lookup.
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          <p className="text-xs font-semibold text-slate-400">
            {alerts.length} finding{alerts.length === 1 ? '' : 's'} detected
          </p>
          {alerts.map((alert) => {
            const ev = alert.evidence;
            return (
              <div
                key={alert.id}
                className={`rounded-lg border p-3 ${
                  alert.risk_severity === 'critical' || alert.risk_severity === 'high'
                    ? 'border-error-500/25 bg-error-500/5'
                    : 'border-slate-800 bg-slate-950/40'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-white">{alert.matched_domain}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-xs font-bold uppercase ring-1 ${SEVERITY_STYLES[alert.risk_severity] ?? SEVERITY_STYLES.low}`}
                    >
                      {alert.risk_severity}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
                      {alert.abuse_type}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    {alert.email_sent ? (
                      <span className="text-accent-400">email sent</span>
                    ) : alert.email_error ? (
                      <span className="text-warning-400" title={alert.email_error}>email pending</span>
                    ) : null}
                    <span className="text-slate-500">{new Date(alert.detected_at).toLocaleDateString()}</span>
                  </div>
                </div>
                {ev && (
                  <div className="mt-2 space-y-1 text-xs text-slate-400">
                    {ev.edit_distance !== null && ev.edit_distance !== undefined && (
                      <span>edit distance from "morningstar": {ev.edit_distance}</span>
                    )}
                    {ev.page_title && <span className="block truncate">page title: "{ev.page_title}"</span>}
                    {ev.registrar && <span className="block">registrar: {ev.registrar}</span>}
                    {ev.content_snippet && (
                      <span className="block truncate text-slate-500" title={ev.content_snippet}>
                        "{ev.content_snippet}"
                      </span>
                    )}
                  </div>
                )}
                <a
                  href={`https://${alert.matched_domain}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-2 inline-flex items-center gap-1 text-xs text-primary-400 hover:underline"
                >
                  Inspect domain <ExternalLink className="h-3 w-3" />
                </a>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function RepStat({ label, value, color, bg }: { label: string; value: number; color: string; bg: string }) {
  return (
    <div className={`rounded-lg ${bg} p-3 text-center`}>
      <div className={`text-lg font-bold ${color}`}>{value}</div>
      <div className="text-xs text-slate-400">{label}</div>
    </div>
  );
}

function PreviewTab({ data, domainName }: { data: DomainIntel['site_preview']; domainName: string }) {
  if (!data) return <EmptyTab text="No preview data available." />;
  return (
    <div className="space-y-3">
      {data.og_image && (
        <div className="overflow-hidden rounded-lg border border-slate-800">
          <img src={data.og_image} alt="Site preview" className="max-h-48 w-full object-cover" onError={(e) => { (e.target as HTMLImageElement).style.display = 'none'; }} />
        </div>
      )}
      <DataRow
        icon={<Eye className="h-3.5 w-3.5" />}
        label="Status"
        value={
          data.status_code ? (
            <span className={`font-mono font-semibold ${getHttpStatusBadgeStyle(data.status_code).textClass}`}>
              HTTP {data.status_code}
            </span>
          ) : (
            '—'
          )
        }
      />
      <DataRow icon={<FileText className="h-3.5 w-3.5" />} label="Title" value={data.title ?? data.og_title} />
      {data.description && <p className="text-sm text-slate-300">{data.description}</p>}
      {data.og_description && !data.description && <p className="text-sm text-slate-300">{data.og_description}</p>}
      {data.html_snippet && (
        <div>
          <h4 className="mb-2 text-xs font-semibold text-slate-400">Page Content Snippet</h4>
          <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-xs text-slate-400 max-h-40 overflow-y-auto leading-relaxed">
            {data.html_snippet}
          </div>
        </div>
      )}
      <div className="flex items-center gap-2 pt-1">
        {data.favicon && <img src={data.favicon} alt="" className="h-4 w-4" onError={(e) => { (e.target as HTMLImageElement).style.display = 'none'; }} />}
        <a href={`https://${domainName}`} target="_blank" rel="noopener noreferrer" className="text-xs text-primary-400 hover:underline">
          Open {domainName} →
        </a>
      </div>
    </div>
  );
}

function EmptyTab({ text }: { text: string }) {
  return (
    <div className="py-8 text-center text-sm text-slate-500">{text}</div>
  );
}

const WATCH_SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-error-500/15 text-error-400 ring-1 ring-error-500/30',
  high: 'bg-warning-500/15 text-warning-400 ring-1 ring-warning-500/30',
  medium: 'bg-slate-700/50 text-slate-300 ring-1 ring-slate-600/50',
  low: 'bg-slate-800 text-slate-400 ring-1 ring-slate-700/50',
};

const STATUS_OPTIONS: Array<BrandWatchDomain['investigation_status']> = ['new', 'investigating', 'whitelisted', 'resolved'];

function classificationStyle(c: BrandWatchDomain['classification']) {
  switch (c) {
    case 'likely-legitimate': return 'bg-accent-500/10 text-accent-400';
    case 'suspicious': return 'bg-warning-500/10 text-warning-400';
    default: return 'bg-slate-800 text-slate-400';
  }
}

function BrandWatchTab() {
  const { timeZone } = useApp();
  const [keywords, setKeywords] = useState<BrandKeyword[]>([]);
  const [domains, setDomains] = useState<BrandWatchDomain[]>([]);
  const [lastRun, setLastRun] = useState<BrandWatchRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newKeyword, setNewKeyword] = useState('');
  const [adding, setAdding] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanMsg, setScanMsg] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'attention'>('all');

  const load = async () => {
    try {
      const [kw, dm, run] = await Promise.all([
        fetchBrandKeywords(),
        fetchBrandWatchDomains(),
        fetchLatestWatchRun(),
      ]);
      setKeywords(kw);
      setDomains(dm);
      setLastRun(run);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load brand watch data');
    }
  };

  useEffect(() => {
    (async () => {
      setLoading(true);
      await load();
      setLoading(false);
    })();
  }, []);

  const handleAddKeyword = async () => {
    const trimmed = newKeyword.trim().toLowerCase();
    if (!trimmed) return;
    setAdding(true);
    setError(null);
    try {
      await addBrandKeyword(trimmed);
      setNewKeyword('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add keyword');
    } finally {
      setAdding(false);
    }
  };

  const handleDeleteKeyword = async (id: string) => {
    try {
      await deleteBrandKeyword(id);
      setKeywords((prev) => prev.filter((k) => k.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove keyword');
    }
  };

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    setScanMsg(null);
    try {
      const res = await runBrandWatch();
      await load();
      setScanMsg(
        `Scan complete: ${res.scanned} hostnames reviewed, ${res.newFindings} new finding${res.newFindings === 1 ? '' : 's'}`
        + (res.highRisk > 0 ? `, ${res.highRisk} high risk` : '')
        + (res.email.sent ? ' — alert email sent' : res.email.error ? ` — email not sent: ${res.email.error}` : ''),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleStatusChange = async (id: string, status: BrandWatchDomain['investigation_status']) => {
    try {
      await updateInvestigationStatus(id, status);
      setDomains((prev) => prev.map((d) => (d.id === id ? { ...d, investigation_status: status } : d)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader2 className="h-5 w-5 animate-spin text-slate-600" />
      </div>
    );
  }

  const shown = filter === 'attention'
    ? domains.filter((d) => d.investigation_status === 'new' && (d.risk_severity === 'high' || d.risk_severity === 'critical'))
    : domains;

  return (
    <div className="space-y-4">
      {/* Keyword management */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-400">
            <Radar className="h-3.5 w-3.5" />
            Watched keywords ({keywords.length})
          </div>
          <button
            onClick={handleScan}
            disabled={scanning}
            className="flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:opacity-50"
          >
            {scanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
            {scanning ? 'Scanning...' : 'Scan now'}
          </button>
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {keywords.map((kw) => (
            <span key={kw.id} className="flex items-center gap-1 rounded-md bg-slate-800 px-2 py-1 text-xs text-slate-300">
              {kw.keyword}
              <button
                onClick={() => handleDeleteKeyword(kw.id)}
                className="text-slate-500 transition-colors hover:text-error-400"
                aria-label={`Remove ${kw.keyword}`}
              >
                <Trash2 className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
        <div className="mt-2 flex gap-2">
          <input
            value={newKeyword}
            onChange={(e) => setNewKeyword(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') handleAddKeyword(); }}
            placeholder="Add brand keyword to watch (e.g. acme)"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white placeholder-slate-600 outline-none transition-colors focus:border-primary-500"
          />
          <button
            onClick={handleAddKeyword}
            disabled={adding || !newKeyword.trim()}
            className="flex items-center gap-1 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Add
          </button>
        </div>
        {lastRun && (
          <p className="mt-2 text-xs text-slate-500">
            Last run {formatTimestampShort(lastRun.started_at, timeZone)} — {lastRun.domains_scanned} hostnames, {lastRun.new_findings} new,{' '}
            <span className={lastRun.status === 'completed' ? 'text-accent-400' : 'text-error-400'}>{lastRun.status}</span>. Runs automatically every 6 hours.
          </p>
        )}
        {scanMsg && <p className="mt-1 text-xs text-primary-400">{scanMsg}</p>}
      </div>

      {/* Findings */}
      <div>
        <div className="mb-2 flex items-center justify-between">
          <p className="text-xs font-semibold text-slate-400">
            Discovered domains ({shown.length}{filter === 'attention' ? ` of ${domains.length}` : ''})
          </p>
          <div className="flex gap-1">
            {(['all', 'attention'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`rounded-md px-2 py-1 text-xs transition-colors ${
                  filter === f ? 'bg-slate-800 text-white' : 'text-slate-500 hover:text-slate-300'
                }`}
              >
                {f === 'all' ? 'All' : 'Needs attention'}
              </button>
            ))}
          </div>
        </div>

        {shown.length === 0 ? (
          <div className="rounded-lg border border-slate-800 bg-slate-950/40 py-6 text-center">
            <Radar className="mx-auto h-6 w-6 text-slate-600" />
            <p className="mt-2 text-sm text-slate-400">
              {filter === 'attention' ? 'Nothing needs attention — all findings are triaged.' : 'No domains discovered yet. Run a scan to search certificate logs.'}
            </p>
          </div>
        ) : (
          <div className="space-y-2">
            {shown.map((d) => {
              const whois = d.whois;
              return (
                <div key={d.id} className={`rounded-lg border p-3 ${d.risk_severity === 'critical' || d.risk_severity === 'high' ? 'border-error-500/25 bg-error-500/5' : 'border-slate-800 bg-slate-950/40'}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <a
                        href={`https://${d.domain}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-mono text-sm font-semibold text-white hover:text-primary-400"
                      >
                        {d.domain}
                      </a>
                      <span className={`rounded px-1.5 py-0.5 text-xs font-bold uppercase ${WATCH_SEVERITY_STYLES[d.risk_severity] ?? WATCH_SEVERITY_STYLES.low}`}>
                        {d.risk_severity}
                      </span>
                      <span className={`rounded px-1.5 py-0.5 text-xs ${classificationStyle(d.classification)}`}>
                        {d.classification}
                      </span>
                      {d.abuse_type && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">{d.abuse_type}</span>
                      )}
                    </div>
                    <select
                      value={d.investigation_status}
                      onChange={(e) => handleStatusChange(d.id, e.target.value as BrandWatchDomain['investigation_status'])}
                      className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-300 outline-none focus:border-primary-500"
                    >
                      {STATUS_OPTIONS.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </div>

                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
                    <span>keyword: {d.matched_keyword}</span>
                    <span>via {d.discovered_via}</span>
                    {d.evidence?.edit_distance !== undefined && d.evidence.edit_distance > 0 && (
                      <span>edit distance {d.evidence.edit_distance}</span>
                    )}
                    {d.evidence?.certificate_issuer && <span>issuer: {d.evidence.certificate_issuer}</span>}
                    {d.email_sent ? (
                      <span className="text-accent-400">alert email sent</span>
                    ) : d.email_error ? (
                      <span className="text-warning-400" title={d.email_error}>email pending</span>
                    ) : null}
                    <span>first seen {formatTimestampShort(d.first_seen, timeZone)}</span>
                  </div>

                  {whois && (whois.registrar || whois.registration_date || whois.name_servers.length > 0) && (
                    <div className="mt-2 border-t border-slate-800/60 pt-2 grid grid-cols-1 gap-1 text-xs sm:grid-cols-3">
                      <div>
                        <span className="text-slate-500">Registrar: </span>
                        <span className="text-slate-300">{whois.registrar ?? '—'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Registered: </span>
                        <span className="text-slate-300">{whois.registration_date ? formatTimestampShort(whois.registration_date, timeZone) : '—'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Expires: </span>
                        <span className="text-slate-300">{whois.expiry_date ? formatTimestampShort(whois.expiry_date, timeZone) : '—'}</span>
                      </div>
                      {whois.name_servers.length > 0 && (
                        <div className="sm:col-span-3">
                          <span className="text-slate-500">Name servers: </span>
                          <span className="font-mono text-slate-300">{whois.name_servers.slice(0, 4).join(', ')}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
