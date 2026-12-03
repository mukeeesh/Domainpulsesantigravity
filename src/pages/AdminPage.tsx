import { useEffect, useState } from 'react';
import { Users, Loader2, AlertCircle, ShieldCheck, ShieldX, Mail, RefreshCw, Save } from 'lucide-react';
import { fetchProfiles, setMembership, fetchEmailAlerts, updateFounderProfile, fetchFounderProfile } from '@/lib/api';
import type { Profile, MembershipStatus, EmailAlert, FounderProfile } from '@/lib/supabase';
import { useApp } from '@/lib/theme';
import { formatTimestamp, formatRelativeTime } from '@/lib/format';

export function AdminPage() {
  const [tab, setTab] = useState<'members' | 'alerts' | 'founder'>('members');
  return (
    <div className="mx-auto max-w-5xl px-4 py-10 sm:px-6">
      <h1 className="text-2xl font-bold dark:text-white text-slate-900">Admin Panel</h1>
      <div className="mt-5 flex gap-2">
        {(['members', 'alerts', 'founder'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`rounded-lg px-3 py-1.5 text-sm font-medium capitalize transition-colors ${
              tab === t
                ? 'bg-primary-600 text-white'
                : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
            }`}
          >
            {t === 'members' ? 'Memberships' : t === 'alerts' ? 'Email Alerts' : 'Founder Profile'}
          </button>
        ))}
      </div>
      <div className="mt-6">
        {tab === 'members' && <MembersTab />}
        {tab === 'alerts' && <AlertsTab />}
        {tab === 'founder' && <FounderTab />}
      </div>
    </div>
  );
}

function MembersTab() {
  const { timeZone } = useApp();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [ack, setAck] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      setProfiles(await fetchProfiles());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load members');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const changeMembership = async (p: Profile, status: MembershipStatus) => {
    setSavingId(p.id);
    setAck(null);
    setError(null);
    try {
      let until: string | null = p.paid_until;
      if (status === 'PAID' && !until) {
        const d = new Date();
        d.setFullYear(d.getFullYear() + 1);
        until = d.toISOString();
      }
      await setMembership(p.id, status, until);
      setAck(`${p.email} is now ${status}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update membership');
    } finally {
      setSavingId(null);
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  }

  return (
    <div>
      {error && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      {ack && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-accent-500/20 bg-accent-500/10 px-4 py-3 text-sm text-accent-700 dark:text-accent-300">
          <ShieldCheck className="h-4 w-4 shrink-0" /> {ack}
        </div>
      )}
      <div className="overflow-hidden rounded-2xl border dark:border-slate-800 border-slate-200">
        <table className="w-full text-sm">
          <thead className="dark:bg-slate-900 bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">
            <tr>
              <th className="px-4 py-3">Member</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Membership</th>
              <th className="px-4 py-3">Verified</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
            {profiles.map((p) => (
              <tr key={p.id} className="dark:bg-slate-900/50 bg-white">
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <Users className="h-4 w-4 text-slate-500" />
                    <div>
                      <p className="font-medium dark:text-white text-slate-900">{p.full_name || '—'}</p>
                      <p className="flex items-center gap-1 text-xs dark:text-slate-500 text-slate-400"><Mail className="h-3 w-3" />{p.email}</p>
                    </div>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${p.role === 'admin' ? 'bg-primary-500/15 text-primary-400' : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'}`}>
                    {p.role}
                  </span>
                </td>
                <td className="px-4 py-3">
                  <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${
                    p.membership_status === 'PAID' ? 'bg-accent-500/15 text-accent-500'
                    : p.membership_status === 'EXPIRED' ? 'bg-error-500/15 text-error-400'
                    : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'}`}>
                    {p.membership_status}
                  </span>
                  {p.paid_until && <p className="mt-0.5 text-xs dark:text-slate-500 text-slate-400">until {formatTimestamp(p.paid_until, timeZone)}</p>}
                </td>
                <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500">
                  {p.verified_by_admin ? <ShieldCheck className="inline h-4 w-4 text-accent-500" /> : <ShieldX className="inline h-4 w-4 text-slate-500" />}
                </td>
                <td className="px-4 py-3">
                  {savingId === p.id ? (
                    <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
                  ) : (
                    <div className="flex gap-1.5">
                      {(['FREE', 'PAID', 'EXPIRED'] as const).map((s) => (
                        <button
                          key={s}
                          onClick={() => changeMembership(p, s)}
                          disabled={p.membership_status === s}
                          className={`rounded px-2 py-1 text-xs font-semibold transition-colors ${
                            p.membership_status === s
                              ? 'cursor-default bg-slate-800 text-slate-400'
                              : 'dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 bg-slate-100 text-slate-600 hover:bg-slate-200'
                          }`}
                        >
                          {s}
                        </button>
                      ))}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function AlertsTab() {
  const { timeZone } = useApp();
  const [alerts, setAlerts] = useState<EmailAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchEmailAlerts(true)
      .then(setAlerts)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load alerts'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  if (error) return <div className="flex items-center gap-2 text-sm text-error-500"><AlertCircle className="h-4 w-4" />{error}</div>;
  if (alerts.length === 0) return <p className="text-sm dark:text-slate-400 text-slate-500">No alert emails sent yet. Emails are sent when a monitored domain changes status.</p>;

  return (
    <div className="overflow-hidden rounded-2xl border dark:border-slate-800 border-slate-200">
      <table className="w-full text-sm">
        <thead className="dark:bg-slate-900 bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">
          <tr>
            <th className="px-4 py-3">Domain</th>
            <th className="px-4 py-3">Transition</th>
            <th className="px-4 py-3">Delivery</th>
            <th className="px-4 py-3">When</th>
          </tr>
        </thead>
        <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
          {alerts.map((a) => (
            <tr key={a.id} className="dark:bg-slate-900/50 bg-white">
              <td className="px-4 py-3 font-mono text-xs dark:text-slate-200 text-slate-700">{a.domain_name ?? '—'}</td>
              <td className="px-4 py-3 text-xs dark:text-slate-300 text-slate-600">
                {(a.previous_status ?? '?').toUpperCase()} → {(a.new_status ?? '?').toUpperCase()}
              </td>
              <td className="px-4 py-3 text-xs">
                {a.sent_ok
                  ? <span className="text-accent-500">Sent</span>
                  : <span className="text-error-400" title={a.error ?? undefined}>Failed</span>}
              </td>
              <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500">{formatTimestamp(a.created_at, timeZone)} {timeZone.id}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FounderTab() {
  const { timeZone } = useApp();
  const [draft, setDraft] = useState<FounderProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [ack, setAck] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchFounderProfile()
      .then((p) => { if (active) setDraft(p); })
      .catch(() => { /* leave null, tab shows a hint */ })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  if (loading) return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  if (!draft) return <p className="text-sm dark:text-slate-400 text-slate-500">Founder profile row missing.</p>;

  const save = async () => {
    setSaving(true);
    setError(null);
    setAck(null);
    try {
      await updateFounderProfile({
        full_name: draft.full_name,
        title: draft.title,
        bio: draft.bio,
        photo_url: draft.photo_url,
        skills: draft.skills,
        focus_areas: draft.focus_areas,
        email: draft.email,
      });
      setAck('Founder profile saved — visible on the About page.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
      {ack && <div className="mb-4 flex items-center gap-2 rounded-lg border border-accent-500/20 bg-accent-500/10 px-3 py-2 text-sm text-accent-700 dark:text-accent-300"><Save className="h-4 w-4" />{ack}</div>}
      {error && <div className="mb-4 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-sm text-error-600 dark:text-error-400"><AlertCircle className="h-4 w-4" />{error}</div>}
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Full name</label>
          <input value={draft.full_name} onChange={(e) => setDraft({ ...draft, full_name: e.target.value })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Title</label>
          <input value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Bio (only real, verifiable background — never invent credentials)</label>
          <textarea value={draft.bio} onChange={(e) => setDraft({ ...draft, bio: e.target.value })} rows={6} className="w-full resize-none rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Photo URL</label>
          <input value={draft.photo_url ?? ''} onChange={(e) => setDraft({ ...draft, photo_url: e.target.value || null })} placeholder="https://..." className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Skills (comma-separated)</label>
          <input value={draft.skills.join(', ')} onChange={(e) => setDraft({ ...draft, skills: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Focus areas (comma-separated)</label>
          <input value={draft.focus_areas.join(', ')} onChange={(e) => setDraft({ ...draft, focus_areas: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Contact email</label>
          <input value={draft.email ?? ''} onChange={(e) => setDraft({ ...draft, email: e.target.value || null })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
      </div>
      <div className="mt-4 flex items-center justify-between">
        <span className="text-xs dark:text-slate-500 text-slate-400">Last saved {formatRelativeTime(draft.updated_at)} · {formatTimestamp(draft.updated_at, timeZone)}</span>
        <button onClick={save} disabled={saving} className="flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50">
          {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />} Save
        </button>
      </div>
    </div>
  );
}
