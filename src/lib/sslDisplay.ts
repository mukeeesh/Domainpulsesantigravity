import type { Domain, DomainIntel } from '@/lib/supabase';
import { formatTimestampShort } from '@/lib/format';
import type { TimeZoneOption } from '@/lib/theme';

export type SslDisplayKind =
  | 'active'
  | 'expiring_soon'
  | 'expired'
  | 'no_ssl'
  | 'failed'
  | 'pending';

export interface SslDisplayState {
  kind: SslDisplayKind;
  badge: string;
  subtext: string;
  daysLeft: number | null;
  expiryFormatted: string | null;
  errorDetail: string | null;
}

export function deriveSslDisplayState(
  domain: Domain,
  intel: DomainIntel | null | undefined,
  opts: {
    loading?: boolean;
    error?: string | null;
    timeZone?: TimeZoneOption;
  } = {},
): SslDisplayState {
  if (opts.loading) {
    return {
      kind: 'pending',
      badge: 'SSL Data Pending',
      subtext: 'Verifying certificate...',
      daysLeft: null,
      expiryFormatted: null,
      errorDetail: null,
    };
  }

  const sslInfo = intel?.ssl_info;
  const expiryIso = sslInfo?.valid_to ?? domain.ssl_expires_at ?? null;

  // Compute remaining days when we have a confirmed expiry date or days_left
  let daysLeft: number | null = typeof sslInfo?.days_left === 'number' ? sslInfo.days_left : null;
  if (daysLeft === null && expiryIso) {
    const expMs = new Date(expiryIso).getTime();
    if (!Number.isNaN(expMs)) {
      daysLeft = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
    }
  }

  const expiryFormatted =
    expiryIso && opts.timeZone
      ? formatTimestampShort(expiryIso, opts.timeZone)
      : expiryIso
      ? new Date(expiryIso).toLocaleDateString()
      : null;

  // Inspection failed externally
  if (opts.error) {
    return {
      kind: 'failed',
      badge: 'SSL Check Failed',
      subtext: 'Retry check',
      daysLeft: null,
      expiryFormatted: null,
      errorDetail: opts.error,
    };
  }

  if (sslInfo && sslInfo.found) {
    if (sslInfo.expired || sslInfo.status === 'EXPIRED' || (daysLeft !== null && daysLeft < 0)) {
      return {
        kind: 'expired',
        badge: 'SSL Expired',
        subtext: expiryFormatted ?? 'Expired',
        daysLeft,
        expiryFormatted,
        errorDetail: sslInfo.error,
      };
    }
    if (daysLeft !== null && daysLeft < 14) {
      return {
        kind: 'expiring_soon',
        badge: 'SSL Expiring Soon',
        subtext: `${daysLeft}d left`,
        daysLeft,
        expiryFormatted,
        errorDetail: sslInfo.error,
      };
    }
    return {
      kind: 'active',
      badge: 'SSL Active',
      subtext: daysLeft !== null ? `${daysLeft}d left` : 'Valid',
      daysLeft,
      expiryFormatted,
      errorDetail: sslInfo.error,
    };
  }

  // Fallback to domain column if intel hasn't loaded yet but domain has ssl_expires_at
  if (!sslInfo && expiryIso && daysLeft !== null) {
    if (daysLeft < 0) {
      return {
        kind: 'expired',
        badge: 'SSL Expired',
        subtext: expiryFormatted ?? 'Expired',
        daysLeft,
        expiryFormatted,
        errorDetail: null,
      };
    }
    if (daysLeft < 14) {
      return {
        kind: 'expiring_soon',
        badge: 'SSL Expiring Soon',
        subtext: `${daysLeft}d left`,
        daysLeft,
        expiryFormatted,
        errorDetail: null,
      };
    }
    return {
      kind: 'active',
      badge: 'SSL Active',
      subtext: `${daysLeft}d left`,
      daysLeft,
      expiryFormatted,
      errorDetail: null,
    };
  }

  // Check whether an actual SSL inspection ran and returned an inspection failure vs confirmed absence
  if (sslInfo && !sslInfo.found) {
    const errText = sslInfo.error ?? '';
    const isConfirmedAbsent =
      !errText ||
      /no ssl\/tls certificate records found|no certificate/i.test(errText);

    if (isConfirmedAbsent && sslInfo.status === 'UNAVAILABLE') {
      return {
        kind: 'no_ssl',
        badge: 'No SSL Issued',
        subtext: 'No SSL certificate detected.',
        daysLeft: null,
        expiryFormatted: null,
        errorDetail: null,
      };
    }

    return {
      kind: 'failed',
      badge: 'SSL Check Failed',
      subtext: 'Inspection failed',
      daysLeft: null,
      expiryFormatted: null,
      errorDetail: errText || 'SSL inspection could not verify certificate.',
    };
  }

  return {
    kind: 'pending',
    badge: 'SSL Data Pending',
    subtext: 'Awaiting check',
    daysLeft: null,
    expiryFormatted: null,
    errorDetail: null,
  };
}
