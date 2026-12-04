import type { Domain, DomainHealthStatus, DomainTransportStatus } from '@/lib/supabase';

export const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;

export function isNewlyAddedWithin24h(domain: Pick<Domain, 'created_at'>, nowMs = Date.now()): boolean {
  const createdMs = new Date(domain.created_at).getTime();
  if (Number.isNaN(createdMs)) return false;
  const ageMs = nowMs - createdMs;
  return ageMs >= 0 && ageMs < TWENTY_FOUR_HOURS_MS;
}

export function getNextNewlyAddedExpiryMs(domains: Array<Pick<Domain, 'created_at'>>, nowMs = Date.now()): number | null {
  let nextExpiry: number | null = null;
  for (const d of domains) {
    const createdMs = new Date(d.created_at).getTime();
    if (Number.isNaN(createdMs)) continue;
    const expiryMs = createdMs + TWENTY_FOUR_HOURS_MS;
    if (expiryMs > nowMs && (nextExpiry === null || expiryMs < nextExpiry)) {
      nextExpiry = expiryMs;
    }
  }
  return nextExpiry;
}

export function isTransportReachable(domain: Pick<Domain, 'last_status' | 'last_status_code' | 'transport_status'>): boolean {
  const code = domain.last_status_code;
  if (code !== null && code >= 200 && code < 500) return true;
  if (domain.transport_status?.startsWith('REACHABLE')) return true;
  return domain.last_status === 'up';
}

export function isConfirmedOffline(domain: Pick<Domain, 'last_status' | 'last_status_code' | 'transport_status'>): boolean {
  if (isTransportReachable(domain)) return false;
  return domain.last_status === 'down';
}

export interface DomainMonitorPresentation {
  transportStatus: DomainTransportStatus;
  healthStatus: DomainHealthStatus;
  label: string;
  httpLabel: string | null;
  dot: string;
  text: string;
  bg: string;
  healthPillClass: string;
  isHealthy: boolean;
  isOffline: boolean;
  diagnosticNote: string | null;
}

function healthPillClass(health: DomainHealthStatus): string {
  switch (health) {
    case 'HEALTHY':
      return 'bg-accent-500/15 text-accent-700 dark:text-accent-400 ring-accent-500/30';
    case 'RESTRICTED':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 ring-amber-500/30';
    case 'DEGRADED':
      return 'bg-warning-500/15 text-warning-700 dark:text-warning-300 ring-warning-500/30';
    case 'ERROR':
      return 'bg-error-500/15 text-error-700 dark:text-error-400 ring-error-500/30';
    default:
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30';
  }
}

export function deriveDomainMonitorPresentation(
  domain: Pick<Domain, 'enabled' | 'last_status' | 'last_status_code' | 'transport_status' | 'health_status' | 'last_error'>,
  options?: { showParked?: boolean; showForSale?: boolean },
): DomainMonitorPresentation {
  const code = domain.last_status_code;
  const httpLabel = code !== null && code !== undefined ? `HTTP ${code}` : null;

  let transportStatus: DomainTransportStatus = domain.transport_status ?? 'UNKNOWN';
  let healthStatus: DomainHealthStatus = domain.health_status ?? 'UNKNOWN';

  // Derive authoritative two-layer classification from exact HTTP code when present
  if (code !== null && code !== undefined) {
    if (code >= 200 && code <= 299) {
      transportStatus = 'REACHABLE';
      if (!domain.health_status || domain.health_status === 'UNKNOWN') healthStatus = 'HEALTHY';
    } else if (code >= 300 && code <= 399) {
      transportStatus = 'REACHABLE_REDIRECTED';
      healthStatus = 'DEGRADED';
    } else if (code === 400) {
      transportStatus = 'REACHABLE_BAD_REQUEST';
      healthStatus = 'ERROR';
    } else if (code === 401) {
      transportStatus = 'REACHABLE_AUTH_REQUIRED';
      healthStatus = 'RESTRICTED';
    } else if (code === 403) {
      transportStatus = 'REACHABLE_RESTRICTED';
      healthStatus = 'RESTRICTED';
    } else if (code === 404) {
      transportStatus = 'REACHABLE_NOT_FOUND';
      healthStatus = 'ERROR';
    } else if (code === 405) {
      transportStatus = 'REACHABLE_METHOD_NOT_ALLOWED';
      healthStatus = 'RESTRICTED';
    } else if (code === 429) {
      transportStatus = 'REACHABLE_RATE_LIMITED';
      healthStatus = 'RESTRICTED';
    } else if (code >= 400 && code <= 499) {
      transportStatus = 'REACHABLE_CLIENT_ERROR';
      healthStatus = 'ERROR';
    } else if (code >= 500 && code <= 599) {
      transportStatus = 'SERVER_ERROR';
      healthStatus = 'ERROR';
    }
  } else if (domain.last_status === 'down') {
    if (transportStatus === 'UNKNOWN') transportStatus = 'CONNECTION_FAILURE';
    healthStatus = 'ERROR';
  } else if (domain.last_status === 'up') {
    transportStatus = 'REACHABLE';
    if (healthStatus === 'UNKNOWN') healthStatus = 'HEALTHY';
  }

  if (options?.showParked || options?.showForSale) {
    return {
      transportStatus,
      healthStatus,
      label: options.showForSale && !options.showParked ? 'On Sale' : 'Parked',
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-warning-400',
      bg: 'bg-warning-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: domain.last_error ?? null,
    };
  }

  if (!domain.enabled) {
    return {
      transportStatus,
      healthStatus,
      label: 'Paused',
      httpLabel,
      dot: 'bg-slate-500',
      text: 'text-slate-400',
      bg: 'bg-slate-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: null,
    };
  }

  if (transportStatus === 'REACHABLE_RESTRICTED' || code === 403) {
    return {
      transportStatus,
      healthStatus: 'RESTRICTED',
      label: 'Reachable · Access Restricted',
      httpLabel: httpLabel ?? 'HTTP 403',
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('RESTRICTED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: 'Server responded HTTP 403 (Access Restricted). Host is reachable, but automated access is restricted.',
    };
  }

  if (transportStatus === 'REACHABLE_BAD_REQUEST' || code === 400) {
    return {
      transportStatus,
      healthStatus: 'ERROR',
      label: 'Reachable · Bad Request',
      httpLabel: httpLabel ?? 'HTTP 400',
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('ERROR'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: 'Server responded HTTP 400 (Bad Request). Transport is reachable; endpoint rejected the request.',
    };
  }

  if (
    transportStatus === 'REACHABLE_AUTH_REQUIRED' ||
    transportStatus === 'REACHABLE_RATE_LIMITED' ||
    transportStatus === 'REACHABLE_METHOD_NOT_ALLOWED'
  ) {
    const sub =
      code === 401 ? 'Auth Required' : code === 429 ? 'Rate Limited' : 'Method Not Allowed';
    return {
      transportStatus,
      healthStatus: 'RESTRICTED',
      label: `Reachable · ${sub}`,
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('RESTRICTED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Server responded HTTP ${code ?? ''} (${sub}). Transport is reachable.`,
    };
  }

  if (transportStatus === 'REACHABLE_NOT_FOUND' || transportStatus === 'REACHABLE_CLIENT_ERROR') {
    const sub = code === 404 ? 'Page Not Found' : 'Client Error';
    return {
      transportStatus,
      healthStatus: 'ERROR',
      label: `Reachable · ${sub}`,
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('ERROR'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Server responded HTTP ${code ?? ''} (${sub}). Transport is reachable.`,
    };
  }

  if (transportStatus === 'REACHABLE_REDIRECTED') {
    return {
      transportStatus,
      healthStatus,
      label: 'Reachable · Redirected',
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Endpoint returned redirect HTTP ${code ?? '3xx'}.`,
    };
  }

  if (transportStatus === 'SERVER_ERROR') {
    const confirmedDown = domain.last_status === 'down';
    return {
      transportStatus,
      healthStatus: confirmedDown ? 'ERROR' : 'DEGRADED',
      label: confirmedDown ? 'Offline · Server Error' : 'Reachable · Server Error',
      httpLabel,
      dot: confirmedDown ? 'bg-error-500' : 'bg-warning-500',
      text: confirmedDown ? 'text-error-400' : 'text-amber-400',
      bg: confirmedDown ? 'bg-error-500/10' : 'bg-amber-500/10',
      healthPillClass: healthPillClass(confirmedDown ? 'ERROR' : 'DEGRADED'),
      isHealthy: false,
      isOffline: confirmedDown,
      diagnosticNote: domain.last_error ?? `Server returned HTTP ${code ?? '5xx'}.`,
    };
  }

  if (transportStatus === 'REACHABLE') {
    const healthy = healthStatus === 'HEALTHY';
    return {
      transportStatus,
      healthStatus,
      label: healthy ? 'Operational' : 'Reachable',
      httpLabel,
      dot: healthy ? 'bg-accent-500' : 'bg-warning-500',
      text: healthy ? 'text-accent-400' : 'text-amber-400',
      bg: healthy ? 'bg-accent-500/10' : 'bg-amber-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: healthy,
      isOffline: false,
      diagnosticNote: null,
    };
  }

  if (isConfirmedOffline(domain)) {
    const failLabel =
      transportStatus === 'DNS_FAILURE' || transportStatus === 'DNS_ERROR'
        ? 'Offline · DNS Failure'
        : transportStatus === 'TIMEOUT'
        ? 'Offline · Timeout'
        : transportStatus === 'TLS_ERROR'
        ? 'Offline · TLS Error'
        : 'Offline · Connection Failure';
    return {
      transportStatus,
      healthStatus: 'ERROR',
      label: failLabel,
      httpLabel,
      dot: 'bg-error-500',
      text: 'text-error-400',
      bg: 'bg-error-500/10',
      healthPillClass: healthPillClass('ERROR'),
      isHealthy: false,
      isOffline: true,
      diagnosticNote: domain.last_error ?? 'Confirmed connection/DNS failure.',
    };
  }

  return {
    transportStatus: 'UNKNOWN',
    healthStatus: 'UNKNOWN',
    label: 'Pending',
    httpLabel,
    dot: 'bg-slate-500',
    text: 'text-slate-400',
    bg: 'bg-slate-500/10',
    healthPillClass: healthPillClass('UNKNOWN'),
    isHealthy: false,
    isOffline: false,
    diagnosticNote: null,
  };
}

export function getHttpStatusBadgeStyle(code: number | null | undefined): {
  pillClass: string;
  textClass: string;
} {
  if (code === null || code === undefined) {
    return {
      pillClass: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30',
      textClass: 'text-slate-500 dark:text-slate-400',
    };
  }
  if (code >= 200 && code < 300) {
    return {
      pillClass: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 ring-emerald-500/35',
      textClass: 'text-emerald-600 dark:text-emerald-400',
    };
  }
  if (code >= 300 && code < 400) {
    return {
      pillClass: 'bg-sky-500/15 text-sky-700 dark:text-sky-400 ring-sky-500/35',
      textClass: 'text-sky-600 dark:text-sky-400',
    };
  }
  if (code >= 400) {
    return {
      pillClass: 'bg-red-700/15 text-red-700 dark:text-red-500 ring-red-600/35',
      textClass: 'text-red-700 dark:text-red-500',
    };
  }
  return {
    pillClass: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30',
    textClass: 'text-slate-500 dark:text-slate-400',
  };
}
