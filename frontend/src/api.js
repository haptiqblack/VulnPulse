export function safeUrl(url) {
  const raw = String(url || '').trim();
  if (/^https?:\/\//i.test(raw)) {
    return raw;
  }
  return null;
}

export async function apiFetch(path, options = {}) {
  const { headers, ...restOptions } = options;
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...restOptions,
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'VulnPulse',
      ...(headers || {}),
    },
  });

  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.dispatchEvent(new Event('vp:unauthorized'));
    }
    let msg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // ignore parse errors
    }
    throw new Error(msg);
  }

  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return res.json();
  }
  return res.text();
}

export function formatDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const nowYear = new Date().getFullYear();
  return d.toLocaleString(undefined, {
    ...(d.getFullYear() !== nowYear ? { year: 'numeric' } : {}),
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return 'just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatFutureRelativeTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const diffSec = Math.floor((d.getTime() - Date.now()) / 1000);
  if (diffSec <= 60) return 'due soon';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `in ${diffMin}m`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `in ${diffHr}h`;
  const diffDay = Math.floor(diffHr / 24);
  return `in ${diffDay}d`;
}

export function severityClasses(severity, isKev = false) {
  if (isKev) {
    return 'bg-red-500/12 text-red-700 dark:bg-red-500/20 dark:text-red-300 border border-red-500/25';
  }
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
      return 'bg-red-500/12 text-red-700 dark:bg-red-500/20 dark:text-red-300 border border-red-500/20';
    case 'HIGH':
      return 'bg-orange-500/12 text-orange-700 dark:bg-orange-500/20 dark:text-orange-300 border border-orange-500/20';
    case 'MEDIUM':
      return 'bg-amber-500/12 text-amber-700 dark:bg-amber-500/20 dark:text-amber-300 border border-amber-500/20';
    case 'LOW':
      return 'bg-blue-500/12 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300 border border-blue-500/20';
    default:
      return 'bg-black/[0.06] text-black/60 dark:bg-white/[0.08] dark:text-white/60 border border-transparent';
  }
}
