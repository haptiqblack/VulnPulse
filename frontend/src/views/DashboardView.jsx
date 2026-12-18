import { useEffect, useState } from 'preact/hooks';
import {
  apiFetch,
  formatDate,
  formatFutureRelativeTime,
  formatRelativeTime,
  severityClasses,
} from '../api';
import { RefreshIcon } from '../components/Icons';

function formatIntervalLabel(minutes) {
  const m = Number(minutes) || 0;
  if (m >= 1440 && m % 1440 === 0) return `Every ${m / 1440}d`;
  if (m >= 60 && m % 60 === 0) return `Every ${m / 60}h`;
  return `Every ${m}m`;
}

export function DashboardView({
  stats,
  authStatus = null,
  onSeedKev,
  seeding,
  onSelectCve,
  onNavigate,
  onToast,
  onRefreshStats,
  refreshKey = 0,
}) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = role === 'admin';
  const canEdit = role === 'admin' || role === 'analyst';
  const [recentMatches, setRecentMatches] = useState([]);
  const [recentKevs, setRecentKevs] = useState([]);
  const [trends, setTrends] = useState(null);
  const [trendDataset, setTrendDataset] = useState('kevs'); // kevs | cves
  const [trendGranularity, setTrendGranularity] = useState('monthly'); // monthly | yearly
  const [trendStyle, setTrendStyle] = useState('area'); // area | bars
  const [hoveredSev, setHoveredSev] = useState(null);
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const [, setNowTick] = useState(0);
  const [syncingSourceId, setSyncingSourceId] = useState('');
  const [selectedSourceId, setSelectedSourceId] = useState('');

  useEffect(() => {
    const timer = setInterval(() => setNowTick((t) => t + 1), 30000);
    return () => clearInterval(timer);
  }, []);

  async function handleSyncSource(e, source) {
    e.stopPropagation();
    if (!source?.id || syncingSourceId) return;
    setSyncingSourceId(source.id);
    try {
      const res = await apiFetch(`/api/scheduler/trigger/${source.id}`, { method: 'POST' });
      const jobRes = res?.result || {};
      if (jobRes.status === 'error') {
        onToast?.(jobRes.error || `${source.label} sync failed.`, 'error');
      } else if (jobRes.status === 'skipped' || jobRes.status === 'disabled') {
        onToast?.(`${source.label}: ${jobRes.reason || 'sync skipped — check configuration.'}`, 'error');
      } else {
        onToast?.(`${source.label} sync completed.`);
      }
      await onRefreshStats?.();
    } catch (err) {
      onToast?.(err.message || `${source.label} sync failed.`, 'error');
    } finally {
      setSyncingSourceId('');
    }
  }

  useEffect(() => {
    apiFetch('/api/vulnerabilities?status=open&limit=6&sort=recent')
      .then((res) => setRecentMatches(res.items || []))
      .catch(() => {});
    apiFetch('/api/vulnerabilities?kev_only=true&limit=6&sort=recent')
      .then((res) => setRecentKevs(res.items || []))
      .catch(() => {});
    apiFetch('/api/analytics/trends')
      .then((res) => setTrends(res))
      .catch(() => {});
  }, [
    stats?.total_vulnerabilities,
    stats?.matched_vulnerabilities,
    stats?.total_kevs,
    stats?.open_tracked,
    stats?.open_matched_vulnerabilities,
    stats?.open_kevs,
    refreshKey,
  ]);

  const sev = stats?.severity_breakdown || {};
  const totalRawSev = Object.values(sev).reduce((a, b) => a + b, 0);
  const totalSev = Math.max(1, totalRawSev);
  const sevOrder = [
    { key: 'CRITICAL', color: 'bg-red-500', hex: '#EF4444' },
    { key: 'HIGH', color: 'bg-orange-500', hex: '#F97316' },
    { key: 'MEDIUM', color: 'bg-amber-400', hex: '#F59E0B' },
    { key: 'LOW', color: 'bg-blue-500', hex: '#3B82F6' },
    { key: 'UNKNOWN', color: 'bg-neutral-400', hex: '#9CA3AF' },
  ];

  return (
    <div class="space-y-6">
      {stats && !stats.kev_seeded && isAdmin && (
        <div class="vp-card p-5 bg-amber-500/[0.06] border-amber-500/25 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div class="text-sm font-semibold">First-Run Seed Mode Recommended</div>
            <p class="text-xs text-black/65 dark:text-white/65 mt-1 max-w-2xl">
              Import the existing CISA KEV catalog silently before enabling alert channels so your team is only notified about newly discovered or newly exploited CVEs.
            </p>
          </div>
          <button type="button" onClick={onSeedKev} disabled={seeding} class="vp-btn-primary shrink-0">
            {seeding ? 'Seeding KEVs...' : 'Seed Existing KEVs'}
          </button>
        </div>
      )}

      {(stats?.failed_alerts_24h ?? 0) > 0 && (
        <div class="vp-card p-4 bg-red-500/[0.07] border-red-500/25 flex flex-wrap items-center justify-between gap-3">
          <div class="text-xs font-medium text-red-700 dark:text-red-300">
            <span class="font-mono font-semibold">{stats.failed_alerts_24h}</span> notification delivery failure
            {stats.failed_alerts_24h === 1 ? '' : 's'} in the last 24h.
          </div>
          <button
            type="button"
            onClick={() =>
              onNavigate('settings', {
                settingsTab: 'notifications',
                channelsTab: 'history',
                channelsStatus: 'failed',
              })
            }
            class="vp-btn-secondary py-1.5 px-3 text-xs text-red-700 dark:text-red-300 border-red-500/30"
          >
            Review &amp; Retry
          </button>
        </div>
      )}

      <div class="vp-card grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-black/[0.07] dark:divide-white/[0.08] overflow-hidden">
        <button
          type="button"
          onClick={() => onNavigate('vulnerabilities', { reset: true, segment: 'open', kevOnly: true, sort: 'kev_due' })}
          class="p-4 sm:p-5 text-left hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition"
        >
          <div class="text-[10px] font-semibold uppercase tracking-wider text-black/45 dark:text-white/45">
            Open Watchlist KEVs
          </div>
          <div
            class={`font-mono text-2xl font-semibold tracking-tight tabular-nums mt-1 ${
              stats?.open_kevs > 0 ? 'text-red-600 dark:text-red-400' : ''
            }`}
          >
            {stats?.open_kevs ?? '—'}
          </div>
          <div class="text-[11px] text-black/45 dark:text-white/45 mt-1 font-mono">
            {stats?.total_kevs ?? 0} in catalog · {stats?.total_vulnerabilities ?? 0} CVEs
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('vulnerabilities', { reset: true, segment: 'open' })}
          class="p-4 sm:p-5 text-left hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition"
        >
          <div class="text-[10px] font-semibold uppercase tracking-wider text-black/45 dark:text-white/45">
            Open Triage Queue
          </div>
          <div class="font-mono text-2xl font-semibold tracking-tight tabular-nums mt-1">
            {stats?.open_tracked ?? stats?.open_matched_vulnerabilities ?? '—'}
          </div>
          <div class="text-[11px] text-black/45 dark:text-white/45 mt-1 font-mono">
            {stats?.matched_vulnerabilities ?? 0} watchlist matched
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('watchlist')}
          class="p-4 sm:p-5 text-left hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition"
        >
          <div class="text-[10px] font-semibold uppercase tracking-wider text-black/45 dark:text-white/45">
            Watchlist Rules
          </div>
          <div class="font-mono text-2xl font-semibold tracking-tight tabular-nums mt-1">
            {stats?.active_rules ?? '—'}
          </div>
          <div class="text-[11px] text-black/45 dark:text-white/45 mt-1 font-mono">
            {stats?.enabled_feeds ?? 0} active feeds
          </div>
        </button>

        <button
          type="button"
          onClick={() =>
            (stats?.failed_alerts_24h ?? 0) > 0
              ? onNavigate('settings', { settingsTab: 'notifications', channelsTab: 'history', channelsStatus: 'failed' })
              : onNavigate('settings', { settingsTab: 'notifications' })
          }
          class="p-4 sm:p-5 text-left hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition"
        >
          <div class="text-[10px] font-semibold uppercase tracking-wider text-black/45 dark:text-white/45">
            Alerts Sent (24h)
          </div>
          <div class="font-mono text-2xl font-semibold tracking-tight tabular-nums mt-1">
            {stats?.alerts_sent_24h ?? '—'}
          </div>
          <div class="text-[11px] text-black/45 dark:text-white/45 mt-1 font-mono">
            {stats?.enabled_channels ?? 0} channels · {stats?.alerts_sent_total ?? 0} total
            {(stats?.failed_alerts_24h ?? 0) > 0 && (
              <span class="text-red-600 dark:text-red-400"> · {stats.failed_alerts_24h} failed</span>
            )}
          </div>
        </button>
      </div>

      {Array.isArray(stats?.sync_sources) && stats.sync_sources.length > 0 && (() => {
        const sources = stats.sync_sources;
        const activeSources = sources.filter((s) => s.enabled);
        const syncingCount = sources.filter((s) => s.running || syncingSourceId === s.id).length;
        const errorCount = sources.filter((s) => s.freshness === 'error').length;
        const staleCount = sources.filter((s) => s.freshness === 'stale').length;
        const pendingCount = activeSources.filter((s) => s.freshness === 'pending').length;

        let latestIso = '';
        let latestMs = 0;
        for (const s of activeSources) {
          if (!s.last_sync_at) continue;
          const ms = Date.parse(s.last_sync_at);
          if (!Number.isNaN(ms) && ms > latestMs) {
            latestMs = ms;
            latestIso = s.last_sync_at;
          }
        }

        let summaryBadge = {
          text: 'All active sources current',
          cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
        };
        if (errorCount > 0) {
          summaryBadge = {
            text: `${errorCount} error${errorCount > 1 ? 's' : ''}`,
            cls: 'bg-red-500/15 text-red-700 dark:text-red-300',
          };
        } else if (syncingCount > 0) {
          summaryBadge = {
            text: `${syncingCount} syncing`,
            cls: 'bg-blue-500/15 text-blue-700 dark:text-blue-300',
          };
        } else if (staleCount > 0) {
          summaryBadge = {
            text: `${staleCount} overdue`,
            cls: 'bg-amber-500/15 text-amber-800 dark:text-amber-300',
          };
        } else if (pendingCount > 0) {
          summaryBadge = {
            text: `${pendingCount} awaiting first sync`,
            cls: 'bg-black/[0.06] dark:bg-white/[0.09] text-black/65 dark:text-white/70',
          };
        }

        const selectedSource = sources.find((s) => s.id === selectedSourceId) || null;

        return (
          <div class="vp-card overflow-hidden">
            <div class="px-4 py-2 border-b border-black/[0.06] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2.5">
                <span class="text-[10px] font-semibold uppercase tracking-wider text-black/50 dark:text-white/50">
                  Data Freshness
                </span>
                <span class={`vp-badge ${summaryBadge.cls}`}>{summaryBadge.text}</span>
              </div>
              <div class="flex items-center gap-3 text-[11px] font-mono text-black/50 dark:text-white/50">
                {latestIso ? (
                  <span>Latest activity {formatRelativeTime(latestIso)}</span>
                ) : (
                  <span>Waiting for initial sync</span>
                )}
              </div>
            </div>

            <div class="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 divide-y sm:divide-y-0 lg:divide-x divide-black/[0.06] dark:divide-white/[0.08]">
              {sources.map((src) => {
                const isBusy = Boolean(src.running || syncingSourceId === src.id);
                const effState = isBusy ? 'syncing' : src.freshness;
                const dotClass =
                  effState === 'syncing'
                    ? 'bg-blue-500 animate-pulse'
                    : effState === 'fresh'
                    ? 'bg-emerald-500'
                    : effState === 'stale'
                    ? 'bg-amber-500'
                    : effState === 'error'
                    ? 'bg-red-500'
                    : 'bg-black/25 dark:bg-white/25';

                const primaryAge = isBusy
                  ? 'Syncing...'
                  : !src.enabled
                  ? 'Off'
                  : src.last_sync_at
                  ? formatRelativeTime(src.last_sync_at)
                  : 'Pending';

                const nextRel = src.enabled && src.next_run_at ? formatFutureRelativeTime(src.next_run_at) : '';
                const isSelected = selectedSourceId === src.id;
                const titleHint = [
                  `${src.label}: ${src.last_sync_at ? formatDate(src.last_sync_at) : 'Not synced yet'}`,
                  src.next_run_at ? `Next: ${formatDate(src.next_run_at)}` : '',
                  src.last_error ? `Error: ${src.last_error}` : '',
                ]
                  .filter(Boolean)
                  .join(' | ');

                return (
                  <div
                    key={src.id}
                    role="button"
                    tabIndex={0}
                    title={titleHint}
                    onClick={() => setSelectedSourceId((prev) => (prev === src.id ? '' : src.id))}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedSourceId((prev) => (prev === src.id ? '' : src.id));
                      }
                    }}
                    class={`px-3.5 py-3 transition cursor-pointer select-none ${
                      isSelected
                        ? 'bg-black/[0.04] dark:bg-white/[0.06]'
                        : 'hover:bg-black/[0.02] dark:hover:bg-white/[0.03]'
                    } ${!src.enabled ? 'opacity-70' : ''}`}
                  >
                    <div class="flex items-center justify-between gap-1.5">
                      <span class="flex items-center gap-1.5 min-w-0">
                        <span class={`w-2 h-2 rounded-full shrink-0 ${dotClass}`} />
                        <span class="text-[11px] font-medium truncate">{src.label}</span>
                      </span>
                      {src.enabled && canEdit && (isAdmin || (src.id !== 'cw_company_sync' && src.id !== 'ninjaone_sync')) && (
                        <button
                          type="button"
                          disabled={Boolean(syncingSourceId) || src.running}
                          aria-label={`Sync ${src.label}`}
                          title={`Sync ${src.label} now`}
                          onClick={(e) => handleSyncSource(e, src)}
                          class="p-1 -mr-1 rounded-md text-black/40 dark:text-white/40 hover:text-[#0071E3] dark:hover:text-[#60A5FA] hover:bg-black/[0.05] dark:hover:bg-white/[0.08] disabled:opacity-40 transition shrink-0"
                        >
                          <RefreshIcon className={`w-3 h-3 ${isBusy ? 'animate-spin text-blue-500' : ''}`} />
                        </button>
                      )}
                    </div>

                    <div
                      class={`font-mono text-sm font-semibold tabular-nums mt-1 ${
                        effState === 'error'
                          ? 'text-red-600 dark:text-red-400'
                          : effState === 'stale'
                          ? 'text-amber-700 dark:text-amber-300'
                          : !src.enabled
                          ? 'text-black/45 dark:text-white/45'
                          : ''
                      }`}
                    >
                      {primaryAge}
                    </div>

                    <div class="text-[10px] font-mono text-black/50 dark:text-white/50 truncate mt-0.5">
                      {effState === 'error' ? (
                        <span class="text-red-600 dark:text-red-400">Error &mdash; inspect</span>
                      ) : (
                        <>
                          {src.detail}
                          {nextRel ? ` · ${nextRel}` : ''}
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {selectedSource && (
              <div class="px-4 py-2.5 border-t border-black/[0.06] dark:border-white/[0.08] bg-black/[0.02] dark:bg-white/[0.03] flex flex-wrap items-center justify-between gap-3 text-xs">
                <div class="space-y-0.5 min-w-0">
                  <div class="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span class="font-sans font-semibold text-xs">{selectedSource.label}</span>
                    <span class="text-black/55 dark:text-white/55">
                      Last synced: <strong>{selectedSource.last_sync_at ? formatDate(selectedSource.last_sync_at) : 'Never'}</strong>
                    </span>
                    {selectedSource.enabled && selectedSource.next_run_at && (
                      <span class="text-black/55 dark:text-white/55">
                        · Next run: <strong>{formatDate(selectedSource.next_run_at)}</strong>
                      </span>
                    )}
                    <span class="text-black/45 dark:text-white/45">
                      · {formatIntervalLabel(selectedSource.interval_minutes)}
                    </span>
                  </div>
                  {selectedSource.last_error && (
                    <div class="text-[11px] text-red-600 dark:text-red-400 break-words">
                      Last error: {selectedSource.last_error}
                    </div>
                  )}
                </div>

                <div class="flex items-center gap-2 shrink-0">
                  {selectedSource.target_tab && (isAdmin || selectedSource.target_tab !== 'integrations') && (
                    <button
                      type="button"
                      onClick={() =>
                        selectedSource.target_tab === 'integrations'
                          ? onNavigate('settings', { settingsTab: 'integrations' })
                          : onNavigate(selectedSource.target_tab)
                      }
                      class="vp-btn-secondary py-1 px-2.5 text-[11px]"
                    >
                      Open {selectedSource.target_tab === 'integrations' ? 'Integrations' : selectedSource.target_tab === 'feeds' ? 'Feeds' : 'Vulnerabilities'} &rarr;
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setSelectedSourceId('')}
                    class="text-[11px] text-black/45 dark:text-white/45 hover:text-black dark:hover:text-white px-1.5 py-0.5"
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            )}
          </div>
        );
      })()}

      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {(() => {
          const radius = 56;
          const circumference = 2 * Math.PI * radius;
          let accOffset = 0;
          const activeSev = hoveredSev ? sevOrder.find((s) => s.key === hoveredSev) : null;
          const activeCount = activeSev ? (sev[activeSev.key] || 0) : totalRawSev;
          const activePct = totalSev ? Math.round((activeCount / totalSev) * 100) : 0;

          return (
            <div class="vp-card p-5 lg:col-span-5 flex flex-col justify-between gap-4">
              <div class="flex items-center justify-between">
                <div>
                  <h2 class="text-sm font-semibold">Severity Distribution</h2>
                  <p class="text-[11px] text-black/50 dark:text-white/50">Click a slice to filter CVEs</p>
                </div>
                <span class="text-xs font-mono text-black/50 dark:text-white/50">{totalRawSev} total</span>
              </div>

              <div class="flex flex-col sm:flex-row items-center gap-5 my-auto">
                <div class="relative w-36 h-36 shrink-0">
                  <svg viewBox="0 0 160 160" class="w-full h-full -rotate-90">
                    <circle
                      cx="80"
                      cy="80"
                      r={radius}
                      fill="none"
                      stroke="currentColor"
                      class="text-black/[0.06] dark:text-white/[0.08]"
                      stroke-width="18"
                    />
                    {totalRawSev > 0 &&
                      sevOrder.map((item) => {
                        const count = sev[item.key] || 0;
                        if (!count) return null;
                        const segLen = (count / totalSev) * circumference;
                        const gap = totalRawSev > count ? 2 : 0;
                        const dash = Math.max(0.5, segLen - gap);
                        const dashOffset = -accOffset;
                        accOffset += segLen;
                        const isHovered = hoveredSev === item.key;
                        return (
                          <circle
                            key={item.key}
                            cx="80"
                            cy="80"
                            r={radius}
                            fill="none"
                            stroke={item.hex}
                            stroke-width={isHovered ? 22 : 18}
                            stroke-dasharray={`${dash} ${circumference}`}
                            stroke-dashoffset={dashOffset}
                            stroke-linecap="butt"
                            class={`cursor-pointer transition-all duration-200 ${
                              hoveredSev && !isHovered ? 'opacity-40' : 'opacity-100'
                            }`}
                            onMouseEnter={() => setHoveredSev(item.key)}
                            onMouseLeave={() => setHoveredSev(null)}
                            onClick={() => onNavigate('vulnerabilities', { reset: true, severity: item.key, segment: 'all' })}
                          />
                        );
                      })}
                  </svg>
                  <div class="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                    <span class="text-xl font-semibold tracking-tight leading-none">{activeCount}</span>
                    <span class="text-[10px] font-medium uppercase tracking-wider text-black/50 dark:text-white/50 mt-1">
                      {activeSev ? `${activeSev.key} (${activePct}%)` : 'CVEs'}
                    </span>
                  </div>
                </div>

                <div class="flex-1 w-full space-y-1.5">
                  {sevOrder.map((item) => {
                    const count = sev[item.key] || 0;
                    const pct = totalRawSev ? Math.round((count / totalSev) * 100) : 0;
                    return (
                      <button
                        key={item.key}
                        type="button"
                        onMouseEnter={() => setHoveredSev(item.key)}
                        onMouseLeave={() => setHoveredSev(null)}
                        onClick={() => onNavigate('vulnerabilities', { reset: true, severity: item.key, segment: 'all' })}
                        class={`w-full flex items-center justify-between gap-2 px-2 py-1 rounded-lg text-xs transition ${
                          hoveredSev === item.key
                            ? 'bg-black/[0.05] dark:bg-white/[0.08]'
                            : 'hover:bg-black/[0.03] dark:hover:bg-white/[0.04]'
                        }`}
                      >
                        <span class="flex items-center gap-2">
                          <span class={`w-2.5 h-2.5 rounded-full ${item.color}`} />
                          <span class="font-medium">{item.key}</span>
                        </span>
                        <span class="font-mono text-[11px] text-black/65 dark:text-white/70">
                          {count} <span class="text-black/40 dark:text-white/40">({pct}%)</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          );
        })()}

        {(() => {
          const key = `${trendDataset}_${trendGranularity}`;
          const series = trends ? (trends[key] || []) : [];
          const maxCount = Math.max(1, ...series.map((d) => d.count));
          const sumPeriod = series.reduce((acc, d) => acc + d.count, 0);
          const avgPeriod = series.length ? (sumPeriod / series.length).toFixed(1) : '0';
          const peakPt = series.reduce((best, cur) => (cur.count > best.count ? cur : best), { label: '—', count: 0 });
          const activeIdx = hoveredIdx !== null && series[hoveredIdx] ? hoveredIdx : null;
          const activePt = activeIdx !== null ? series[activeIdx] : null;
          const prevPt = activeIdx !== null && activeIdx > 0 ? series[activeIdx - 1] : null;
          const deltaPct =
            activePt && prevPt && prevPt.count > 0
              ? Math.round(((activePt.count - prevPt.count) / prevPt.count) * 100)
              : null;

          const accentHex = trendDataset === 'kevs' ? '#0071E3' : '#6366F1';
          const w = 640;
          const h = 175;
          const padL = 32;
          const padR = 14;
          const padT = 14;
          const padB = 26;
          const plotW = w - padL - padR;
          const plotH = h - padT - padB;
          const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW;
          const pts = series.map((pt, i) => ({
            ...pt,
            i,
            x: series.length === 1 ? padL + plotW / 2 : padL + i * stepX,
            y: padT + plotH - (pt.count / maxCount) * plotH,
          }));

          // Smooth Catmull-Rom-like quadratic path through points
          let linePath = '';
          let areaPath = '';
          if (pts.length === 1) {
            linePath = `M ${pts[0].x - 20} ${pts[0].y} L ${pts[0].x + 20} ${pts[0].y}`;
            areaPath = `M ${pts[0].x - 20} ${padT + plotH} L ${pts[0].x - 20} ${pts[0].y} L ${pts[0].x + 20} ${pts[0].y} L ${pts[0].x + 20} ${padT + plotH} Z`;
          } else if (pts.length > 1) {
            linePath = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
            for (let i = 0; i < pts.length - 1; i += 1) {
              const p0 = pts[i];
              const p1 = pts[i + 1];
              const midX = ((p0.x + p1.x) / 2).toFixed(1);
              linePath += ` C ${midX} ${p0.y.toFixed(1)}, ${midX} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
            }
            areaPath = `${linePath} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
          }

          return (
            <div class="vp-card p-5 lg:col-span-7 flex flex-col justify-between gap-4">
              <div class="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h2 class="text-sm font-semibold">Vulnerability Volume Trends</h2>
                  <p class="text-[11px] text-black/50 dark:text-white/50">
                    {activePt ? (
                      <span>
                        <strong class="text-black/80 dark:text-white/90">{activePt.label}:</strong>{' '}
                        <span class="font-mono font-semibold">{activePt.count}</span>{' '}
                        {trendDataset === 'kevs' ? 'KEVs' : 'CVEs'}
                        {deltaPct !== null && (
                          <span class={`ml-1.5 font-mono ${deltaPct >= 0 ? 'text-orange-600 dark:text-orange-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                            ({deltaPct >= 0 ? `+${deltaPct}%` : `${deltaPct}%`} vs prior)
                          </span>
                        )}
                      </span>
                    ) : (
                      <span>
                        Total: <strong>{sumPeriod}</strong> • Peak: <strong>{peakPt.label} ({peakPt.count})</strong> • Avg: <strong>{avgPeriod}</strong>
                        {trends?.trending_cves_count > 0 && ` • ${trends.trending_cves_count} blog-trending`}
                      </span>
                    )}
                  </p>
                </div>

                <div class="flex flex-wrap items-center gap-1.5">
                  <div class="inline-flex p-0.5 rounded-xl bg-black/[0.04] dark:bg-white/[0.06] text-[11px]">
                    {[
                      { id: 'kevs', label: 'KEVs' },
                      { id: 'cves', label: 'All CVEs' },
                    ].map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => {
                          setTrendDataset(opt.id);
                          setHoveredIdx(null);
                        }}
                        class={`px-2 py-1 rounded-lg font-medium transition ${
                          trendDataset === opt.id ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  <div class="inline-flex p-0.5 rounded-xl bg-black/[0.04] dark:bg-white/[0.06] text-[11px]">
                    {[
                      { id: 'monthly', label: '12M' },
                      { id: 'yearly', label: 'Yearly' },
                    ].map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => {
                          setTrendGranularity(opt.id);
                          setHoveredIdx(null);
                        }}
                        class={`px-2 py-1 rounded-lg font-medium transition ${
                          trendGranularity === opt.id ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  <div class="inline-flex p-0.5 rounded-xl bg-black/[0.04] dark:bg-white/[0.06] text-[11px]">
                    {[
                      { id: 'area', label: 'Area' },
                      { id: 'bars', label: 'Bars' },
                    ].map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setTrendStyle(opt.id)}
                        class={`px-2 py-1 rounded-lg font-medium transition ${
                          trendStyle === opt.id ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {!trends ? (
                <div class="h-44 flex items-center justify-center">
                  <div class="vp-skeleton w-full h-36" />
                </div>
              ) : series.length === 0 ? (
                <div class="h-44 flex items-center justify-center text-xs text-black/45 dark:text-white/45">
                  No historical date entries indexed yet. Seed CISA KEVs or poll feeds to populate trends.
                </div>
              ) : (
                <div class="w-full" onMouseLeave={() => setHoveredIdx(null)}>
                  <svg viewBox={`0 0 ${w} ${h}`} class="w-full h-44 overflow-visible">
                    <defs>
                      <linearGradient id={`vp-grad-${trendDataset}`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color={accentHex} stop-opacity="0.32" />
                        <stop offset="100%" stop-color={accentHex} stop-opacity="0.01" />
                      </linearGradient>
                    </defs>

                    {[0, 0.5, 1].map((frac) => {
                      const gy = padT + plotH * (1 - frac);
                      const val = Math.round(maxCount * frac);
                      return (
                        <g key={frac}>
                          <line
                            x1={padL}
                            y1={gy}
                            x2={w - padR}
                            y2={gy}
                            stroke="currentColor"
                            class="text-black/[0.08] dark:text-white/[0.09]"
                            stroke-dasharray={frac === 0 ? undefined : '3 3'}
                          />
                          <text
                            x={padL - 6}
                            y={gy + 3}
                            text-anchor="end"
                            class="fill-black/40 dark:fill-white/40 text-[9px] font-mono"
                          >
                            {val}
                          </text>
                        </g>
                      );
                    })}

                    {trendStyle === 'area' ? (
                      <>
                        <path d={areaPath} fill={`url(#vp-grad-${trendDataset})`} />
                        <path
                          d={linePath}
                          fill="none"
                          stroke={accentHex}
                          stroke-width="2.5"
                          stroke-linecap="round"
                        />
                        {activeIdx !== null && pts[activeIdx] && (
                          <line
                            x1={pts[activeIdx].x}
                            y1={padT}
                            x2={pts[activeIdx].x}
                            y2={padT + plotH}
                            stroke={accentHex}
                            stroke-opacity="0.35"
                            stroke-dasharray="3 3"
                          />
                        )}
                        {pts.map((pt) => {
                          const isAct = activeIdx === pt.i;
                          return (
                            <circle
                              key={pt.period}
                              cx={pt.x}
                              cy={pt.y}
                              r={isAct ? 5 : pt.count > 0 ? 3 : 2}
                              fill={isAct ? '#FFFFFF' : accentHex}
                              stroke={accentHex}
                              stroke-width={isAct ? 2.5 : 0}
                              class="transition-all duration-150"
                            />
                          );
                        })}
                      </>
                    ) : (
                      pts.map((pt) => {
                        const barW = Math.max(10, Math.min(28, (plotW / Math.max(1, pts.length)) * 0.58));
                        const barH = pt.count > 0 ? Math.max(4, padT + plotH - pt.y) : 2;
                        const isAct = activeIdx === pt.i;
                        return (
                          <rect
                            key={pt.period}
                            x={pt.x - barW / 2}
                            y={padT + plotH - barH}
                            width={barW}
                            height={barH}
                            rx="4"
                            fill={pt.count === 0 ? 'currentColor' : accentHex}
                            class={`transition-opacity duration-150 ${
                              pt.count === 0
                                ? 'text-black/[0.08] dark:text-white/[0.1]'
                                : activeIdx !== null && !isAct
                                ? 'opacity-55'
                                : 'opacity-100'
                            }`}
                          />
                        );
                      })
                    )}

                    {/* X-axis labels & invisible wide hit targets */}
                    {pts.map((pt) => {
                      const hitW = series.length > 1 ? plotW / series.length : plotW;
                      const showLabel = series.length <= 12 || pt.i % 2 === 0 || pt.i === series.length - 1;
                      return (
                        <g key={`hit-${pt.period}`}>
                          {showLabel && (
                            <text
                              x={pt.x}
                              y={h - 6}
                              text-anchor="middle"
                              class={`text-[9px] font-medium ${
                                activeIdx === pt.i
                                  ? 'fill-[#0071E3] dark:fill-[#4DA3FF]'
                                  : 'fill-black/45 dark:fill-white/45'
                              }`}
                            >
                              {pt.label}
                            </text>
                          )}
                          <rect
                            x={pt.x - hitW / 2}
                            y={padT}
                            width={Math.max(12, hitW)}
                            height={plotH + padB}
                            fill="transparent"
                            class="cursor-pointer"
                            onMouseEnter={() => setHoveredIdx(pt.i)}
                          />
                        </g>
                      );
                    })}
                  </svg>
                </div>
              )}
            </div>
          );
        })()}
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div class="vp-card p-5">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-semibold">Open Triage Queue</h2>
            <button type="button" onClick={() => onNavigate('vulnerabilities', { reset: true, segment: 'open' })} class="text-xs text-[#0071E3] hover:underline">
              View queue
            </button>
          </div>
          {recentMatches.length === 0 ? (
            <div class="py-8 text-center text-xs text-black/50 dark:text-white/50">
              Queue clear &mdash; no open tracked vulnerabilities.
            </div>
          ) : (
            <div class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
              {recentMatches.map((v) => (
                <button
                  key={v.cve_id}
                  type="button"
                  onClick={() => onSelectCve(v.cve_id)}
                  class="w-full py-2.5 text-left flex items-center justify-between gap-3 hover:bg-black/[0.02] dark:hover:bg-white/[0.03] rounded-lg px-2 -mx-2 transition"
                >
                  <div class="min-w-0">
                    <div class="flex items-center gap-2">
                      <span class="font-mono text-xs font-semibold">{v.cve_id}</span>
                      {v.is_kev && <span class="vp-badge bg-red-600 text-white">KEV</span>}
                      <span class={`vp-badge ${severityClasses(v.severity)}`}>
                        {v.cvss_score !== null ? v.cvss_score.toFixed(1) : v.severity}
                      </span>
                    </div>
                    <div class="text-xs text-black/65 dark:text-white/65 truncate mt-0.5">{v.title}</div>
                  </div>
                  <span class="text-[11px] text-black/45 dark:text-white/45 shrink-0">{formatDate(v.last_modified_at)}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div class="vp-card p-5">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-semibold">Latest CISA KEVs</h2>
            <button
              type="button"
              onClick={() => onNavigate('vulnerabilities', { reset: true, segment: 'all', kevOnly: true, sort: 'recent' })}
              class="text-xs text-[#0071E3] hover:underline"
            >
              Browse KEVs
            </button>
          </div>
          {recentKevs.length === 0 ? (
            <div class="py-8 text-center text-xs text-black/50 dark:text-white/50">
              No CISA KEV entries ingested yet. Click Sync Now or Seed Existing KEVs.
            </div>
          ) : (
            <div class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
              {recentKevs.map((v) => (
                <button
                  key={v.cve_id}
                  type="button"
                  onClick={() => onSelectCve(v.cve_id)}
                  class="w-full py-2.5 text-left flex items-center justify-between gap-3 hover:bg-black/[0.02] dark:hover:bg-white/[0.03] rounded-lg px-2 -mx-2 transition"
                >
                  <div class="min-w-0">
                    <div class="flex items-center gap-2">
                      <span class="font-mono text-xs font-semibold">{v.cve_id}</span>
                      <span class="text-[11px] text-black/55 dark:text-white/55 truncate">
                        {v.vendor} {v.product}
                      </span>
                    </div>
                    <div class="text-xs text-black/65 dark:text-white/65 truncate mt-0.5">{v.title}</div>
                  </div>
                  <span class="text-[11px] text-red-600 dark:text-red-400 shrink-0">
                    Due {v.kev_due_date || 'N/A'}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
