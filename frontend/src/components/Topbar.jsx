import { useEffect, useRef, useState } from 'preact/hooks';
import { apiFetch, formatRelativeTime } from '../api';
import { BellIcon, MoonIcon, RefreshIcon, SearchIcon, SunIcon } from './Icons';

const TITLES = {
  dashboard: 'Dashboard',
  vulnerabilities: 'Vulnerabilities',
  watchlist: 'Watchlist Rules',
  blogs: 'Vendor Blogs',
  feeds: 'Security Feeds',
  settings: 'Settings',
  profile: 'My Profile',
};

const SETTINGS_SUB_TITLES = {
  general: 'General & Polling',
  notifications: 'Notifications',
  integrations: 'Integrations',
  users: 'Users & Roles',
  backups: 'Local Backups',
  audit: 'Audit Logs',
};

function getContextCount(activeTab, settingsSubTab, stats) {
  if (!stats) return '';
  if (activeTab === 'vulnerabilities') {
    const openCount = stats.open_tracked ?? stats.open_matched_vulnerabilities;
    if (openCount !== undefined) {
      return `${openCount} open`;
    }
  }
  if (activeTab === 'watchlist' && stats.active_rules !== undefined) {
    return `${stats.active_rules} active`;
  }
  if (activeTab === 'feeds' && stats.enabled_feeds !== undefined) {
    return `${stats.enabled_feeds} active`;
  }
  if (activeTab === 'settings' && settingsSubTab === 'notifications' && stats.enabled_channels !== undefined) {
    return `${stats.enabled_channels} active`;
  }
  return '';
}

function getLatestSyncIso(stats) {
  let latestMs = 0;
  let latestIso = '';
  for (const job of Object.values(stats?.scheduler || {})) {
    const ts = job?.last_run_at || job?.last_run;
    if (!ts) continue;
    const ms = new Date(ts).getTime();
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latestIso = ts;
    }
  }
  for (const src of stats?.sync_sources || []) {
    if (!src?.last_sync_at) continue;
    const ms = new Date(src.last_sync_at).getTime();
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latestIso = src.last_sync_at;
    }
  }
  return latestIso;
}

export function Topbar({
  activeTab,
  settingsSubTab = '',
  darkMode,
  onToggleTheme,
  onSyncAll,
  syncing,
  globalSearch,
  onGlobalSearch,
  onOpenCommandPalette,
  stats,
  authStatus,
  onNavigate,
  onQuickFilter,
}) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = role === 'admin';
  const canEdit = role === 'admin' || role === 'analyst';
  const title = TITLES[activeTab] || TITLES.dashboard;
  const subTitle = activeTab === 'settings' ? SETTINGS_SUB_TITLES[settingsSubTab] || '' : '';
  const contextCount = getContextCount(activeTab, settingsSubTab, stats);
  const [bellOpen, setBellOpen] = useState(false);
  const [recentLogs, setRecentLogs] = useState([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState('');
  const bellRef = useRef(null);

  const anyRunning = Object.values(stats?.scheduler || {}).some((s) => s?.running);
  const latestSyncIso = getLatestSyncIso(stats);
  const hasStatusPills = Boolean(stats?.open_kevs > 0 || stats?.trending_cves > 0 || anyRunning || latestSyncIso);

  useEffect(() => {
    if (!bellOpen) return undefined;

    function onDocMouseDown(e) {
      if (bellRef.current && !bellRef.current.contains(e.target)) {
        setBellOpen(false);
      }
    }
    function onKeyDown(e) {
      if (e.key === 'Escape') {
        setBellOpen(false);
      }
    }
    document.addEventListener('mousedown', onDocMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [bellOpen]);

  async function toggleBell() {
    const next = !bellOpen;
    setBellOpen(next);
    if (!next) return;
    setLogsLoading(true);
    setLogsError('');
    try {
      const data = await apiFetch('/api/audit-logs?limit=8');
      setRecentLogs(data?.items || []);
    } catch (err) {
      setLogsError(err.message || 'Unable to load recent activity');
    } finally {
      setLogsLoading(false);
    }
  }

  return (
    <header class="sticky top-0 z-20 bg-[#F5F5F7]/65 dark:bg-[#0B0C0F]/60 backdrop-blur-xl backdrop-saturate-150 border-b border-black/[0.08] dark:border-white/[0.10] px-5 md:px-8 py-3">
      <div class="flex items-center justify-between gap-4 min-h-[34px]">
        <div class="flex items-center gap-2 min-w-0 flex-1">
          <h1 class="text-base font-semibold tracking-tight truncate flex items-center gap-2 min-w-0">
            <span class={subTitle ? 'text-black/50 dark:text-white/50 font-medium' : ''}>{title}</span>
            {subTitle && (
              <>
                <span class="text-black/25 dark:text-white/25 font-normal">/</span>
                <span class="truncate">{subTitle}</span>
              </>
            )}
          </h1>
          {contextCount && (
            <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-md bg-black/[0.05] dark:bg-white/[0.07] text-black/55 dark:text-white/55 shrink-0">
              {contextCount}
            </span>
          )}
        </div>

        <div class="flex items-center gap-2.5 shrink-0">
          {hasStatusPills && (
            <>
              <div class="hidden xl:flex items-center gap-2 shrink-0">
                {stats?.open_kevs > 0 && (
                  <button
                    type="button"
                    onClick={() => onQuickFilter?.({ reset: true, segment: 'open', kevOnly: true, sort: 'kev_due' })}
                    class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-mono text-[11px] font-medium whitespace-nowrap bg-red-500/10 hover:bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/20 transition"
                    title="View Open Watchlist KEVs"
                  >
                    <span class="w-1.5 h-1.5 rounded-full bg-red-500" />
                    <span>
                      {stats.open_kevs} Open {stats.open_kevs === 1 ? 'KEV' : 'KEVs'}
                    </span>
                  </button>
                )}

                {stats?.trending_cves > 0 && (
                  <button
                    type="button"
                    onClick={() => onQuickFilter?.({ reset: true, segment: 'all', minBlogMentions: '1', sort: 'trending' })}
                    class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-mono text-[11px] font-medium whitespace-nowrap bg-amber-500/10 hover:bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/20 transition"
                    title="View CVEs mentioned in Vendor Blogs"
                  >
                    <span class="w-1.5 h-1.5 rounded-full bg-amber-500" />
                    <span>{stats.trending_cves} Trending</span>
                  </button>
                )}

                {(anyRunning || latestSyncIso) && (
                  <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-mono text-[11px] font-medium whitespace-nowrap bg-black/[0.04] dark:bg-white/[0.06] text-black/60 dark:text-white/60 border border-black/[0.06] dark:border-white/[0.08]">
                    <span
                      class={`w-1.5 h-1.5 rounded-full ${
                        anyRunning ? 'bg-blue-500 animate-pulse' : 'bg-emerald-500'
                      }`}
                    />
                    <span>{anyRunning ? 'Polling...' : `Synced ${formatRelativeTime(latestSyncIso)}`}</span>
                  </span>
                )}
              </div>
              <span class="hidden xl:block h-4 w-px bg-black/[0.08] dark:bg-white/[0.10] shrink-0" aria-hidden="true" />
            </>
          )}

          <div class="relative hidden sm:block w-48 lg:w-60 2xl:w-72">
            <SearchIcon className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
            <input
              type="search"
              value={globalSearch}
              onInput={(e) => onGlobalSearch(e.currentTarget.value)}
              placeholder="Jump to CVE or keyword..."
              class="vp-input pl-8 pr-12 py-1.5 text-xs bg-white/65 dark:bg-[#16181D]/60"
            />
            {onOpenCommandPalette && (
              <button
                type="button"
                onClick={onOpenCommandPalette}
                title="Open Quick Command Palette (Ctrl+K)"
                class="absolute right-1.5 top-1/2 -translate-y-1/2 px-1.5 py-0.5 rounded text-[10px] font-mono bg-black/[0.06] dark:bg-white/[0.1] text-black/55 dark:text-white/60 hover:bg-black/[0.1]"
              >
                ⌘K
              </button>
            )}
          </div>

          {canEdit && (
            <button
              type="button"
              onClick={onSyncAll}
              disabled={syncing}
              class="vp-btn-secondary py-1.5 px-3 text-xs"
              title="Poll CISA KEV, NVD, and RSS feeds now"
            >
              <RefreshIcon className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
              <span>{syncing ? 'Syncing...' : 'Sync Now'}</span>
            </button>
          )}

          {isAdmin && (
            <div class="relative" ref={bellRef}>
            <button
              type="button"
              onClick={toggleBell}
              class={`w-8 h-8 rounded-lg flex items-center justify-center transition ${
                bellOpen
                  ? 'bg-black/10 dark:bg-white/15 text-black dark:text-white'
                  : 'bg-black/[0.05] hover:bg-black/[0.08] dark:bg-white/[0.08] dark:hover:bg-white/[0.12] text-black/70 dark:text-white/75'
              }`}
              title="Recent Activity"
              aria-label="Recent Activity"
            >
              <BellIcon className="w-4 h-4" />
            </button>

            {bellOpen && (
              <div class="vp-card vp-modal-in absolute right-0 mt-2 w-80 sm:w-96 z-40 overflow-hidden shadow-2xl">
                <div class="flex items-center justify-between px-4 py-2.5 border-b border-black/[0.06] dark:border-white/[0.08]">
                  <span class="text-xs font-semibold tracking-tight">Recent Activity</span>
                  <span class="text-[11px] font-mono text-black/45 dark:text-white/45">Audit Log</span>
                </div>

                <div class="max-h-80 overflow-y-auto divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                  {logsLoading && (
                    <div class="px-4 py-6 text-center text-xs text-black/50 dark:text-white/50">
                      Loading recent activity...
                    </div>
                  )}

                  {!logsLoading && logsError && (
                    <div class="px-4 py-5 text-center text-xs text-red-600 dark:text-red-400">
                      {logsError}
                    </div>
                  )}

                  {!logsLoading && !logsError && recentLogs.length === 0 && (
                    <div class="px-4 py-6 text-center text-xs text-black/50 dark:text-white/50">
                      No recent audit events recorded yet.
                    </div>
                  )}

                  {!logsLoading &&
                    !logsError &&
                    recentLogs.map((entry) => (
                      <div key={entry.id} class="px-4 py-2.5 text-xs space-y-0.5 hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition">
                        <div class="flex items-center justify-between gap-2">
                          <div class="flex items-center gap-1.5 min-w-0">
                            <span class="px-1.5 py-0.5 rounded font-mono text-[10px] font-medium uppercase bg-black/[0.06] dark:bg-white/[0.1] text-black/65 dark:text-white/70 shrink-0">
                              {entry.category || 'system'}
                            </span>
                            <span class="font-medium truncate text-black/85 dark:text-white/90">
                              {entry.action}
                            </span>
                          </div>
                          <span class="text-[10px] font-mono text-black/45 dark:text-white/45 shrink-0">
                            {formatRelativeTime(entry.created_at)}
                          </span>
                        </div>
                        {(entry.target || entry.detail) && (
                          <div class="text-[11px] text-black/60 dark:text-white/60 truncate">
                            {entry.target ? <span class="font-mono">{entry.target}</span> : null}
                            {entry.target && entry.detail ? ' — ' : ''}
                            {entry.detail}
                          </div>
                        )}
                      </div>
                    ))}
                </div>

                <div class="px-4 py-2 border-t border-black/[0.06] dark:border-white/[0.08] bg-black/[0.02] dark:bg-white/[0.02] flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      setBellOpen(false);
                      onNavigate?.('settings', { settingsTab: 'audit' });
                    }}
                    class="text-[11px] font-medium text-black/70 hover:text-black dark:text-white/75 dark:hover:text-white hover:underline"
                  >
                    View all in Settings →
                  </button>
                </div>
              </div>
            )}
          </div>
          )}

          <button
            type="button"
            onClick={onToggleTheme}
            class="w-8 h-8 rounded-lg flex items-center justify-center bg-black/[0.05] hover:bg-black/[0.08] dark:bg-white/[0.08] dark:hover:bg-white/[0.12] transition"
            title={darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            aria-label="Toggle theme"
          >
            {darkMode ? <SunIcon className="w-4 h-4 text-amber-400" /> : <MoonIcon className="w-4 h-4 text-black/70" />}
          </button>
        </div>
      </div>
    </header>
  );
}
