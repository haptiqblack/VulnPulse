import { useEffect, useRef, useState } from 'preact/hooks';
import { formatRelativeTime } from '../api';
import { BrandLogo } from './BrandLogo';
import { roleBadgeClass, UserAvatar } from './UserAvatar';
import {
  ActivityIcon,
  AlertIcon,
  BookOpenIcon,
  ChevronDownIcon,
  FilterIcon,
  LogOutIcon,
  RssIcon,
  SlidersIcon,
  UserIcon,
  UsersIcon,
} from './Icons';

const NAV_SECTIONS = [
  {
    title: 'Monitor',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: ActivityIcon },
      { id: 'vulnerabilities', label: 'Vulnerabilities', icon: AlertIcon },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      { id: 'watchlist', label: 'Watchlist Rules', icon: FilterIcon },
      { id: 'blogs', label: 'Vendor Blogs', icon: BookOpenIcon },
      { id: 'feeds', label: 'Security Feeds', icon: RssIcon },
    ],
  },
  {
    title: 'System',
    items: [
      { id: 'settings', label: 'Settings', icon: SlidersIcon },
    ],
  },
];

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

export function Sidebar({ activeTab, onSelect, onQuickFilter, stats, health, authStatus, onLogout }) {
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const profileRef = useRef(null);
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = role === 'admin';
  const anyRunning = Object.values(stats?.scheduler || {}).some((s) => s?.running);
  const latestSyncIso = getLatestSyncIso(stats);

  useEffect(() => {
    if (!profileMenuOpen) return undefined;
    function onDocMouseDown(e) {
      if (profileRef.current && !profileRef.current.contains(e.target)) {
        setProfileMenuOpen(false);
      }
    }
    function onKeyDown(e) {
      if (e.key === 'Escape') {
        setProfileMenuOpen(false);
      }
    }
    document.addEventListener('mousedown', onDocMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [profileMenuOpen]);

  const quickFilters = [
    {
      id: 'open-kevs',
      label: 'Open KEVs',
      count: stats?.open_kevs ?? 0,
      dotClass: 'bg-red-500',
      preset: { reset: true, segment: 'open', kevOnly: true, sort: 'kev_due' },
    },
    {
      id: 'critical-open',
      label: 'Critical Open',
      count: stats?.critical_open ?? 0,
      dotClass: 'bg-orange-500',
      preset: { reset: true, segment: 'open', severity: 'CRITICAL', sort: 'cvss' },
    },
    {
      id: 'trending-blogs',
      label: 'Trending in Blogs',
      count: stats?.trending_cves ?? 0,
      dotClass: 'bg-indigo-500',
      preset: { reset: true, segment: 'all', minBlogMentions: '1', sort: 'trending' },
    },
  ];

  return (
    <aside class="w-full md:w-64 md:sticky md:top-0 md:h-screen shrink-0 border-b md:border-b-0 md:border-r border-black/[0.08] dark:border-white/[0.10] bg-white/60 dark:bg-[#101217]/[0.58] backdrop-blur-xl backdrop-saturate-150 px-4 py-4 flex flex-col justify-between">
      <div class="md:flex-1 md:min-h-0 md:overflow-y-auto md:pr-1">
        <div class="flex items-center gap-2.5 px-2 pb-4">
          <BrandLogo size="md" />
          <div>
            <div class="text-[15px] font-semibold tracking-tight leading-tight">VulnPulse</div>
            <div class="text-[11px] text-black/50 dark:text-white/45">Threat Intel & Alerting</div>
          </div>
        </div>

        <nav class="flex md:flex-col gap-1 overflow-x-auto pb-1 md:pb-0">
          {NAV_SECTIONS.map((section) => (
            <div key={section.title} class="contents md:block">
              <div class="hidden md:block text-[10px] font-semibold uppercase tracking-wider text-black/40 dark:text-white/35 px-3 pt-3 pb-1 first:pt-0">
                {section.title}
              </div>
              <div class="contents md:flex md:flex-col md:gap-0.5">
                {section.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  let badge = null;
                  let badgeDanger = false;
                  if (item.id === 'vulnerabilities' && (stats?.open_tracked ?? stats?.open_matched_vulnerabilities) > 0) {
                    badge = stats.open_tracked ?? stats.open_matched_vulnerabilities;
                  } else if (item.id === 'watchlist' && stats?.active_rules > 0) {
                    badge = stats.active_rules;
                  } else if (item.id === 'settings' && (stats?.failed_alerts_24h ?? 0) > 0) {
                    badge = `${stats.failed_alerts_24h} !`;
                    badgeDanger = true;
                  }

                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelect(item.id)}
                      class={`relative flex items-center justify-between gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium whitespace-nowrap transition ${
                        active
                          ? 'bg-black/[0.07] text-[#111318] dark:bg-white/[0.11] dark:text-white border border-black/[0.06] dark:border-white/[0.08]'
                          : 'border border-transparent text-black/70 dark:text-white/70 hover:bg-black/[0.04] dark:hover:bg-white/[0.05]'
                      }`}
                    >
                      {active && (
                        <span class="hidden md:block absolute left-0 top-1/2 -translate-y-1/2 w-1 h-4 rounded-full bg-[#0071E3]" />
                      )}
                      <span class="flex items-center gap-2.5">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            active
                              ? 'text-[#0071E3] dark:text-[#60A5FA]'
                              : 'text-black/50 dark:text-white/50'
                          }`}
                        />
                        <span>{item.label}</span>
                      </span>
                      {badge !== null && (
                        <span
                          class={`px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded-md ${
                            badgeDanger
                              ? 'bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/25'
                              : 'bg-black/[0.06] dark:bg-white/[0.1] text-black/70 dark:text-white/80'
                          }`}
                        >
                          {badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div class="hidden md:block mt-5 pt-4 border-t border-black/[0.06] dark:border-white/[0.08]">
          <div class="text-[10px] font-semibold uppercase tracking-wider text-black/40 dark:text-white/35 px-3 pb-1.5">
            Quick Triage
          </div>
          <div class="flex flex-col gap-0.5">
            {quickFilters.map((qf) => (
              <button
                key={qf.id}
                type="button"
                onClick={() => onQuickFilter?.(qf.preset)}
                class="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg text-xs font-medium text-black/70 dark:text-white/70 hover:bg-black/[0.04] dark:hover:bg-white/[0.05] transition"
              >
                <span class="flex items-center gap-2 min-w-0">
                  <span class={`w-1.5 h-1.5 rounded-full shrink-0 ${qf.dotClass}`} />
                  <span class="truncate">{qf.label}</span>
                </span>
                <span class="px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded-md bg-black/[0.05] dark:bg-white/[0.08] text-black/65 dark:text-white/75 tabular-nums">
                  {qf.count}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div class="pt-4 shrink-0">
        <div class="rounded-xl bg-black/[0.03] dark:bg-white/[0.04] border border-black/[0.06] dark:border-white/[0.08] p-3 space-y-2">
          <div class="hidden md:flex items-center justify-between gap-2 text-xs text-black/70 dark:text-white/75">
            <span class="flex items-center gap-2 min-w-0">
              <span
                class={`w-2 h-2 rounded-full shrink-0 ${
                  anyRunning
                    ? 'bg-blue-500 animate-pulse'
                    : health?.status === 'ok'
                    ? 'bg-emerald-500'
                    : 'bg-amber-500'
                }`}
              />
              <span class="truncate font-medium">
                {anyRunning
                  ? 'Polling feeds...'
                  : latestSyncIso
                  ? `Synced ${formatRelativeTime(latestSyncIso)}`
                  : 'Engine Ready'}
              </span>
            </span>
          </div>

          {isAdmin && (
            <button
              type="button"
              onClick={() => onSelect('settings', { settingsTab: 'integrations' })}
              class="hidden md:flex w-full items-center justify-between gap-2 text-[11px] text-black/60 dark:text-white/60 hover:text-black dark:hover:text-white transition text-left"
            >
              <span class="flex items-center gap-2 min-w-0">
                <span
                  class={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    stats?.psa_enabled ? 'bg-emerald-500' : 'bg-black/25 dark:bg-white/25'
                  }`}
                />
                <span class="truncate">
                  {stats?.psa_enabled
                    ? `ConnectWise · ${stats.psa_open_tickets ?? 0} open`
                    : 'ConnectWise · Off'}
                </span>
              </span>
              <span class="text-[10px] text-black/40 dark:text-white/40">→</span>
            </button>
          )}

          {health && (
            <div class="hidden md:block text-[10px] text-black/45 dark:text-white/40 pt-1 border-t border-black/[0.05] dark:border-white/[0.06]">
              {health.memory_rss_mb > 0 ? `RAM: ${health.memory_rss_mb} MB` : 'Ready'}
              {health.db_wal_mode ? ' • WAL' : ''}
              {health.version ? ` • v${health.version}` : ''}
            </div>
          )}

          {authStatus && (
            <div class="relative md:pt-2 md:border-t md:border-black/[0.06] md:dark:border-white/[0.08]" ref={profileRef}>
              {profileMenuOpen && (
                <div class="vp-card vp-modal-in absolute left-0 right-0 bottom-full mb-2 p-1.5 shadow-2xl z-40 space-y-1">
                  <div class="px-2.5 py-2 border-b border-black/[0.06] dark:border-white/[0.08]">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-xs font-semibold truncate">
                        {authStatus.display_name || authStatus.username || 'admin'}
                      </span>
                      <span class={`vp-badge text-[9px] uppercase font-semibold ${roleBadgeClass(role)}`}>
                        {role}
                      </span>
                    </div>
                    <div class="text-[11px] font-mono text-black/45 dark:text-white/45 truncate">
                      @{authStatus.username || 'admin'}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      onSelect('profile');
                    }}
                    class="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium text-black/80 dark:text-white/85 hover:bg-black/[0.05] dark:hover:bg-white/[0.07] transition text-left"
                  >
                    <UserIcon className="w-3.5 h-3.5 shrink-0" />
                    <span>Profile &amp; Account</span>
                  </button>

                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileMenuOpen(false);
                        onSelect('settings', { settingsTab: 'users' });
                      }}
                      class="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium text-black/80 dark:text-white/85 hover:bg-black/[0.05] dark:hover:bg-white/[0.07] transition text-left"
                    >
                      <UsersIcon className="w-3.5 h-3.5 shrink-0" />
                      <span>Manage Users</span>
                    </button>
                  )}

                  {authStatus.auth_mode === 'local' && (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileMenuOpen(false);
                        onLogout?.();
                      }}
                      class="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-500/10 transition text-left"
                    >
                      <LogOutIcon className="w-3.5 h-3.5 shrink-0" />
                      <span>Sign Out</span>
                    </button>
                  )}
                </div>
              )}

              <button
                type="button"
                onClick={() => setProfileMenuOpen((v) => !v)}
                class="w-full flex items-center justify-between gap-2 p-1.5 -m-1 rounded-lg hover:bg-black/[0.05] dark:hover:bg-white/[0.06] transition text-left"
                aria-expanded={profileMenuOpen}
                aria-haspopup="menu"
              >
                <div class="flex items-center gap-2.5 min-w-0">
                  <UserAvatar user={authStatus} size="sm" />
                  <div class="min-w-0">
                    <div class="text-xs font-semibold truncate leading-tight">
                      {authStatus.display_name || authStatus.username || 'admin'}
                    </div>
                    <div class="text-[10px] uppercase tracking-wider text-black/50 dark:text-white/45 font-medium">
                      {role}
                    </div>
                  </div>
                </div>
                <ChevronDownIcon
                  className={`w-3.5 h-3.5 text-black/45 dark:text-white/45 shrink-0 transition-transform ${
                    profileMenuOpen ? 'rotate-180' : ''
                  }`}
                />
              </button>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
