import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import {
  BellIcon,
  DatabaseIcon,
  DownloadIcon,
  FileTextIcon,
  PlugIcon,
  RefreshIcon,
  SearchIcon,
  SlidersIcon,
  TrashIcon,
  UsersIcon,
} from '../components/Icons';
import { Select } from '../components/Select';
import { UsersPanel } from '../components/UsersPanel';
import { ChannelsView } from './ChannelsView';
import { IntegrationsView } from './IntegrationsView';

const SETTINGS_GROUPS = [
  {
    title: 'Alerting & Connections',
    items: [
      {
        id: 'notifications',
        label: 'Notifications',
        subtitle: 'Channels & delivery log',
        icon: BellIcon,
        adminOnly: false,
      },
      {
        id: 'integrations',
        label: 'Integrations',
        subtitle: 'ConnectWise PSA & NinjaOne',
        icon: PlugIcon,
        adminOnly: true,
      },
    ],
  },
  {
    title: 'System & Access',
    items: [
      {
        id: 'general',
        label: 'General & Polling',
        subtitle: 'Intervals, API keys & security',
        icon: SlidersIcon,
        adminOnly: true,
      },
      {
        id: 'users',
        label: 'Users & Roles',
        subtitle: 'Accounts & RBAC permissions',
        icon: UsersIcon,
        adminOnly: true,
      },
      {
        id: 'backups',
        label: 'Local Backups',
        subtitle: 'Automated WAL snapshots',
        icon: DatabaseIcon,
        adminOnly: true,
      },
      {
        id: 'audit',
        label: 'Audit Logs',
        subtitle: 'Activity & security trail',
        icon: FileTextIcon,
        adminOnly: true,
      },
    ],
  },
];

function formatBytes(bytes = 0) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SettingsView({
  health,
  stats,
  authStatus,
  initialTab = '',
  onTabChange,
  channelsRouteState = null,
  animatedBg = true,
  onToggleAnimatedBg,
  onToast,
  onSeedKev,
  seeding,
  onRefreshHealth,
  onChanged,
  onAuthUpdated,
  onOpenProfile,
}) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = role === 'admin';
  const visibleGroups = SETTINGS_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => isAdmin || !item.adminOnly),
  })).filter((group) => group.items.length > 0);
  const allVisibleItems = visibleGroups.flatMap((group) => group.items);
  const validTabIds = new Set(allVisibleItems.map((item) => item.id));
  const defaultTab = isAdmin ? 'general' : 'notifications';

  const [tab, setTab] = useState(() =>
    initialTab && validTabIds.has(initialTab) ? initialTab : defaultTab,
  );

  useEffect(() => {
    if (initialTab && validTabIds.has(initialTab)) {
      setTab(initialTab);
    } else if (!validTabIds.has(tab)) {
      setTab(defaultTab);
    }
  }, [initialTab, isAdmin]);

  function selectTab(nextId) {
    const resolved = validTabIds.has(nextId) ? nextId : defaultTab;
    setTab(resolved);
    onTabChange?.(resolved);
  }
  const [form, setForm] = useState(null);
  const [saving, setSaving] = useState(false);
  const [runningJob, setRunningJob] = useState('');

  // Backups state
  const [backups, setBackups] = useState([]);
  const [backupsLoading, setBackupsLoading] = useState(false);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [pendingDeleteBackup, setPendingDeleteBackup] = useState('');
  const [deletingBackup, setDeletingBackup] = useState(false);

  // Audit Log state
  const [auditItems, setAuditItems] = useState([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditCategory, setAuditCategory] = useState('');
  const [auditQuery, setAuditQuery] = useState('');

  useEffect(() => {
    if (!isAdmin) return;
    apiFetch('/api/settings')
      .then((data) => setForm(data))
      .catch((err) => onToast(err.message, 'error'));
  }, [authStatus?.auth_mode, isAdmin]);

  async function loadBackups() {
    if (!isAdmin) return;
    setBackupsLoading(true);
    try {
      const res = await apiFetch('/api/backups');
      setBackups(res.items || []);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setBackupsLoading(false);
    }
  }

  async function loadAuditLogs() {
    if (!isAdmin) return;
    setAuditLoading(true);
    try {
      const params = new URLSearchParams({ limit: '100' });
      if (auditCategory) params.set('category', auditCategory);
      if (auditQuery.trim()) params.set('q', auditQuery.trim());
      const res = await apiFetch(`/api/audit-logs?${params.toString()}`);
      setAuditItems(res.items || []);
      setAuditTotal(res.total || 0);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setAuditLoading(false);
    }
  }

  useEffect(() => {
    if (isAdmin && tab === 'backups') loadBackups();
  }, [tab, isAdmin]);

  useEffect(() => {
    if (isAdmin && tab === 'audit') loadAuditLogs();
  }, [tab, auditCategory, auditQuery, isAdmin]);

  async function save(e) {
    e.preventDefault();
    setSaving(true);
    try {
      const updated = await apiFetch('/api/settings', {
        method: 'PUT',
        body: JSON.stringify({
          kev_poll_interval_minutes: Number(form.kev_poll_interval_minutes),
          nvd_poll_interval_minutes: Number(form.nvd_poll_interval_minutes),
          rss_poll_interval_minutes: Number(form.rss_poll_interval_minutes),
          psa_sync_interval_minutes: Number(form.psa_sync_interval_minutes ?? 5),
          nvd_api_key: form.nvd_api_key,
          auto_seed_on_first_run: form.auto_seed_on_first_run,
          retention_days: Number(form.retention_days),
          public_url: form.public_url,
          smtp_digest_enabled: form.smtp_digest_enabled,
          smtp_digest_interval_minutes: Number(form.smtp_digest_interval_minutes),
          backup_enabled: Boolean(form.backup_enabled ?? true),
          backup_interval_hours: Number(form.backup_interval_hours ?? 24),
          backup_retention_count: Number(form.backup_retention_count ?? 7),
        }),
      });
      setForm(updated);
      onToast('Settings saved.');
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setSaving(false);
    }
  }

  async function triggerJob(job) {
    setRunningJob(job);
    try {
      await apiFetch(`/api/scheduler/trigger/${job}`, { method: 'POST' });
      onToast(`Triggered ${job} sync.`);
      onRefreshHealth?.();
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setRunningJob('');
    }
  }

  async function handleBackupNow() {
    setCreatingBackup(true);
    try {
      const res = await apiFetch('/api/backups', { method: 'POST' });
      onToast(`Created backup ${res.filename} (${formatBytes(res.size_bytes)}).`);
      await loadBackups();
    } catch (err) {
      onToast(err.message || 'Backup failed.', 'error');
    } finally {
      setCreatingBackup(false);
    }
  }

  async function confirmDeleteBackup() {
    if (!pendingDeleteBackup) return;
    setDeletingBackup(true);
    try {
      await apiFetch(`/api/backups/${encodeURIComponent(pendingDeleteBackup)}`, { method: 'DELETE' });
      onToast(`Deleted backup ${pendingDeleteBackup}.`);
      setPendingDeleteBackup('');
      await loadBackups();
    } catch (err) {
      onToast(err.message || 'Could not delete backup.', 'error');
    } finally {
      setDeletingBackup(false);
    }
  }

  const activeMeta = allVisibleItems.find((item) => item.id === tab) || allVisibleItems[0];
  const ActiveIcon = activeMeta?.icon || SlidersIcon;
  const failedAlertsCount = stats?.failed_alerts_24h ?? 0;
  const enabledChannelsCount = stats?.enabled_channels ?? 0;

  const auditExportParams = new URLSearchParams();
  if (auditCategory) auditExportParams.set('category', auditCategory);
  if (auditQuery.trim()) auditExportParams.set('q', auditQuery.trim());
  const auditExportQs = auditExportParams.toString();

  const renderFormSkeleton = () => (
    <div class="vp-card p-6 space-y-3">
      <div class="vp-skeleton h-5 w-48" />
      <div class="vp-skeleton h-28 w-full" />
    </div>
  );

  return (
    <div class="flex flex-col xl:flex-row gap-6 items-start">
      <nav
        aria-label="Settings navigation"
        class="w-full xl:w-64 shrink-0 xl:sticky xl:top-20 vp-card p-2.5"
      >
        <div class="flex xl:flex-col gap-1 overflow-x-auto pb-0.5 xl:pb-0">
          {visibleGroups.map((group, groupIdx) => (
            <div
              key={group.title}
              class={`contents xl:block ${groupIdx > 0 ? 'xl:mt-3 xl:pt-3 xl:border-t xl:border-black/[0.06] xl:dark:border-white/[0.08]' : ''}`}
            >
              <div class="hidden xl:block px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-black/40 dark:text-white/35">
                {group.title}
              </div>
              <div class="contents xl:flex xl:flex-col xl:gap-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = tab === item.id;
                  const showFailBadge = item.id === 'notifications' && failedAlertsCount > 0;
                  const showChannelCount =
                    item.id === 'notifications' && !showFailBadge && enabledChannelsCount > 0;
                  const showPsaDot = item.id === 'integrations' && Boolean(stats?.psa_enabled);

                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => selectTab(item.id)}
                      class={`relative flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-xl text-left whitespace-nowrap xl:whitespace-normal transition ${
                        active
                          ? 'bg-black/[0.06] dark:bg-white/[0.10] text-[#111318] dark:text-white border border-black/[0.06] dark:border-white/[0.08]'
                          : 'border border-transparent text-black/70 dark:text-white/70 hover:bg-black/[0.04] dark:hover:bg-white/[0.05]'
                      }`}
                    >
                      {active && (
                        <span class="hidden xl:block absolute left-0 top-1/2 -translate-y-1/2 w-1 h-5 rounded-full bg-[#0071E3]" />
                      )}
                      <span class="flex items-center gap-2.5 min-w-0">
                        <span
                          class={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 transition ${
                            active
                              ? 'bg-[#0071E3]/15 text-[#0071E3] dark:bg-[#0071E3]/20 dark:text-[#60A5FA]'
                              : 'bg-black/[0.04] dark:bg-white/[0.06] text-black/55 dark:text-white/55'
                          }`}
                        >
                          <Icon className="w-3.5 h-3.5" />
                        </span>
                        <span class="min-w-0">
                          <span class="block text-xs font-semibold leading-tight">{item.label}</span>
                          <span class="hidden xl:block text-[11px] font-normal text-black/45 dark:text-white/45 truncate leading-tight mt-0.5">
                            {item.subtitle}
                          </span>
                        </span>
                      </span>

                      {showFailBadge && (
                        <span class="px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded-md bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/25 shrink-0">
                          {failedAlertsCount} !
                        </span>
                      )}
                      {showChannelCount && (
                        <span class="px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded-md bg-black/[0.05] dark:bg-white/[0.08] text-black/60 dark:text-white/70 shrink-0 tabular-nums">
                          {enabledChannelsCount}
                        </span>
                      )}
                      {showPsaDot && (
                        <span
                          class="w-2 h-2 rounded-full bg-emerald-500 shrink-0"
                          title="ConnectWise PSA connected"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </nav>

      <div class="flex-1 min-w-0 w-full space-y-5">
        {activeMeta && (
          <div class="vp-card px-5 py-3.5 flex items-center gap-3">
            <span class="w-9 h-9 rounded-xl bg-[#0071E3]/10 dark:bg-[#0071E3]/20 text-[#0071E3] dark:text-[#60A5FA] flex items-center justify-center shrink-0">
              <ActiveIcon className="w-4 h-4" />
            </span>
            <div class="min-w-0">
              <h2 class="text-sm font-semibold tracking-tight leading-tight">{activeMeta.label}</h2>
              <p class="text-xs text-black/55 dark:text-white/55 mt-0.5 truncate">{activeMeta.subtitle}</p>
            </div>
          </div>
        )}

      {tab === 'notifications' && (
        <ChannelsView
          authStatus={authStatus}
          initialRoute={channelsRouteState}
          onToast={onToast}
          onChanged={onChanged || onRefreshHealth}
        />
      )}

      {tab === 'integrations' && isAdmin && (
        <IntegrationsView
          stats={stats}
          onToast={onToast}
          onChanged={onChanged || onRefreshHealth}
        />
      )}

      {tab === 'general' && isAdmin && (!form ? renderFormSkeleton() : (
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <form onSubmit={save} class="vp-card p-6 lg:col-span-2 space-y-5">
            <h2 class="text-sm font-semibold">Polling & Integrations</h2>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium mb-1">CISA KEV Interval (min)</label>
                <input
                  type="number"
                  min="1"
                  max="1440"
                  class="vp-input"
                  value={form.kev_poll_interval_minutes}
                  onInput={(e) => setForm({ ...form, kev_poll_interval_minutes: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">NVD API Interval (min)</label>
                <input
                  type="number"
                  min="5"
                  max="1440"
                  class="vp-input"
                  value={form.nvd_poll_interval_minutes}
                  onInput={(e) => setForm({ ...form, nvd_poll_interval_minutes: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">RSS Feeds Interval (min)</label>
                <input
                  type="number"
                  min="5"
                  max="1440"
                  class="vp-input"
                  value={form.rss_poll_interval_minutes}
                  onInput={(e) => setForm({ ...form, rss_poll_interval_minutes: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">ConnectWise Sync (min)</label>
                <input
                  type="number"
                  min="1"
                  max="1440"
                  class="vp-input"
                  value={form.psa_sync_interval_minutes ?? 5}
                  onInput={(e) => setForm({ ...form, psa_sync_interval_minutes: e.currentTarget.value })}
                />
              </div>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium mb-1">NVD API v2.0 Key (Optional)</label>
                <input
                  type="password"
                  class="vp-input"
                  placeholder={form.nvd_api_key_set ? 'Configured (masked)' : 'Optional — speeds up NVD pagination'}
                  value={form.nvd_api_key}
                  onInput={(e) => setForm({ ...form, nvd_api_key: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Public Base URL</label>
                <input
                  type="url"
                  class="vp-input"
                  value={form.public_url}
                  onInput={(e) => setForm({ ...form, public_url: e.currentTarget.value })}
                />
              </div>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium mb-1">Digest Interval (min)</label>
                <input
                  type="number"
                  min="5"
                  max="1440"
                  class="vp-input"
                  value={form.smtp_digest_interval_minutes}
                  onInput={(e) => setForm({ ...form, smtp_digest_interval_minutes: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Data Retention (days)</label>
                <input
                  type="number"
                  min="7"
                  max="3650"
                  class="vp-input"
                  value={form.retention_days ?? 180}
                  onInput={(e) => setForm({ ...form, retention_days: e.currentTarget.value })}
                />
              </div>
            </div>

            <div class="flex flex-wrap gap-5">
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.auto_seed_on_first_run}
                  onChange={(e) => setForm({ ...form, auto_seed_on_first_run: e.currentTarget.checked })}
                  class="accent-[#0071E3] rounded"
                />
                <span>Auto-seed CISA KEVs on first run</span>
              </label>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.smtp_digest_enabled}
                  onChange={(e) => setForm({ ...form, smtp_digest_enabled: e.currentTarget.checked })}
                  class="accent-[#0071E3] rounded"
                />
                <span>Force digest mode for SMTP channels</span>
              </label>
              {onToggleAnimatedBg && (
                <label class="flex items-center gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={animatedBg}
                    onChange={onToggleAnimatedBg}
                    class="accent-[#0071E3] rounded"
                  />
                  <span>Animated moving-dot background</span>
                </label>
              )}
            </div>

            <div class="flex justify-end pt-3 border-t border-black/[0.06] dark:border-white/[0.08]">
              <button type="submit" disabled={saving} class="vp-btn-primary">
                {saving ? 'Saving...' : 'Save Settings'}
              </button>
            </div>
          </form>

          <div class="space-y-4">
            <div class="vp-card p-5 space-y-3">
              <h2 class="text-sm font-semibold">Manual Actions</h2>
              <p class="text-xs text-black/55 dark:text-white/55">
                Seed status: {form.kev_seeded ? `Seeded (${form.kev_seeded_count} KEVs on ${formatDate(form.kev_seeded_at)})` : 'Not seeded'}
              </p>
              <div class="flex flex-col gap-2">
                <button type="button" onClick={onSeedKev} disabled={seeding} class="vp-btn-secondary w-full justify-between">
                  <span>{seeding ? 'Seeding Existing KEVs...' : 'Seed Existing KEVs Silently'}</span>
                  <RefreshIcon className={`w-3.5 h-3.5 ${seeding ? 'animate-spin' : ''}`} />
                </button>
                <button type="button" onClick={() => triggerJob('cisa_kev')} disabled={Boolean(runningJob)} class="vp-btn-secondary w-full justify-between">
                  <span>Poll CISA KEV Now</span>
                  <RefreshIcon className={`w-3.5 h-3.5 ${runningJob === 'cisa_kev' ? 'animate-spin' : ''}`} />
                </button>
                <button type="button" onClick={() => triggerJob('nvd_cve')} disabled={Boolean(runningJob)} class="vp-btn-secondary w-full justify-between">
                  <span>Poll NVD CVEs Now</span>
                  <RefreshIcon className={`w-3.5 h-3.5 ${runningJob === 'nvd_cve' ? 'animate-spin' : ''}`} />
                </button>
                <button type="button" onClick={() => triggerJob('rss_feeds')} disabled={Boolean(runningJob)} class="vp-btn-secondary w-full justify-between">
                  <span>Poll RSS Feeds Now</span>
                  <RefreshIcon className={`w-3.5 h-3.5 ${runningJob === 'rss_feeds' ? 'animate-spin' : ''}`} />
                </button>
                <button type="button" onClick={() => triggerJob('psa_sync')} disabled={Boolean(runningJob)} class="vp-btn-secondary w-full justify-between">
                  <span>Sync ConnectWise Tickets Now</span>
                  <RefreshIcon className={`w-3.5 h-3.5 ${runningJob === 'psa_sync' ? 'animate-spin' : ''}`} />
                </button>
              </div>
            </div>

            <div class="vp-card p-5 space-y-2 text-xs">
              <h2 class="text-sm font-semibold mb-2">System Health</h2>
              <div class="flex justify-between"><span class="text-black/55 dark:text-white/55">Status</span><span class="font-medium text-emerald-600">{health?.status || 'ok'}</span></div>
              <div class="flex justify-between"><span class="text-black/55 dark:text-white/55">SQLite Journal</span><span class="font-mono">{health?.db_wal_mode ? 'WAL' : 'standard'}</span></div>
              <div class="flex justify-between"><span class="text-black/55 dark:text-white/55">DB Footprint</span><span>{((health?.db_size_bytes || 0) / 1024).toFixed(1)} KB</span></div>
              <div class="flex justify-between"><span class="text-black/55 dark:text-white/55">Process RSS</span><span>{health?.memory_rss_mb || 0} MB</span></div>
              <div class="flex justify-between"><span class="text-black/55 dark:text-white/55">Uptime</span><span>{health?.uptime_seconds || 0}s</span></div>
              <div class="flex justify-between">
                <span class="text-black/55 dark:text-white/55">Last PSA Sync</span>
                <span>{stats?.scheduler?.psa_sync?.last_run_at ? formatDate(stats.scheduler.psa_sync.last_run_at) : 'Not run yet'}</span>
              </div>
              <div class="flex justify-between">
                <span class="text-black/55 dark:text-white/55">Last Auto-Backup</span>
                <span>{stats?.scheduler?.backup?.last_run_at ? formatDate(stats.scheduler.backup.last_run_at) : 'Pending'}</span>
              </div>
              {stats?.scheduler?.psa_sync?.last_error && (
                <div class="text-[11px] text-red-600 dark:text-red-400 bg-red-500/10 rounded-lg px-2 py-1">
                  PSA sync error: {stats.scheduler.psa_sync.last_error}
                </div>
              )}
            </div>

            <div class="vp-card p-5 space-y-3 text-xs">
              <h2 class="text-sm font-semibold">Security Posture</h2>
              <div class="space-y-1.5">
                <div class="flex justify-between">
                  <span class="text-black/55 dark:text-white/55">Auth Mode</span>
                  <span class="font-mono">{authStatus?.auth_mode || 'local'}</span>
                </div>
                <div class="flex justify-between">
                  <span class="text-black/55 dark:text-white/55">Secrets at Rest</span>
                  <span class="font-medium text-emerald-600">
                    Encrypted ({authStatus?.secret_key_source === 'env' ? 'env key' : 'auto file'})
                  </span>
                </div>
                <div class="flex justify-between">
                  <span class="text-black/55 dark:text-white/55">Private / LAN Targets</span>
                  <span class="font-mono">{authStatus?.allow_private_targets ? 'allowed' : 'blocked'}</span>
                </div>
              </div>

              {authStatus?.secret_key_source === 'file' && (
                <div class="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-[11px] text-amber-800 dark:text-amber-300">
                  Using auto-generated <code class="font-mono">/data/secret.key</code>. Set <code class="font-mono">VULNPULSE_SECRET_KEY</code> in <code class="font-mono">.env</code> and back up the key.
                </div>
              )}

              {authStatus?.auth_mode === 'local' && onOpenProfile && (
                <div class="pt-3 border-t border-black/[0.06] dark:border-white/[0.08] space-y-2">
                  <p class="text-[11px] text-black/55 dark:text-white/55">
                    Update your password and review or revoke active browser sessions from your profile page.
                  </p>
                  <button
                    type="button"
                    onClick={onOpenProfile}
                    class="vp-btn-secondary w-full py-1.5 text-xs"
                  >
                    Manage Password &amp; Sessions &rarr;
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      ))}

      {tab === 'users' && isAdmin && (
        <UsersPanel authStatus={authStatus} onToast={onToast} onSelfUpdated={onAuthUpdated} />
      )}

      {tab === 'backups' && isAdmin && (!form ? renderFormSkeleton() : (
        <div class="space-y-5">
          <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <form onSubmit={save} class="vp-card p-6 lg:col-span-2 space-y-4">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 class="text-sm font-semibold">Automated Daily Local Backups</h2>
                  <p class="text-xs text-black/55 dark:text-white/55 mt-0.5">
                    Creates WAL-safe online SQLite snapshots (<code class="font-mono">app.db</code>) + custom vendor logos under <code class="font-mono">/data/backups/</code>.
                  </p>
                </div>
                <label class="flex items-center gap-2 text-xs font-medium cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(form.backup_enabled ?? true)}
                    onChange={(e) => setForm({ ...form, backup_enabled: e.currentTarget.checked })}
                    class="accent-[#0071E3] rounded w-4 h-4"
                  />
                  <span>Enabled</span>
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label class="block text-xs font-medium mb-1">Backup Interval (hours)</label>
                  <input
                    type="number"
                    min="1"
                    max="168"
                    class="vp-input"
                    value={form.backup_interval_hours ?? 24}
                    onInput={(e) => setForm({ ...form, backup_interval_hours: e.currentTarget.value })}
                  />
                </div>
                <div>
                  <label class="block text-xs font-medium mb-1">Backups to Keep (count)</label>
                  <input
                    type="number"
                    min="1"
                    max="90"
                    class="vp-input"
                    value={form.backup_retention_count ?? 7}
                    onInput={(e) => setForm({ ...form, backup_retention_count: e.currentTarget.value })}
                  />
                </div>
              </div>

              <div class="p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-[11px] text-amber-800 dark:text-amber-300">
                For security, backup archives deliberately exclude <code class="font-mono">secret.key</code>. Back up your <code class="font-mono">VULNPULSE_SECRET_KEY</code> (or <code class="font-mono">/data/secret.key</code>) separately to decrypt saved integration secrets on restore.
              </div>

              <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
                <button type="submit" disabled={saving} class="vp-btn-primary">
                  {saving ? 'Saving...' : 'Save Backup Policy'}
                </button>
              </div>
            </form>

            <div class="vp-card p-6 flex flex-col justify-between gap-4">
              <div class="space-y-1.5">
                <h2 class="text-sm font-semibold">Create Snapshot Now</h2>
                <p class="text-xs text-black/55 dark:text-white/55">
                  Run an immediate atomic backup without pausing live vulnerability polling.
                </p>
              </div>
              <div class="space-y-2">
                <button
                  type="button"
                  disabled={creatingBackup}
                  onClick={handleBackupNow}
                  class="vp-btn-primary w-full"
                >
                  <RefreshIcon className={`w-4 h-4 ${creatingBackup ? 'animate-spin' : ''}`} />
                  <span>{creatingBackup ? 'Backing Up...' : 'Backup Now'}</span>
                </button>
                <button type="button" onClick={loadBackups} disabled={backupsLoading} class="vp-btn-secondary w-full text-xs">
                  Refresh Archive List
                </button>
              </div>
            </div>
          </div>

          <div class="vp-card overflow-hidden">
            <div class="px-5 py-3.5 border-b border-black/[0.06] dark:border-white/[0.08] flex items-center justify-between">
              <h3 class="text-sm font-semibold">Saved Backup Archives ({backups.length})</h3>
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead>
                  <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                    <th class="py-3 px-4 font-medium">Archive Filename</th>
                    <th class="py-3 px-4 font-medium">Size</th>
                    <th class="py-3 px-4 font-medium">Created</th>
                    <th class="py-3 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                  {backupsLoading ? (
                    <tr><td colSpan={4} class="py-6 px-4"><div class="vp-skeleton h-6 w-full" /></td></tr>
                  ) : backups.length === 0 ? (
                    <tr>
                      <td colSpan={4} class="py-8 text-center text-black/50 dark:text-white/50">
                        No local backups created yet. Click <strong>Backup Now</strong> to create your first snapshot.
                      </td>
                    </tr>
                  ) : (
                    backups.map((b) => (
                      <tr key={b.filename}>
                        <td class="py-3 px-4 font-mono font-medium">{b.filename}</td>
                        <td class="py-3 px-4">{formatBytes(b.size_bytes)}</td>
                        <td class="py-3 px-4 text-black/55 dark:text-white/55">{formatDate(b.created_at)}</td>
                        <td class="py-3 px-4 text-right">
                          <div class="inline-flex items-center gap-1.5">
                            <a
                              href={`/api/backups/${encodeURIComponent(b.filename)}`}
                              class="vp-btn-secondary py-1 px-2.5 text-xs"
                            >
                              <DownloadIcon className="w-3.5 h-3.5" />
                              <span>Download</span>
                            </a>
                            <button
                              type="button"
                              onClick={() => setPendingDeleteBackup(b.filename)}
                              class="vp-btn-secondary py-1 px-2 text-xs text-red-600"
                              title="Delete backup"
                            >
                              <TrashIcon className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ))}

      {tab === 'audit' && isAdmin && (
        <div class="space-y-4">
          <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-wrap items-center gap-2">
              <div class="relative w-56">
                <SearchIcon className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
                <input
                  type="search"
                  class="vp-input pl-8 py-1.5 text-xs"
                  placeholder="Search actor, action, target..."
                  value={auditQuery}
                  onInput={(e) => setAuditQuery(e.currentTarget.value)}
                />
              </div>

              <Select
                compact
                className="w-40"
                value={auditCategory}
                ariaLabel="Filter audit category"
                onChange={setAuditCategory}
                options={[
                  { value: '', label: 'All Categories' },
                  { value: 'auth', label: 'Auth' },
                  { value: 'config', label: 'Config' },
                  { value: 'sync', label: 'Sync' },
                  { value: 'triage', label: 'Triage' },
                  { value: 'psa', label: 'ConnectWise PSA' },
                  { value: 'system', label: 'System & Backups' },
                ]}
              />
            </div>

            <div class="flex items-center flex-wrap gap-2">
              <button type="button" onClick={loadAuditLogs} disabled={auditLoading} class="vp-btn-secondary py-1.5 px-3 text-xs">
                <RefreshIcon className={`w-3.5 h-3.5 ${auditLoading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </button>
              <a
                href={`/api/audit-logs/export?format=csv${auditExportQs ? `&${auditExportQs}` : ''}`}
                class="vp-btn-secondary py-1.5 px-3 text-xs"
              >
                <DownloadIcon className="w-3.5 h-3.5" />
                <span>Export CSV</span>
              </a>
              <a
                href={`/api/audit-logs/export?format=json${auditExportQs ? `&${auditExportQs}` : ''}`}
                class="vp-btn-secondary py-1.5 px-3 text-xs"
              >
                <DownloadIcon className="w-3.5 h-3.5" />
                <span>Export JSON</span>
              </a>
            </div>
          </div>

          <div class="vp-card overflow-hidden">
            <div class="px-4 py-3 border-b border-black/[0.06] dark:border-white/[0.08] flex items-center justify-between text-xs text-black/55 dark:text-white/55">
              <span>Showing latest {auditItems.length} of {auditTotal} audit events</span>
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead>
                  <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                    <th class="py-3 px-4 font-medium">Time</th>
                    <th class="py-3 px-4 font-medium">Actor</th>
                    <th class="py-3 px-4 font-medium">Category</th>
                    <th class="py-3 px-4 font-medium">Action</th>
                    <th class="py-3 px-4 font-medium">Target</th>
                    <th class="py-3 px-4 font-medium">Detail</th>
                    <th class="py-3 px-4 font-medium">IP</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                  {auditLoading ? (
                    [0, 1, 2, 3].map((i) => (
                      <tr key={`au-sk-${i}`}>
                        <td colSpan={7} class="py-3 px-4"><div class="vp-skeleton h-4 w-full" /></td>
                      </tr>
                    ))
                  ) : auditItems.length === 0 ? (
                    <tr>
                      <td colSpan={7} class="py-8 text-center text-black/50 dark:text-white/50">
                        No audit events recorded matching these filters.
                      </td>
                    </tr>
                  ) : (
                    auditItems.map((row) => (
                      <tr key={row.id}>
                        <td class="py-2.5 px-4 whitespace-nowrap text-black/55 dark:text-white/55">{formatDate(row.created_at)}</td>
                        <td class="py-2.5 px-4 font-medium">{row.actor}</td>
                        <td class="py-2.5 px-4">
                          <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.08] uppercase text-[10px]">
                            {row.category}
                          </span>
                        </td>
                        <td class="py-2.5 px-4 font-mono text-[11px]">{row.action}</td>
                        <td class="py-2.5 px-4 font-mono text-[11px]">{row.target || '—'}</td>
                        <td class="py-2.5 px-4 max-w-md">{row.detail}</td>
                        <td class="py-2.5 px-4 font-mono text-[11px] text-black/50 dark:text-white/50">{row.ip_address || '—'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(pendingDeleteBackup)}
        title="Delete Backup Archive"
        message={`Permanently delete backup "${pendingDeleteBackup}"? This cannot be undone.`}
        confirmLabel="Delete Backup"
        danger
        busy={deletingBackup}
        onCancel={() => setPendingDeleteBackup('')}
        onConfirm={confirmDeleteBackup}
      />
      </div>
    </div>
  );
}
