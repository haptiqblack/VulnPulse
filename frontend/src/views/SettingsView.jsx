import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import { DownloadIcon, RefreshIcon, SearchIcon, TrashIcon } from '../components/Icons';
import { Select } from '../components/Select';
import { UsersPanel } from '../components/UsersPanel';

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
  animatedBg = true,
  onToggleAnimatedBg,
  onToast,
  onSeedKev,
  seeding,
  onRefreshHealth,
  onAuthUpdated,
}) {
  const [tab, setTab] = useState(initialTab || 'general'); // general | backups | audit

  useEffect(() => {
    if (initialTab) {
      setTab(initialTab);
    }
  }, [initialTab]);
  const [form, setForm] = useState(null);
  const [saving, setSaving] = useState(false);
  const [runningJob, setRunningJob] = useState('');
  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '', confirm_password: '' });
  const [changingPw, setChangingPw] = useState(false);
  const [sessions, setSessions] = useState([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [confirmRevokeOpen, setConfirmRevokeOpen] = useState(false);
  const [revokingSessions, setRevokingSessions] = useState(false);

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

  async function loadSessions() {
    if (authStatus?.auth_mode !== 'local') {
      setSessions([]);
      return;
    }
    setSessionsLoading(true);
    try {
      const res = await apiFetch('/api/auth/sessions');
      setSessions(res.items || []);
    } catch {
      setSessions([]);
    } finally {
      setSessionsLoading(false);
    }
  }

  useEffect(() => {
    apiFetch('/api/settings')
      .then((data) => setForm(data))
      .catch((err) => onToast(err.message, 'error'));
    loadSessions();
  }, [authStatus?.auth_mode]);

  async function loadBackups() {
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
    if (tab === 'backups') loadBackups();
  }, [tab]);

  useEffect(() => {
    if (tab === 'audit') loadAuditLogs();
  }, [tab, auditCategory, auditQuery]);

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

  async function confirmRevokeOtherSessions() {
    setRevokingSessions(true);
    try {
      const res = await apiFetch('/api/auth/sessions/revoke-others', { method: 'POST' });
      onToast(`Revoked ${res.revoked ?? 0} other active session(s).`);
      setConfirmRevokeOpen(false);
      await loadSessions();
    } catch (err) {
      onToast(err.message || 'Could not revoke sessions.', 'error');
    } finally {
      setRevokingSessions(false);
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    if (pwForm.new_password.length < 12) {
      onToast('New password must be at least 12 characters.', 'error');
      return;
    }
    if (pwForm.new_password !== pwForm.confirm_password) {
      onToast('New passwords do not match.', 'error');
      return;
    }
    setChangingPw(true);
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: pwForm.current_password,
          new_password: pwForm.new_password,
        }),
      });
      setPwForm({ current_password: '', new_password: '', confirm_password: '' });
      onToast('Admin password updated and other sessions revoked.');
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setChangingPw(false);
    }
  }

  if (!form) {
    return (
      <div class="vp-card p-6 space-y-3">
        <div class="vp-skeleton h-5 w-48" />
        <div class="vp-skeleton h-28 w-full" />
      </div>
    );
  }

  const auditExportParams = new URLSearchParams();
  if (auditCategory) auditExportParams.set('category', auditCategory);
  if (auditQuery.trim()) auditExportParams.set('q', auditQuery.trim());
  const auditExportQs = auditExportParams.toString();

  return (
    <div class="space-y-5">
      <div class="vp-card p-3 flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex p-1 rounded-xl bg-black/[0.04] dark:bg-white/[0.06]">
          {[
            { id: 'general', label: 'General & Polling' },
            { id: 'users', label: 'Users & Roles' },
            { id: 'backups', label: 'Local Backups' },
            { id: 'audit', label: 'Audit Logs' },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                tab === t.id
                  ? 'bg-white dark:bg-[#1E2026] shadow-sm text-[#1D1D1F] dark:text-white'
                  : 'text-black/60 dark:text-white/60 hover:text-black dark:hover:text-white'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'general' && (
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <form onSubmit={save} class="vp-card p-6 lg:col-span-2 space-y-5">
            <h2 class="text-sm font-semibold">Polling & Integrations</h2>

            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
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

              {authStatus?.auth_mode === 'local' && (
                <form onSubmit={handleChangePassword} class="space-y-2.5 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
                  <div class="font-medium">Change Admin Password</div>
                  <input
                    required
                    type="password"
                    autocomplete="current-password"
                    placeholder="Current password"
                    class="vp-input py-1.5 text-xs"
                    value={pwForm.current_password}
                    onInput={(e) => setPwForm({ ...pwForm, current_password: e.currentTarget.value })}
                  />
                  <input
                    required
                    type="password"
                    autocomplete="new-password"
                    placeholder="New password (min 12 chars)"
                    class="vp-input py-1.5 text-xs"
                    value={pwForm.new_password}
                    onInput={(e) => setPwForm({ ...pwForm, new_password: e.currentTarget.value })}
                  />
                  <input
                    required
                    type="password"
                    autocomplete="new-password"
                    placeholder="Confirm new password"
                    class="vp-input py-1.5 text-xs"
                    value={pwForm.confirm_password}
                    onInput={(e) => setPwForm({ ...pwForm, confirm_password: e.currentTarget.value })}
                  />
                  <button type="submit" disabled={changingPw} class="vp-btn-secondary w-full py-1.5 text-xs">
                    {changingPw ? 'Updating...' : 'Update Password'}
                  </button>

                  <div class="pt-3 border-t border-black/[0.06] dark:border-white/[0.08] space-y-2">
                    <div class="flex items-center justify-between gap-2">
                      <span class="font-medium">Active Sessions</span>
                      <span class="font-mono text-[11px] text-black/55 dark:text-white/55">
                        {sessionsLoading ? 'Checking...' : `${sessions.length} active`}
                      </span>
                    </div>
                    {sessions.length > 0 && (
                      <div class="space-y-1 max-h-28 overflow-y-auto">
                        {sessions.slice(0, 4).map((s) => (
                          <div
                            key={`${s.id_prefix}-${s.created_at}`}
                            class="flex items-center justify-between gap-2 text-[11px] px-2 py-1 rounded-lg bg-black/[0.03] dark:bg-white/[0.04]"
                          >
                            <span class="truncate text-black/70 dark:text-white/70">
                              {s.is_current ? 'Current browser' : s.user_agent || `Session ${s.id_prefix}`}
                            </span>
                            <span class="font-mono text-[10px] text-black/45 dark:text-white/45 shrink-0">
                              {s.id_prefix}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                    <button
                      type="button"
                      disabled={sessions.length <= 1 || revokingSessions}
                      onClick={() => setConfirmRevokeOpen(true)}
                      class="vp-btn-secondary w-full py-1.5 text-xs disabled:opacity-50"
                    >
                      Revoke Other Sessions
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === 'users' && (
        <UsersPanel authStatus={authStatus} onToast={onToast} onSelfUpdated={onAuthUpdated} />
      )}

      {tab === 'backups' && (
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
      )}

      {tab === 'audit' && (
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

      <ConfirmModal
        open={confirmRevokeOpen}
        title="Revoke Other Sessions"
        message={`Sign out ${Math.max(0, sessions.length - 1)} other active session(s)? Your current browser session will remain signed in.`}
        confirmLabel="Revoke Sessions"
        danger
        busy={revokingSessions}
        onCancel={() => setConfirmRevokeOpen(false)}
        onConfirm={confirmRevokeOtherSessions}
      />
    </div>
  );
}
