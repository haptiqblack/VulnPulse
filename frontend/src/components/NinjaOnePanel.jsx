import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ArrowLeftIcon, RefreshIcon, SendIcon } from './Icons';
import { Select } from './Select';

const REGION_PRESETS = [
  { value: 'https://app.ninjarmm.com', label: 'North America (app.ninjarmm.com)' },
  { value: 'https://us2.ninjarmm.com', label: 'US2 (us2.ninjarmm.com)' },
  { value: 'https://ca.ninjarmm.com', label: 'Canada (ca.ninjarmm.com)' },
  { value: 'https://eu.ninjarmm.com', label: 'Europe (eu.ninjarmm.com)' },
  { value: 'https://oc.ninjarmm.com', label: 'Oceania (oc.ninjarmm.com)' },
];

export function NinjaOneLogo({ className = 'w-full h-full' }) {
  return (
    <img
      src="/integrations/ninjaone.png"
      alt="NinjaOne"
      class={`${className} object-cover`}
      loading="eager"
    />
  );
}

export function NinjaOnePanel({ onBack, onOpenMapping, onToast, onChanged }) {
  const [cfg, setCfg] = useState({
    enabled: false,
    base_url: 'https://app.ninjarmm.com',
    client_id: '',
    client_secret: '',
    client_secret_set: false,
    sync_interval_minutes: 240,
    per_company_tickets: false,
    max_company_tickets_per_cve: 10,
    fallback_to_internal: true,
    last_sync_at: '',
    last_error: '',
    org_count: 0,
    internal_org_count: 0,
    mapped_org_count: 0,
    total_devices: 0,
    software_entries: 0,
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);

  async function loadAll() {
    setLoading(true);
    try {
      const c = await apiFetch('/api/integrations/ninjaone');
      setCfg(c);
    } catch (err) {
      onToast?.(err.message || 'Failed to load NinjaOne settings.', 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleSave(e) {
    e?.preventDefault?.();
    setSaving(true);
    try {
      const saved = await apiFetch('/api/integrations/ninjaone', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: Boolean(cfg.enabled),
          base_url: cfg.base_url,
          client_id: cfg.client_id,
          client_secret: cfg.client_secret,
          sync_interval_minutes: Number(cfg.sync_interval_minutes) || 240,
          per_company_tickets: Boolean(cfg.per_company_tickets),
          max_company_tickets_per_cve: Number(cfg.max_company_tickets_per_cve) || 10,
          fallback_to_internal: Boolean(cfg.fallback_to_internal),
        }),
      });
      setCfg(saved);
      onChanged?.();
      onToast?.('NinjaOne integration settings saved.');
    } catch (err) {
      onToast?.(err.message || 'Failed to save NinjaOne settings.', 'error');
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    try {
      const res = await apiFetch('/api/integrations/ninjaone/test', {
        method: 'POST',
        body: JSON.stringify({
          enabled: Boolean(cfg.enabled),
          base_url: cfg.base_url,
          client_id: cfg.client_id,
          client_secret: cfg.client_secret,
          sync_interval_minutes: Number(cfg.sync_interval_minutes) || 240,
          per_company_tickets: Boolean(cfg.per_company_tickets),
          max_company_tickets_per_cve: Number(cfg.max_company_tickets_per_cve) || 10,
          fallback_to_internal: Boolean(cfg.fallback_to_internal),
        }),
      });
      onToast?.(res.detail, res.ok ? 'success' : 'error');
    } catch (err) {
      onToast?.(err.message || 'NinjaOne connection test failed.', 'error');
    } finally {
      setTesting(false);
    }
  }

  async function handleSync() {
    setSyncing(true);
    try {
      const res = await apiFetch('/api/integrations/ninjaone/sync', { method: 'POST' });
      onToast?.(
        `Synced ${res.orgs ?? 0} NinjaOne org(s) (${res.total_devices ?? 0} devices aggregated).`,
      );
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast?.(err.message || 'NinjaOne inventory sync failed.', 'error');
    } finally {
      setSyncing(false);
    }
  }

  if (loading) {
    return (
      <div class="vp-card p-8 text-center text-xs text-black/50 dark:text-white/50">
        Loading NinjaOne settings...
      </div>
    );
  }

  return (
    <div class="space-y-5">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5">
          <button type="button" onClick={onBack} class="vp-btn-secondary py-1.5 px-2.5 text-xs">
            <ArrowLeftIcon className="w-3.5 h-3.5" />
            <span>Back</span>
          </button>
          <div class="w-8 h-8 rounded-lg overflow-hidden ring-1 ring-black/[0.06] dark:ring-white/[0.12] flex items-center justify-center shrink-0">
            <NinjaOneLogo className="w-full h-full" />
          </div>
          <div>
            <div class="text-sm font-semibold">NinjaOne RMM</div>
            <div class="text-[11px] text-black/55 dark:text-white/55 font-mono">
              {cfg.org_count} orgs · {cfg.total_devices} devices · {cfg.software_entries} software aggregates
            </div>
          </div>
        </div>

        <div class="flex items-center flex-wrap gap-2">
          <button type="button" onClick={handleTest} disabled={testing} class="vp-btn-secondary py-1.5 px-3 text-xs">
            <SendIcon className="w-3.5 h-3.5" />
            <span>{testing ? 'Testing...' : 'Test Connection'}</span>
          </button>
          <button type="button" onClick={handleSync} disabled={syncing} class="vp-btn-secondary py-1.5 px-3 text-xs">
            <RefreshIcon className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            <span>{syncing ? 'Syncing...' : 'Sync Inventory'}</span>
          </button>
          <button type="button" onClick={handleSave} disabled={saving} class="vp-btn-primary py-1.5 px-4 text-xs">
            {saving ? 'Saving...' : 'Save Settings'}
          </button>
        </div>
      </div>

      <form onSubmit={handleSave} class="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div class="vp-card p-5 space-y-4">
          <div class="flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">1. NinjaOne OAuth2 Connection</h2>
            <label class="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(cfg.enabled)}
                onChange={(e) => setCfg({ ...cfg, enabled: e.currentTarget.checked })}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
              <span>Enabled</span>
            </label>
          </div>

          <div class="space-y-3">
            <div>
              <label class="block text-xs font-medium mb-1">Region Preset</label>
              <Select
                value={REGION_PRESETS.some((p) => p.value === cfg.base_url) ? cfg.base_url : ''}
                placeholder="Custom Region URL..."
                onChange={(val) => val && setCfg({ ...cfg, base_url: val })}
                options={[...REGION_PRESETS, { value: '', label: 'Custom URL' }]}
              />
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">API Base URL *</label>
              <input
                required
                type="url"
                class="vp-input font-mono text-xs"
                value={cfg.base_url}
                onInput={(e) => setCfg({ ...cfg, base_url: e.currentTarget.value })}
              />
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium mb-1">OAuth Client ID *</label>
                <input
                  required
                  class="vp-input font-mono text-xs"
                  value={cfg.client_id}
                  placeholder="NinjaOne API App Client ID"
                  onInput={(e) => setCfg({ ...cfg, client_id: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">OAuth Client Secret *</label>
                <input
                  type="password"
                  class="vp-input font-mono text-xs"
                  value={cfg.client_secret}
                  placeholder={cfg.client_secret_set ? '••••••••' : 'Enter Client Secret'}
                  onInput={(e) => setCfg({ ...cfg, client_secret: e.currentTarget.value })}
                />
              </div>
            </div>

            <div class="flex items-center justify-between gap-3 pt-1">
              <div class="w-44">
                <label class="block text-xs font-medium mb-1">Sync Interval (minutes)</label>
                <input
                  type="number"
                  min="15"
                  max="1440"
                  class="vp-input font-mono text-xs"
                  value={cfg.sync_interval_minutes}
                  onInput={(e) =>
                    setCfg({ ...cfg, sync_interval_minutes: parseInt(e.currentTarget.value, 10) || 240 })
                  }
                />
              </div>
              <div class="text-right text-[11px] text-black/50 dark:text-white/50">
                <div>Last Sync: {cfg.last_sync_at ? formatDate(cfg.last_sync_at) : 'Never'}</div>
                {cfg.last_error && <div class="text-red-600 dark:text-red-400 truncate max-w-[220px]">{cfg.last_error}</div>}
              </div>
            </div>

            <p class="text-[11px] text-black/45 dark:text-white/45">
              Privacy & footprint note: VulnPulse only stores company-level counts (org, software, device count)—zero individual hostnames or device IDs are saved.
            </p>
          </div>
        </div>

        <div class="vp-card p-5 space-y-4">
          <h2 class="text-sm font-semibold">2. ConnectWise Per-Company Ticketing (Opt-In)</h2>

          <label class="flex items-start gap-2.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(cfg.per_company_tickets)}
              onChange={(e) => setCfg({ ...cfg, per_company_tickets: e.currentTarget.checked })}
              class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
            />
            <span>
              <span class="font-medium block">Enable Opt-In Per-Company ConnectWise Tickets</span>
              <span class="text-[11px] text-black/50 dark:text-white/50">
                When off, VulnPulse creates at most 1 internal SecOps ticket per CVE and shows NinjaOne exposure counts inside the CVE drawer. When on, VulnPulse opens 1 ticket per mapped affected company with affected device count (no device names) so engineers triage in NinjaOne.
              </span>
            </span>
          </label>

          <label class="flex items-start gap-2.5 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(cfg.fallback_to_internal)}
              onChange={(e) => setCfg({ ...cfg, fallback_to_internal: e.currentTarget.checked })}
              class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
            />
            <span>
              <span class="font-medium block">Fallback to Internal Company When 0 Devices Match</span>
              <span class="text-[11px] text-black/50 dark:text-white/50">
                Recommended for firewalls, VMware ESXi, or appliances not inventoried in NinjaOne—falls back to ConnectWise&apos;s default internal company identifier.
              </span>
            </span>
          </label>

          <div class="w-56">
            <label class="block text-xs font-medium mb-1">Max Company Tickets Per CVE</label>
            <input
              type="number"
              min="1"
              max="50"
              class="vp-input font-mono text-xs"
              value={cfg.max_company_tickets_per_cve}
              onInput={(e) => {
                const raw = parseInt(e.currentTarget.value, 10);
                setCfg({
                  ...cfg,
                  max_company_tickets_per_cve: Number.isNaN(raw) ? 10 : Math.max(1, Math.min(50, raw)),
                });
              }}
            />
            <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
              Safety cap preventing one broad Windows/OS KEV from opening more than N company tickets at once.
            </p>
          </div>
        </div>
      </form>

      <div class="vp-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div class="space-y-1.5">
          <h2 class="text-sm font-semibold">3. Cross-Integration Company Mapping</h2>
          <p class="text-[11px] text-black/55 dark:text-white/55 max-w-2xl">
            Manage all NinjaOne organization &rarr; ConnectWise company links, internal company flags, and suggested matches from the shared Company Mapping directory.
          </p>
          <div class="flex flex-wrap items-center gap-2 pt-0.5 text-[11px]">
            <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] font-mono">
              {cfg.org_count || 0} org(s)
            </span>
            <span class="vp-badge bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 font-mono">
              {cfg.mapped_org_count || 0} mapped to CW
            </span>
            <span class="vp-badge bg-amber-500/12 text-amber-800 dark:text-amber-300 font-mono">
              {cfg.internal_org_count || 0} internal
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={() => onOpenMapping?.()}
          class="vp-btn-primary py-1.5 px-4 text-xs shrink-0"
        >
          Open Shared Company Mapping &rarr;
        </button>
      </div>
    </div>
  );
}
