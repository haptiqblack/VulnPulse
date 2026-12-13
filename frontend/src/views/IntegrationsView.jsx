import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ArrowLeftIcon, PlugIcon, PlusIcon, RefreshIcon, SendIcon, TrashIcon } from '../components/Icons';
import { CompanyMappingPanel } from '../components/CompanyMappingPanel';
import { ConfirmModal } from '../components/ConfirmModal';
import { NinjaOneLogo, NinjaOnePanel } from '../components/NinjaOnePanel';
import { Select } from '../components/Select';

const DEFAULTS = {
  title_template: '[{severity}] {cve_id} - {vendor} {product}',
  description_template:
    'CVE: {cve_id}\nCVSS: {cvss} | EPSS: {epss} | CISA KEV: {is_kev}\nMatched Rules: {matched_rules}\nKEV Due Date: {kev_due_date}\nRequired Action: {kev_required_action}\n\nDescription:\n{description}\n\nVulnPulse Link: {vulnpulse_url}\nNVD Link: {nvd_url}',
  initial_internal_note_template: '',
  resolved_note_template: '[VulnPulse] {cve_id} was marked RESOLVED in VulnPulse. Closing linked ticket.',
  ignored_note_template: '[VulnPulse] {cve_id} was marked IGNORED / NOT APPLICABLE in VulnPulse. Closing linked ticket.',
  acknowledged_note_template: '[VulnPulse] {cve_id} was marked ACKNOWLEDGED in VulnPulse.',
  kev_note_template: '[VulnPulse] {cve_id} has been ADDED TO CISA KEV.\nDue Date: {kev_due_date}\nRequired Action: {kev_required_action}',
  blog_mention_note_template: '[VulnPulse] New {feed_name} research mentions {cve_id}:\n{article_title}\n{article_url}\n\n{article_summary}',
};

const SAMPLE_CONTEXT = {
  cve_id: 'CVE-2026-8888',
  severity: 'CRITICAL',
  vendor: 'Fortinet',
  product: 'FortiOS',
  title: 'Unauthenticated Remote Code Execution in Edge Appliance',
  description: 'A heap-based buffer overflow allows remote unauthenticated attackers to execute arbitrary code.',
  cvss: '9.8 (CRITICAL)',
  epss: '91.4%',
  is_kev: 'YES',
  matched_rules: 'Edge Firewalls',
  kev_due_date: '2026-12-30',
  kev_required_action: 'Apply vendor firmware update immediately.',
  vulnpulse_url: 'https://vulnpulse.local/?cve=CVE-2026-8888',
  nvd_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-8888',
  reason: 'Patched to latest firmware across all client gateways.',
  feed_name: 'Huntress Threat Blog',
  feed_category: 'Vendor Blog',
  article_title: 'Active Exploitation Observed Against Edge Appliances',
  article_url: 'https://www.huntress.com/blog/example',
  article_summary: 'Indicators of compromise and remediation guidance.',
};

const PLACEHOLDERS = [
  '{cve_id}',
  '{severity}',
  '{vendor}',
  '{product}',
  '{title}',
  '{cvss}',
  '{epss}',
  '{is_kev}',
  '{matched_rules}',
  '{kev_due_date}',
  '{kev_required_action}',
  '{description}',
  '{vulnpulse_url}',
  '{nvd_url}',
  '{reason}',
  '{feed_name}',
  '{article_title}',
  '{article_url}',
  '{article_summary}',
];

function ConnectWiseLogo({ className = 'w-6 h-6' }) {
  return (
    <img
      src="/integrations/connectwise.svg"
      alt="ConnectWise"
      class={`${className} object-contain`}
      loading="eager"
    />
  );
}

const INTEGRATION_CATALOG = [
  {
    id: 'connectwise',
    name: 'ConnectWise PSA',
    category: 'PSA & Ticketing',
    description: 'Two-way service ticket synchronization, creation-only Type/Subtype/Item defaults, and customizable Discussion & Internal Note templates.',
  },
  {
    id: 'ninjaone',
    name: 'NinjaOne RMM',
    category: 'RMM & Exposure',
    description: 'Cross-reference CVEs against NinjaOne software inventory for per-company affected device counts and opt-in ConnectWise company ticketing.',
  },
];

function renderPreview(template) {
  if (!template) return '';
  return String(template).replace(/\{([a-z_]+)\}/g, (match, key) =>
    Object.prototype.hasOwnProperty.call(SAMPLE_CONTEXT, key) ? SAMPLE_CONTEXT[key] : match,
  );
}

function defaultForm() {
  return {
    id: null,
    name: 'ConnectWise PSA',
    enabled: true,
    last_test_status: null,
    last_test_error: null,
    config: {
      site_url: '',
      company_id: '',
      public_key: '',
      private_key: '',
      client_id: '',
      board_name: '',
      company_identifier: '',
      priority_name: '',
      type_name: '',
      subtype_name: '',
      item_name: '',
      auto_create_mode: 'manual',
      max_tickets_per_poll: 5,
      two_way_sync: true,
      closed_status_name: 'Closed',
      acknowledged_status_name: '',
      close_on_ignored: true,
      post_internal_notes: true,
      append_blog_mentions: false,
      blog_mention_scope: 'blogs_and_advisories',
      company_sync_types: [],
      company_sync_active_only: true,
      company_sync_all_types: false,
      ...DEFAULTS,
    },
  };
}

function channelToForm(ch) {
  const base = defaultForm();
  return {
    id: ch.id,
    name: ch.name || 'ConnectWise PSA',
    enabled: Boolean(ch.enabled),
    last_test_status: ch.last_test_status,
    last_test_error: ch.last_test_error,
    config: {
      ...base.config,
      ...(ch.config || {}),
    },
  };
}

export function IntegrationsView({ stats, onToast, onChanged }) {
  const [connections, setConnections] = useState([]);
  const [ninjaCfg, setNinjaCfg] = useState(null);
  const [companyMapping, setCompanyMapping] = useState(null);
  const [activeTab, setActiveTab] = useState('catalog'); // 'catalog' | 'mapping'
  const [activeIntegration, setActiveIntegration] = useState(null); // null (catalog) | 'connectwise' | 'ninjaone'
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deletingCw, setDeletingCw] = useState(false);
  const [draftEnabled, setDraftEnabled] = useState({});
  const [togglingId, setTogglingId] = useState('');
  const [selectedId, setSelectedId] = useState(null); // number | 'new'
  const [form, setForm] = useState(defaultForm());
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncingCompanies, setSyncingCompanies] = useState(false);
  const [cwOptions, setCwOptions] = useState(null);
  const [cwLoading, setCwLoading] = useState(false);
  const [cwMessage, setCwMessage] = useState(null);
  const [manualMode, setManualMode] = useState(false);

  async function loadConnections(preferredId = null, { silent = false, preserveForm = false } = {}) {
    if (!silent) {
      setLoading(true);
    }
    try {
      const [list, nj, compMap] = await Promise.all([
        apiFetch('/api/channels'),
        apiFetch('/api/integrations/ninjaone').catch(() => null),
        apiFetch('/api/integrations/companies').catch(() => null),
      ]);
      setNinjaCfg(nj);
      setCompanyMapping(compMap);
      const cwList = (Array.isArray(list) ? list : []).filter((c) => c.channel_type === 'connectwise');
      setConnections(cwList);
      if (!preserveForm) {
        if (cwList.length === 0) {
          setSelectedId('new');
          setForm(defaultForm());
        } else {
          const target =
            (preferredId ? cwList.find((c) => c.id === preferredId) : null) ||
            cwList.find((c) => c.id === selectedId) ||
            cwList[0];
          setSelectedId(target.id);
          setForm(channelToForm(target));
        }
      }
    } catch (err) {
      onToast(err.message || 'Failed to load integrations.', 'error');
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    loadConnections();
  }, []);

  function isIntegrationOn(integrationId) {
    if (integrationId === 'connectwise') {
      if (connections.length > 0) {
        return connections.some((c) => Boolean(c.enabled));
      }
      return Boolean(draftEnabled.connectwise);
    }
    if (integrationId === 'ninjaone') {
      if (ninjaCfg?.client_id) {
        return Boolean(ninjaCfg?.enabled);
      }
      return Boolean(draftEnabled.ninjaone);
    }
    return false;
  }

  async function handleCatalogToggle(e, integrationId) {
    e.stopPropagation();
    if (integrationId === 'ninjaone') {
      const currentlyOn = isIntegrationOn('ninjaone');
      if (!ninjaCfg?.client_id) {
        const next = !currentlyOn;
        setDraftEnabled((prev) => ({ ...prev, ninjaone: next }));
        if (!next && activeIntegration === 'ninjaone') setActiveIntegration(null);
        return;
      }
      setTogglingId('ninjaone');
      try {
        const updated = await apiFetch('/api/integrations/ninjaone', {
          method: 'PUT',
          body: JSON.stringify({ ...ninjaCfg, client_secret: undefined, enabled: !currentlyOn }),
        });
        setNinjaCfg(updated);
        setDraftEnabled((prev) => ({ ...prev, ninjaone: false }));
        if (currentlyOn && activeIntegration === 'ninjaone') setActiveIntegration(null);
        onChanged?.();
        onToast(currentlyOn ? 'NinjaOne integration turned off.' : 'NinjaOne integration enabled.');
      } catch (err) {
        onToast(err.message || 'Could not update NinjaOne state.', 'error');
      } finally {
        setTogglingId('');
      }
      return;
    }
    if (integrationId !== 'connectwise') return;

    const currentlyOn = isIntegrationOn(integrationId);
    if (connections.length === 0) {
      const next = !currentlyOn;
      setDraftEnabled((prev) => ({ ...prev, [integrationId]: next }));
      if (!next && activeIntegration === integrationId) {
        setActiveIntegration(null);
      }
      return;
    }

    setTogglingId(integrationId);
    try {
      const toToggle = connections.filter((c) => Boolean(c.enabled) === currentlyOn);
      await Promise.all(
        toToggle.map((c) => apiFetch(`/api/channels/${c.id}/toggle`, { method: 'PATCH' })),
      );
      if (currentlyOn && activeIntegration === integrationId) {
        setActiveIntegration(null);
      }
      await loadConnections();
      onChanged?.();
      onToast(currentlyOn ? 'ConnectWise PSA integration turned off.' : 'ConnectWise PSA integration enabled.');
    } catch (err) {
      onToast(err.message || 'Could not update integration state.', 'error');
    } finally {
      setTogglingId('');
    }
  }

  function openIntegration(integrationId) {
    if (!isIntegrationOn(integrationId)) return;
    setActiveIntegration(integrationId);
    setCwOptions(null);
    setCwMessage(null);
    setManualMode(false);
    if (integrationId === 'connectwise' && connections.length > 0) {
      const target = connections.find((c) => c.enabled) || connections[0];
      setSelectedId(target.id);
      setForm(channelToForm(target));
    }
  }

  function selectConnection(ch) {
    setSelectedId(ch.id);
    setForm(channelToForm(ch));
    setCwOptions(null);
    setCwMessage(null);
    setManualMode(false);
  }

  function startNewConnection() {
    setSelectedId('new');
    setForm(defaultForm());
    setCwOptions(null);
    setCwMessage(null);
    setManualMode(false);
  }

  function updateConfig(key, value) {
    setForm((prev) => ({ ...prev, config: { ...prev.config, [key]: value } }));
  }

  async function loadCwOptions(boardOverride, configOverride) {
    const activeCfg = configOverride || form.config;
    const boardName = boardOverride !== undefined ? boardOverride : activeCfg.board_name || '';
    setCwLoading(true);
    setCwMessage(null);
    try {
      const data = await apiFetch('/api/channels/connectwise/options', {
        method: 'POST',
        body: JSON.stringify({
          channel_id: form.id || null,
          config: activeCfg,
          board_name: boardName,
        }),
      });
      setCwOptions(data);
      setManualMode(false);
      if (data.warnings?.length) {
        setCwMessage({ ok: false, text: data.warnings.join(' ') });
      } else {
        const boardNote = data.selected_board ? ` and options for "${data.selected_board}"` : '';
        setCwMessage({
          ok: true,
          text: `Loaded ${data.boards?.length || 0} ConnectWise board(s)${boardNote}.`,
        });
      }
    } catch (err) {
      setCwMessage({ ok: false, text: err.message || 'Could not load ConnectWise options.' });
    } finally {
      setCwLoading(false);
    }
  }

  function buildSelectOptions(key, rawList, emptyLabel = '(None)') {
    const val = String(form.config[key] ?? '');
    const opts = [{ value: '', label: emptyLabel }];
    const seen = new Set(['']);
    if (val && !(rawList || []).includes(val)) {
      opts.push({ value: val, label: `${val} (Current)` });
      seen.add(val);
    }
    (rawList || []).forEach((item) => {
      if (item && !seen.has(item)) {
        seen.add(item);
        opts.push({ value: item, label: item });
      }
    });
    return opts;
  }

  async function handleSave(e) {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = {
        name: form.name.trim() || 'ConnectWise PSA',
        channel_type: 'connectwise',
        enabled: form.enabled,
        config: form.config,
      };
      let saved;
      if (form.id) {
        saved = await apiFetch(`/api/channels/${form.id}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('ConnectWise integration saved.');
      } else {
        saved = await apiFetch('/api/channels', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('ConnectWise integration created.');
      }
      setDraftEnabled((prev) => ({ ...prev, connectwise: false }));
      await loadConnections(saved.id);
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Failed to save ConnectWise integration.', 'error');
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    if (!form.id) {
      onToast('Save the ConnectWise connection first before testing.', 'error');
      return;
    }
    setTesting(true);
    try {
      const res = await apiFetch(`/api/channels/${form.id}/test`, { method: 'POST' });
      onToast(res.detail, res.ok ? 'success' : 'error');
      setForm((prev) => ({
        ...prev,
        last_test_status: res.status || (res.ok ? 'sent' : 'failed'),
        last_test_error: res.ok ? null : res.detail,
      }));
      await loadConnections(form.id, { silent: true, preserveForm: true });
    } catch (err) {
      onToast(err.message || 'Connection test failed.', 'error');
    } finally {
      setTesting(false);
    }
  }

  async function handleSyncNow() {
    setSyncing(true);
    try {
      const res = await apiFetch('/api/scheduler/trigger/psa_sync', { method: 'POST' });
      const r = res.result || {};
      if (r.errors?.length) {
        onToast(r.errors[0], 'error');
      } else {
        onToast(`ConnectWise sync checked ${r.checked ?? 0} ticket(s), resolved ${r.resolved_cves ?? 0} CVE(s).`);
      }
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Sync failed.', 'error');
    } finally {
      setSyncing(false);
    }
  }

  async function handleSyncCwCompanies() {
    setSyncingCompanies(true);
    try {
      let targetChannelId = form.id;
      if (targetChannelId) {
        await apiFetch(`/api/channels/${targetChannelId}`, {
          method: 'PUT',
          body: JSON.stringify({
            name: form.name.trim() || 'ConnectWise PSA',
            channel_type: 'connectwise',
            enabled: form.enabled,
            config: form.config,
          }),
        });
      } else {
        const created = await apiFetch('/api/channels', {
          method: 'POST',
          body: JSON.stringify({
            name: form.name.trim() || 'ConnectWise PSA',
            channel_type: 'connectwise',
            enabled: form.enabled,
            config: form.config,
          }),
        });
        targetChannelId = created.id;
      }
      const res = await apiFetch('/api/integrations/companies/connectwise/sync', {
        method: 'POST',
        body: JSON.stringify({ channel_id: targetChannelId }),
      });
      onToast(`Synced ${res.synced ?? 0} ConnectWise company(ies).`);
      await loadConnections(targetChannelId);
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'ConnectWise company sync failed.', 'error');
    } finally {
      setSyncingCompanies(false);
    }
  }

  function toggleCwSyncType(typeName) {
    const current = Array.isArray(form.config.company_sync_types) ? form.config.company_sync_types : [];
    const exists = current.some((t) => String(t).toLowerCase() === String(typeName).toLowerCase());
    const next = exists
      ? current.filter((t) => String(t).toLowerCase() !== String(typeName).toLowerCase())
      : [...current, typeName];
    updateConfig('company_sync_types', next);
  }

  async function confirmDeleteConnection() {
    if (!form.id) return;
    setDeletingCw(true);
    try {
      await apiFetch(`/api/channels/${form.id}`, { method: 'DELETE' });
      onToast('ConnectWise integration removed.');
      setCwOptions(null);
      setCwMessage(null);
      setConfirmDeleteOpen(false);
      const remaining = connections.filter((c) => c.id !== form.id);
      if (remaining.length === 0) {
        setDraftEnabled((prev) => ({ ...prev, connectwise: false }));
        setActiveIntegration(null);
      }
      await loadConnections();
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Could not remove integration.', 'error');
    } finally {
      setDeletingCw(false);
    }
  }

  function copyPlaceholder(token) {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(token).then(() => onToast(`Copied ${token}`)).catch(() => {});
    }
  }

  if (loading) {
    return <div class="vp-card p-8 text-center text-xs text-black/50 dark:text-white/50">Loading integrations...</div>;
  }

  const psaJob = stats?.scheduler?.psa_sync;
  const syncedCwCompanies = companyMapping?.cw_companies || [];
  const mappingAttentionCount =
    (companyMapping?.summary?.suggested_count || 0) +
    (companyMapping?.summary?.unmapped_count || 0) +
    (companyMapping?.summary?.stale_count || 0);

  // Catalog view + Shared Company Mapping workspace
  if (!activeIntegration) {
    return (
      <div class="space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="inline-flex items-center gap-1 p-1 rounded-xl bg-black/[0.04] dark:bg-white/[0.06] border border-black/[0.06] dark:border-white/[0.08]">
            <button
              type="button"
              onClick={() => setActiveTab('catalog')}
              class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                activeTab === 'catalog'
                  ? 'bg-white dark:bg-[#1E222B] text-[#111318] dark:text-white shadow-sm'
                  : 'text-black/60 dark:text-white/60 hover:text-black dark:hover:text-white'
              }`}
            >
              Connected Apps ({INTEGRATION_CATALOG.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('mapping')}
              class={`px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition ${
                activeTab === 'mapping'
                  ? 'bg-white dark:bg-[#1E222B] text-[#111318] dark:text-white shadow-sm'
                  : 'text-black/60 dark:text-white/60 hover:text-black dark:hover:text-white'
              }`}
            >
              <span>Company Mapping</span>
              {mappingAttentionCount > 0 && (
                <span class="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-[#0071E3]/15 text-[#0071E3] dark:text-[#60A5FA]">
                  {mappingAttentionCount}
                </span>
              )}
            </button>
          </div>

          {companyMapping?.summary && (
            <div class="flex items-center flex-wrap gap-2 text-[11px] text-black/55 dark:text-white/55 font-mono">
              <span>{companyMapping.summary.cw_company_count || 0} CW companies</span>
              <span>·</span>
              <span>{companyMapping.summary.matched_count || 0}/{companyMapping.summary.ninjaone_org_count || 0} orgs matched</span>
            </div>
          )}
        </div>

        {activeTab === 'mapping' ? (
          <CompanyMappingPanel
            onOpenConnectWise={() => {
              setActiveTab('catalog');
              if (connections.length > 0 || isIntegrationOn('connectwise')) {
                setActiveIntegration('connectwise');
              } else {
                setDraftEnabled((prev) => ({ ...prev, connectwise: true }));
                setActiveIntegration('connectwise');
              }
            }}
            onOpenNinjaOne={() => {
              setActiveTab('catalog');
              setDraftEnabled((prev) => ({ ...prev, ninjaone: true }));
              setActiveIntegration('ninjaone');
            }}
            onToast={onToast}
            onChanged={() => {
              loadConnections(null, { silent: true, preserveForm: true });
              onChanged?.();
            }}
          />
        ) : (
          <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {INTEGRATION_CATALOG.map((item) => {
            const enabled = isIntegrationOn(item.id);
            const configuredCount =
              item.id === 'connectwise'
                ? connections.length
                : item.id === 'ninjaone'
                ? (ninjaCfg?.client_id ? 1 : 0)
                : 0;
            const primaryConn = item.id === 'connectwise' ? connections.find((c) => c.enabled) || connections[0] : null;
            const isBusy = togglingId === item.id;

            return (
              <div
                key={item.id}
                onClick={() => enabled && openIntegration(item.id)}
                class={`vp-card p-5 flex flex-col justify-between gap-4 transition ${
                  enabled ? 'cursor-pointer hover:border-[#0071E3]/45 hover:shadow-md' : 'opacity-80'
                }`}
              >
                <div class="space-y-3">
                  <div class="flex items-start justify-between gap-3">
                    <div class="flex items-center gap-3">
                      {item.id === 'connectwise' ? (
                        <div class="w-10 h-10 rounded-xl flex items-center justify-center shrink-0 bg-white dark:bg-[#1E222B] ring-1 ring-black/[0.06] dark:ring-white/[0.12]">
                          <ConnectWiseLogo className="w-7 h-7" />
                        </div>
                      ) : item.id === 'ninjaone' ? (
                        <div class="w-10 h-10 rounded-xl overflow-hidden flex items-center justify-center shrink-0 ring-1 ring-black/[0.06] dark:ring-white/[0.12]">
                          <NinjaOneLogo className="w-full h-full" />
                        </div>
                      ) : (
                        <div
                          class={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                            enabled
                              ? 'bg-[#0071E3]/12 text-[#0071E3]'
                              : 'bg-black/[0.05] dark:bg-white/[0.07] text-black/45 dark:text-white/45'
                          }`}
                        >
                          <PlugIcon className="w-5 h-5" />
                        </div>
                      )}
                      <div>
                        <div class="text-sm font-semibold">{item.name}</div>
                        <div class="text-[11px] text-black/50 dark:text-white/50">{item.category}</div>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={isBusy}
                      aria-label={`Toggle ${item.name}`}
                      onClick={(e) => handleCatalogToggle(e, item.id)}
                      class={`w-10 h-6 rounded-full p-0.5 transition shrink-0 ${
                        enabled ? 'bg-[#34C759]' : 'bg-black/20 dark:bg-white/20'
                      }`}
                    >
                      <div
                        class={`w-5 h-5 rounded-full bg-white shadow transition-transform ${
                          enabled ? 'translate-x-4' : 'translate-x-0'
                        }`}
                      />
                    </button>
                  </div>

                  <p class="text-xs text-black/60 dark:text-white/60 leading-relaxed">{item.description}</p>
                </div>

                <div class="flex items-center justify-between gap-2 pt-3 border-t border-black/[0.06] dark:border-white/[0.08]">
                  <div class="flex items-center flex-wrap gap-1.5">
                    <span
                      class={`vp-badge ${
                        enabled
                          ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                          : 'bg-black/[0.06] dark:bg-white/[0.08] text-black/55 dark:text-white/55'
                      }`}
                    >
                      {enabled ? (configuredCount > 0 ? 'Active' : 'Enabled — Setup Needed') : 'Off'}
                    </span>
                    {enabled && primaryConn?.config?.board_name && (
                      <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/65 dark:text-white/70">
                        {primaryConn.config.board_name}
                      </span>
                    )}
                    {primaryConn && (
                      <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/65 dark:text-white/70">
                        {primaryConn.config?.auto_create_mode === 'kev_only'
                          ? 'KEVs Only'
                          : primaryConn.config?.auto_create_mode === 'kev_or_trending'
                          ? 'KEVs + Trending'
                          : primaryConn.config?.auto_create_mode === 'routed_rules'
                          ? 'Routed Rules'
                          : 'Manual Only'}
                      </span>
                    )}
                    {item.id === 'ninjaone' && ninjaCfg?.org_count > 0 && (
                      <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/65 dark:text-white/70">
                        {ninjaCfg.org_count} orgs · {ninjaCfg.total_devices} devices
                      </span>
                    )}
                    {item.id === 'ninjaone' && ninjaCfg && (
                      <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/65 dark:text-white/70">
                        {ninjaCfg.per_company_tickets ? 'Per-Company CW' : 'Advisory Only'}
                      </span>
                    )}
                  </div>

                  {enabled ? (
                    <span class="text-xs font-medium text-[#0071E3] dark:text-[#4DA3FF]">Configure &rarr;</span>
                  ) : (
                    <span class="text-[11px] text-black/45 dark:text-white/45">Turn on to configure</span>
                  )}
                </div>
              </div>
            );
          })}
          </div>
        )}
      </div>
    );
  }

  if (activeIntegration === 'ninjaone') {
    return (
      <NinjaOnePanel
        onBack={() => setActiveIntegration(null)}
        onOpenMapping={() => {
          setActiveIntegration(null);
          setActiveTab('mapping');
        }}
        onToast={onToast}
        onChanged={() => {
          setDraftEnabled((prev) => ({ ...prev, ninjaone: false }));
          loadConnections(null, { silent: true, preserveForm: true });
          onChanged?.();
        }}
      />
    );
  }

  // Detail configuration menu for ConnectWise PSA
  const useDropdowns = Boolean(cwOptions && !manualMode);
  const previewTitle = renderPreview((form.config.title_template || '').trim() || DEFAULTS.title_template).slice(0, 100);
  const previewDesc = renderPreview((form.config.description_template || '').trim() || DEFAULTS.description_template);
  const previewInitNote = renderPreview((form.config.initial_internal_note_template || '').trim());

  return (
    <form onSubmit={handleSave} class="space-y-5">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center flex-wrap gap-2.5">
          <button
            type="button"
            onClick={() => setActiveIntegration(null)}
            class="vp-btn-secondary py-1.5 px-2.5 text-xs"
          >
            <ArrowLeftIcon className="w-3.5 h-3.5" />
            <span>Back</span>
          </button>

          <div class="w-8 h-8 rounded-lg bg-white dark:bg-[#1E222B] ring-1 ring-black/[0.06] dark:ring-white/[0.12] flex items-center justify-center">
            <ConnectWiseLogo className="w-6 h-6" />
          </div>
          <div>
            <div class="text-sm font-semibold">ConnectWise PSA</div>
            <div class="text-[11px] text-black/55 dark:text-white/55">
              Two-way ticket synchronization, creation defaults, and customizable templates
            </div>
          </div>

          {connections.length > 0 && (
            <div class="flex items-center flex-wrap gap-1.5 pl-2">
              {connections.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => selectConnection(c)}
                  class={`px-2.5 py-1 rounded-lg text-xs font-medium transition ${
                    selectedId === c.id
                      ? 'bg-[#0071E3] text-white'
                      : 'bg-black/[0.05] dark:bg-white/[0.07] hover:bg-black/[0.09] dark:hover:bg-white/[0.12]'
                  }`}
                >
                  {c.name}
                </button>
              ))}
              <button
                type="button"
                onClick={startNewConnection}
                class={`px-2.5 py-1 rounded-lg text-xs font-medium inline-flex items-center gap-1 transition ${
                  selectedId === 'new'
                    ? 'bg-[#0071E3] text-white'
                    : 'bg-black/[0.05] dark:bg-white/[0.07] hover:bg-black/[0.09] dark:hover:bg-white/[0.12]'
                }`}
              >
                <PlusIcon className="w-3 h-3" />
                <span>Add Connection</span>
              </button>
            </div>
          )}
        </div>

        <div class="flex items-center flex-wrap gap-2">
          {form.id && (
            <>
              <button type="button" disabled={testing} onClick={handleTest} class="vp-btn-secondary py-1.5 px-3 text-xs">
                <SendIcon className="w-3.5 h-3.5" />
                <span>{testing ? 'Testing...' : 'Test Connection'}</span>
              </button>
              <button type="button" disabled={syncing} onClick={handleSyncNow} class="vp-btn-secondary py-1.5 px-3 text-xs">
                <RefreshIcon className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
                <span>{syncing ? 'Syncing...' : 'Sync Tickets Now'}</span>
              </button>
              <button
                type="button"
                onClick={() => setConfirmDeleteOpen(true)}
                class="vp-btn-secondary py-1.5 px-2.5 text-xs text-red-600"
                title="Delete ConnectWise connection"
              >
                <TrashIcon className="w-3.5 h-3.5" />
              </button>
            </>
          )}
          <button type="submit" disabled={saving} class="vp-btn-primary py-1.5 px-4 text-xs">
            {saving ? 'Saving...' : form.id ? 'Save Changes' : 'Create Integration'}
          </button>
        </div>
      </div>

      {form.last_test_error && (
        <div class="vp-card p-3.5 border-red-500/30 bg-red-500/[0.06] text-xs text-red-700 dark:text-red-300">
          Last connection test failed: {form.last_test_error}
        </div>
      )}

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div class="vp-card p-5 space-y-4">
          <div class="flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">1. Connection & Authentication</h2>
            <label class="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.currentTarget.checked })}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
              <span>Enabled</span>
            </label>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-xs font-medium mb-1">Integration Name *</label>
              <input
                required
                class="vp-input"
                value={form.name}
                placeholder="ConnectWise PSA"
                onInput={(e) => setForm({ ...form, name: e.currentTarget.value })}
              />
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">Site URL *</label>
              <input
                required
                class="vp-input"
                value={form.config.site_url || ''}
                placeholder="https://api-na.myconnectwise.net"
                onInput={(e) => updateConfig('site_url', e.currentTarget.value)}
              />
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">Company ID *</label>
              <input
                required
                class="vp-input"
                value={form.config.company_id || ''}
                placeholder="mycompany"
                onInput={(e) => updateConfig('company_id', e.currentTarget.value)}
              />
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">ConnectWise Client ID *</label>
              <input
                required
                class="vp-input"
                value={form.config.client_id || ''}
                onInput={(e) => updateConfig('client_id', e.currentTarget.value)}
              />
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">API Public Key *</label>
              <input
                required
                class="vp-input"
                value={form.config.public_key || ''}
                onInput={(e) => updateConfig('public_key', e.currentTarget.value)}
              />
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">API Private Key *</label>
              <input
                type="password"
                required={!form.id}
                class="vp-input"
                value={form.config.private_key || ''}
                onInput={(e) => updateConfig('private_key', e.currentTarget.value)}
              />
            </div>
          </div>
        </div>

        <div class="vp-card p-5 space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">2. Ticket Creation Defaults</h2>
            <div class="flex items-center gap-2">
              {cwOptions && (
                <button
                  type="button"
                  onClick={() => setManualMode((m) => !m)}
                  class="text-[11px] text-[#0071E3] hover:underline"
                >
                  {manualMode ? 'Use dropdowns' : 'Manual typing'}
                </button>
              )}
              <button
                type="button"
                disabled={cwLoading}
                onClick={() => loadCwOptions()}
                class="vp-btn-secondary py-1 px-2.5 text-[11px] rounded-lg"
              >
                <RefreshIcon className={`w-3 h-3 ${cwLoading ? 'animate-spin' : ''}`} />
                <span>{cwLoading ? 'Loading...' : cwOptions ? 'Refresh CW Options' : 'Load Options from ConnectWise'}</span>
              </button>
            </div>
          </div>

          {cwMessage && (
            <div
              class={`text-[11px] px-2.5 py-1.5 rounded-lg ${
                cwMessage.ok
                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'bg-amber-500/10 text-amber-800 dark:text-amber-300'
              }`}
            >
              {cwMessage.text}
            </div>
          )}

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-xs font-medium mb-1">Service Board Name *</label>
              {useDropdowns ? (
                <Select
                  value={form.config.board_name || ''}
                  ariaLabel="Service Board Name"
                  onChange={(val) => {
                    const nextCfg = { ...form.config, board_name: val };
                    setForm((prev) => ({ ...prev, config: nextCfg }));
                    if (val) loadCwOptions(val, nextCfg);
                  }}
                  options={buildSelectOptions('board_name', cwOptions.boards, 'Select a Service Board...')}
                />
              ) : (
                <input
                  required
                  class="vp-input"
                  value={form.config.board_name || ''}
                  placeholder="Security Operations"
                  onInput={(e) => updateConfig('board_name', e.currentTarget.value)}
                />
              )}
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Ticket Company Identifier *</label>
              {syncedCwCompanies.length > 0 && !manualMode ? (
                <Select
                  searchable
                  searchPlaceholder="Search ConnectWise companies..."
                  value={form.config.company_identifier || ''}
                  ariaLabel="Ticket Company Identifier"
                  onChange={(val) => updateConfig('company_identifier', val)}
                  options={[
                    { value: '', label: 'Select default company...' },
                    ...(form.config.company_identifier &&
                    !syncedCwCompanies.some(
                      (c) => c.identifier.toLowerCase() === String(form.config.company_identifier).toLowerCase(),
                    )
                      ? [{ value: form.config.company_identifier, label: `${form.config.company_identifier} (Current)` }]
                      : []),
                    ...syncedCwCompanies.map((c) => ({
                      value: c.identifier,
                      label: c.name,
                      sublabel: c.identifier,
                    })),
                  ]}
                />
              ) : (
                <input
                  required
                  class="vp-input"
                  value={form.config.company_identifier || ''}
                  placeholder="InternalIT"
                  onInput={(e) => updateConfig('company_identifier', e.currentTarget.value)}
                />
              )}
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Default Priority (Optional)</label>
              {useDropdowns ? (
                <Select
                  value={form.config.priority_name || ''}
                  ariaLabel="Default Priority"
                  onChange={(val) => updateConfig('priority_name', val)}
                  options={buildSelectOptions('priority_name', cwOptions.priorities, '(Default / None)')}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.priority_name || ''}
                  placeholder="Priority 2 - High"
                  onInput={(e) => updateConfig('priority_name', e.currentTarget.value)}
                />
              )}
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Ticket Type (Creation Only)</label>
              {useDropdowns ? (
                <Select
                  value={form.config.type_name || ''}
                  ariaLabel="Ticket Type"
                  onChange={(val) => updateConfig('type_name', val)}
                  options={buildSelectOptions('type_name', cwOptions.types)}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.type_name || ''}
                  placeholder="Security"
                  onInput={(e) => updateConfig('type_name', e.currentTarget.value)}
                />
              )}
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Ticket Subtype (Creation Only)</label>
              {useDropdowns ? (
                <Select
                  value={form.config.subtype_name || ''}
                  ariaLabel="Ticket Subtype"
                  onChange={(val) => updateConfig('subtype_name', val)}
                  options={buildSelectOptions('subtype_name', cwOptions.subtypes)}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.subtype_name || ''}
                  placeholder="Vulnerability"
                  onInput={(e) => updateConfig('subtype_name', e.currentTarget.value)}
                />
              )}
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Ticket Item (Creation Only)</label>
              {useDropdowns ? (
                <Select
                  value={form.config.item_name || ''}
                  ariaLabel="Ticket Item"
                  onChange={(val) => updateConfig('item_name', val)}
                  options={buildSelectOptions('item_name', cwOptions.items)}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.item_name || ''}
                  placeholder="CVE Alert"
                  onInput={(e) => updateConfig('item_name', e.currentTarget.value)}
                />
              )}
            </div>
          </div>

          <div class="pt-4 border-t border-black/[0.06] dark:border-white/[0.08] space-y-3">
            <div>
              <div class="text-xs font-semibold">Ticket Creation Policy (Safety Guardrails)</div>
              <p class="text-[11px] text-black/50 dark:text-white/50 mt-0.5">
                Watchlist rules only trigger ConnectWise when ConnectWise is explicitly checked on that rule. You can always create a ticket manually from any CVE&apos;s detail drawer.
              </p>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div class={form.config.auto_create_mode && form.config.auto_create_mode !== 'manual' ? 'sm:col-span-2' : 'sm:col-span-3'}>
                <label class="block text-xs font-medium mb-1">Auto-Create Ticket Mode</label>
                <Select
                  value={form.config.auto_create_mode || 'manual'}
                  ariaLabel="Auto-Create Ticket Mode"
                  onChange={(val) => updateConfig('auto_create_mode', val)}
                  options={[
                    { value: 'manual', label: 'Manual Only — never auto-create tickets (recommended while testing)' },
                    { value: 'kev_only', label: 'CISA KEVs Only — auto-create only for KEVs on rules routed to ConnectWise' },
                    { value: 'kev_or_trending', label: 'KEVs + Trending Rules — auto-create for CISA KEVs or 3+ blog trending rules routed to ConnectWise' },
                    { value: 'routed_rules', label: 'All Routed Rules — auto-create for any Watchlist Rule with ConnectWise checked' },
                  ]}
                />
              </div>

              {form.config.auto_create_mode && form.config.auto_create_mode !== 'manual' && (
                <div>
                  <label class="block text-xs font-medium mb-1">Max Auto-Tickets Per Poll</label>
                  <input
                    type="number"
                    min="1"
                    max="50"
                    class="vp-input font-mono"
                    value={form.config.max_tickets_per_poll ?? 5}
                    onInput={(e) => {
                      const raw = parseInt(e.currentTarget.value, 10);
                      const clamped = Number.isNaN(raw) ? 5 : Math.max(1, Math.min(50, raw));
                      updateConfig('max_tickets_per_poll', clamped);
                    }}
                  />
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      <div class="vp-card p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold">Company Sync &amp; Type Filter</h2>
            <p class="text-[11px] text-black/50 dark:text-white/50 mt-0.5">
              Choose which ConnectWise Company Types to pull into VulnPulse&apos;s shared Company Mapping directory so prospects or unrelated accounts are excluded.
            </p>
          </div>
          <div class="flex items-center flex-wrap gap-2">
            <button
              type="button"
              disabled={cwLoading}
              onClick={() => loadCwOptions()}
              class="vp-btn-secondary py-1.5 px-3 text-xs"
            >
              <RefreshIcon className={`w-3.5 h-3.5 ${cwLoading ? 'animate-spin' : ''}`} />
              <span>{cwOptions?.company_types ? 'Refresh Company Types' : 'Load Company Types'}</span>
            </button>
            <button
              type="button"
              disabled={syncingCompanies}
              onClick={handleSyncCwCompanies}
              class="vp-btn-primary py-1.5 px-3 text-xs"
            >
              <RefreshIcon className={`w-3.5 h-3.5 ${syncingCompanies ? 'animate-spin' : ''}`} />
              <span>{syncingCompanies ? 'Syncing Companies...' : 'Save & Sync Companies'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveIntegration(null);
                setActiveTab('mapping');
              }}
              class="vp-btn-secondary py-1.5 px-3 text-xs"
            >
              Company Mapping ({syncedCwCompanies.length}) &rarr;
            </button>
          </div>
        </div>

        <div class="space-y-3">
          <div>
            <div class="text-xs font-medium mb-2">ConnectWise Company Types to Sync</div>
            {cwOptions?.company_types?.length > 0 ? (
              <div class="flex flex-wrap gap-2">
                {cwOptions.company_types.map((ct) => {
                  const selected = (form.config.company_sync_types || []).some(
                    (t) => String(t).toLowerCase() === ct.name.toLowerCase(),
                  );
                  return (
                    <label
                      key={ct.id}
                      class={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs cursor-pointer transition ${
                        selected
                          ? 'bg-[#0071E3]/10 border-[#0071E3]/40 text-[#0071E3] dark:text-[#60A5FA] font-medium'
                          : 'bg-black/[0.02] dark:bg-white/[0.03] border-black/[0.08] dark:border-white/[0.1] text-black/75 dark:text-white/75'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={selected}
                        disabled={Boolean(form.config.company_sync_all_types)}
                        onChange={() => toggleCwSyncType(ct.name)}
                        class="rounded accent-[#0071E3] w-3.5 h-3.5"
                      />
                      <span>{ct.name}</span>
                    </label>
                  );
                })}
              </div>
            ) : (
              <div class="flex flex-wrap items-center gap-2 text-xs">
                {(form.config.company_sync_types || []).length > 0 ? (
                  (form.config.company_sync_types || []).map((t) => (
                    <span
                      key={t}
                      class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#0071E3]/10 border border-[#0071E3]/30 text-xs text-[#0071E3] dark:text-[#60A5FA]"
                    >
                      <span>{t}</span>
                      <button
                        type="button"
                        onClick={() => toggleCwSyncType(t)}
                        class="hover:text-red-500 font-bold"
                        aria-label={`Remove ${t}`}
                      >
                        &times;
                      </button>
                    </span>
                  ))
                ) : (
                  <span class="text-[11px] text-black/50 dark:text-white/50">
                    Click <strong>Load Company Types</strong> above to fetch your ConnectWise Company Types (e.g., Client, Internal, Partner).
                  </span>
                )}
              </div>
            )}
          </div>

          <div class="flex flex-wrap items-center gap-5 pt-1 text-xs">
            <label class="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.company_sync_active_only ?? true)}
                onChange={(e) => updateConfig('company_sync_active_only', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
              <span>Exclude inactive &amp; deleted companies</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.company_sync_all_types ?? false)}
                onChange={(e) => updateConfig('company_sync_all_types', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
              <span>Sync all Company Types (ignore filter)</span>
            </label>
            {companyMapping?.connectwise?.last_sync_at && (
              <span class="text-[11px] text-black/50 dark:text-white/50 ml-auto font-mono">
                Last Company Sync: {formatDate(companyMapping.connectwise.last_sync_at)} ({syncedCwCompanies.length} synced)
              </span>
            )}
          </div>
        </div>
      </div>

      <div class="vp-card p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-sm font-semibold">3. Two-Way Sync Rules & Status</h2>
          <div class="text-xs text-black/55 dark:text-white/55">
            Last PSA Sync: <strong>{psaJob?.last_run_at ? formatDate(psaJob.last_run_at) : 'Not run yet'}</strong>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div class="space-y-3">
            <div>
              <label class="block text-xs font-medium mb-1">Closed Ticket Status Name</label>
              {useDropdowns ? (
                <Select
                  value={form.config.closed_status_name || ''}
                  ariaLabel="Closed Ticket Status Name"
                  onChange={(val) => updateConfig('closed_status_name', val)}
                  options={buildSelectOptions(
                    'closed_status_name',
                    cwOptions.closed_statuses?.length
                      ? cwOptions.closed_statuses
                      : (cwOptions.statuses || []).map((s) => s.name),
                  )}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.closed_status_name || ''}
                  placeholder="Closed"
                  onInput={(e) => updateConfig('closed_status_name', e.currentTarget.value)}
                />
              )}
              <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                Applied when a CVE is marked Resolved (or Ignored if enabled) in VulnPulse.
              </p>
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Acknowledged Ticket Status Name (Optional)</label>
              {useDropdowns ? (
                <Select
                  value={form.config.acknowledged_status_name || ''}
                  ariaLabel="Acknowledged Ticket Status Name"
                  onChange={(val) => updateConfig('acknowledged_status_name', val)}
                  options={buildSelectOptions(
                    'acknowledged_status_name',
                    (cwOptions.statuses || []).map((s) => s.name),
                  )}
                />
              ) : (
                <input
                  class="vp-input"
                  value={form.config.acknowledged_status_name || ''}
                  placeholder="In Progress"
                  onInput={(e) => updateConfig('acknowledged_status_name', e.currentTarget.value)}
                />
              )}
            </div>
          </div>

          <div class="space-y-2.5 pt-1">
            <label class="flex items-start gap-2.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.two_way_sync ?? true)}
                onChange={(e) => updateConfig('two_way_sync', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
              />
              <span>
                <span class="font-medium block">Enable Two-Way Status Sync</span>
                <span class="text-[11px] text-black/50 dark:text-white/50">
                  Closing in either VulnPulse or ConnectWise closes the other side. Tickets are never reopened.
                </span>
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.close_on_ignored ?? true)}
                onChange={(e) => updateConfig('close_on_ignored', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
              />
              <span>
                <span class="font-medium block">Close ConnectWise Ticket When Marked Ignored</span>
                <span class="text-[11px] text-black/50 dark:text-white/50">
                  Applies the Closed status and records an internal note indicating the CVE was ignored / not applicable.
                </span>
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.post_internal_notes ?? true)}
                onChange={(e) => updateConfig('post_internal_notes', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
              />
              <span>
                <span class="font-medium block">Post Internal Notes on Status Updates</span>
                <span class="text-[11px] text-black/50 dark:text-white/50">
                  Adds a technician-only internal analysis note explaining status changes and any triage reason.
                </span>
              </span>
            </label>

            <label class="flex items-start gap-2.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(form.config.append_blog_mentions ?? false)}
                onChange={(e) => updateConfig('append_blog_mentions', e.currentTarget.checked)}
                class="rounded accent-[#0071E3] w-4 h-4 mt-0.5"
              />
              <span>
                <span class="font-medium block">Append New Blog / Advisory Mentions to Open Tickets</span>
                <span class="text-[11px] text-black/50 dark:text-white/50">
                  Automatically adds newly discovered research links & summaries as Internal Analysis notes until the ticket closes.
                </span>
              </span>
            </label>

            {Boolean(form.config.append_blog_mentions) && (
              <div class="pl-6">
                <label class="block text-xs font-medium mb-1">Blog Mention Sources</label>
                <Select
                  value={form.config.blog_mention_scope || 'blogs_and_advisories'}
                  ariaLabel="Blog Mention Sources"
                  onChange={(val) => updateConfig('blog_mention_scope', val)}
                  options={[
                    { value: 'vendor_blogs', label: 'Vendor Blogs Only — lowest noise (Sophos, Huntress, CrowdStrike, FortiGuard, etc.)' },
                    { value: 'blogs_and_advisories', label: 'Vendor Blogs + Advisories — excludes News sites (recommended)' },
                    { value: 'all_feeds', label: 'All Enabled Feeds — includes News (BleepingComputer, The Hacker News)' },
                  ]}
                />
              </div>
            )}
          </div>
        </div>
      </div>

      <div class="vp-card p-5 space-y-5">
        <div>
          <h2 class="text-sm font-semibold">4. Ticket Title, Discussion & Internal Note Templates</h2>
          <p class="text-xs text-black/55 dark:text-white/55 mt-0.5">
            Customize what appears in ConnectWise&apos;s client-facing Discussion field versus technician-only Internal Analysis notes. Click any placeholder to copy it:
          </p>
          <div class="flex flex-wrap gap-1.5 mt-2.5">
            {PLACEHOLDERS.map((tok) => (
              <button
                key={tok}
                type="button"
                onClick={() => copyPlaceholder(tok)}
                class="px-2 py-0.5 rounded-md font-mono text-[11px] bg-black/[0.05] dark:bg-white/[0.07] hover:bg-[#0071E3]/15 hover:text-[#0071E3] transition"
              >
                {tok}
              </button>
            ))}
          </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div class="space-y-4">
            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-xs font-medium">Ticket Title (Summary)</label>
                <button
                  type="button"
                  onClick={() => updateConfig('title_template', DEFAULTS.title_template)}
                  class="text-[11px] text-[#0071E3] hover:underline"
                >
                  Reset default
                </button>
              </div>
              <input
                class="vp-input font-mono text-xs"
                value={form.config.title_template ?? DEFAULTS.title_template}
                onInput={(e) => updateConfig('title_template', e.currentTarget.value)}
              />
              <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                Keep <code class="font-mono">{'{cve_id}'}</code> in the title so VulnPulse can detect duplicate tickets. Truncated to 100 chars.
              </p>
            </div>

            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-xs font-medium">Initial Description (Discussion Tab — General Overview)</label>
                <button
                  type="button"
                  onClick={() => updateConfig('description_template', DEFAULTS.description_template)}
                  class="text-[11px] text-[#0071E3] hover:underline"
                >
                  Reset default
                </button>
              </div>
              <textarea
                rows={7}
                class="vp-input font-mono text-xs leading-relaxed"
                value={form.config.description_template ?? DEFAULTS.description_template}
                onInput={(e) => updateConfig('description_template', e.currentTarget.value)}
              />
            </div>

            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-xs font-medium">Initial Internal Note (Technicians Only — Optional)</label>
                {form.config.initial_internal_note_template && (
                  <button
                    type="button"
                    onClick={() => updateConfig('initial_internal_note_template', '')}
                    class="text-[11px] text-[#0071E3] hover:underline"
                  >
                    Clear
                  </button>
                )}
              </div>
              <textarea
                rows={4}
                class="vp-input font-mono text-xs leading-relaxed"
                placeholder="Optional: e.g., Technician Checklist — Verify affected assets, check {vulnpulse_url}, and review KEV due date ({kev_due_date})."
                value={form.config.initial_internal_note_template ?? ''}
                onInput={(e) => updateConfig('initial_internal_note_template', e.currentTarget.value)}
              />
              <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                Leave blank to skip. When set, posted immediately as an Internal Analysis note visible only to technicians.
              </p>
            </div>
          </div>

          <div class="space-y-4">
            <div class="p-4 rounded-2xl bg-black/[0.03] dark:bg-white/[0.04] border border-black/[0.06] dark:border-white/[0.08] space-y-3">
              <div class="text-[11px] font-semibold uppercase tracking-wider text-black/50 dark:text-white/45">
                Live Preview (Sample KEV Ticket)
              </div>
              <div>
                <div class="text-[10px] uppercase tracking-wider text-black/45 dark:text-white/45">Summary ({previewTitle.length}/100)</div>
                <div class="text-xs font-semibold mt-0.5 break-words">{previewTitle}</div>
              </div>
              <div>
                <div class="text-[10px] uppercase tracking-wider text-black/45 dark:text-white/45">Discussion (Initial Description)</div>
                <pre class="mt-1 p-2.5 rounded-xl bg-white/80 dark:bg-black/25 text-[11px] whitespace-pre-wrap font-mono leading-relaxed max-h-40 overflow-y-auto">
                  {previewDesc}
                </pre>
              </div>
              <div>
                <div class="text-[10px] uppercase tracking-wider text-black/45 dark:text-white/45">Internal Analysis Note (Technicians Only)</div>
                {previewInitNote ? (
                  <pre class="mt-1 p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-[11px] whitespace-pre-wrap font-mono leading-relaxed max-h-32 overflow-y-auto">
                    {previewInitNote}
                  </pre>
                ) : (
                  <p class="text-[11px] text-black/45 dark:text-white/45 mt-1 italic">
                    Disabled (leave Initial Internal Note blank to skip posting a technician note on creation).
                  </p>
                )}
              </div>
            </div>

            <div class="space-y-3 pt-1">
              <div class="text-[11px] font-semibold uppercase tracking-wider text-black/50 dark:text-white/45">
                Status & Escalation Internal Notes
              </div>

              {[
                { key: 'resolved_note_template', label: 'When Marked Resolved' },
                { key: 'ignored_note_template', label: 'When Marked Ignored' },
                { key: 'acknowledged_note_template', label: 'When Marked Acknowledged' },
                { key: 'kev_note_template', label: 'When Upgraded to CISA KEV' },
                { key: 'blog_mention_note_template', label: 'When New Blog / Advisory Mentions Open Ticket CVE' },
              ].map((item) => (
                <div key={item.key}>
                  <div class="flex items-center justify-between mb-1">
                    <label class="text-xs font-medium">{item.label}</label>
                    <button
                      type="button"
                      onClick={() => updateConfig(item.key, DEFAULTS[item.key])}
                      class="text-[11px] text-[#0071E3] hover:underline"
                    >
                      Reset
                    </button>
                  </div>
                  <textarea
                    rows={2}
                    class="vp-input font-mono text-xs"
                    value={form.config[item.key] ?? DEFAULTS[item.key]}
                    onInput={(e) => updateConfig(item.key, e.currentTarget.value)}
                  />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <ConfirmModal
        open={confirmDeleteOpen}
        title="Remove ConnectWise Integration"
        message={`Delete connection "${form.name || 'ConnectWise PSA'}"? Historical ticket link references remain in CVE records, but automatic ticket creation and two-way sync for this connection will stop.`}
        confirmLabel="Delete Connection"
        danger
        busy={deletingCw}
        onCancel={() => setConfirmDeleteOpen(false)}
        onConfirm={confirmDeleteConnection}
      />
    </form>
  );
}
