import { useEffect, useState } from 'preact/hooks';
import { apiFetch } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import { CloseIcon, DownloadIcon, EditIcon, PlusIcon, TrashIcon, UploadIcon } from '../components/Icons';
import { RuleModal } from '../components/RuleModal';

const RECOMMENDED_STACK_RULES = [
  { name: '[HIGH] All CISA KEVs (Actively Exploited)', vendor_keyword: '', product_keyword: '', min_cvss: 0.0, kev_only: true, enabled: true, channel_ids: [] },
  { name: 'Microsoft Core & Server (Critical)', vendor_keyword: 'microsoft', product_keyword: 'windows, exchange, sharepoint, sql server, office, edge, intune, active directory, entra', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'Firewalls & Network Edge (Critical)', vendor_keyword: 'fortinet, cisco, palo alto, sonicwall, sophos', product_keyword: '', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'VPN & Remote Access (Critical)', vendor_keyword: 'ivanti, citrix, connectwise, teamviewer, screenconnect', product_keyword: '', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'Virtualization & NAS Storage (Critical)', vendor_keyword: 'vmware, broadcom, proxmox, synology, qnap', product_keyword: '', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'Backup, RMM & Identity (Critical)', vendor_keyword: 'veeam, datto, kaseya, ninjaone, okta, duo', product_keyword: '', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'Apple & Enterprise Linux (Critical)', vendor_keyword: 'apple, canonical, ubuntu, red hat, debian', product_keyword: 'macos, ios, ipados, linux kernel, openssl, openssh, sudo, glibc', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
  { name: 'Browsers & Workplace Apps (Critical)', vendor_keyword: 'google, mozilla, adobe, zoom', product_keyword: 'chrome, firefox, acrobat, reader, zoom', min_cvss: 8.5, kev_only: false, enabled: true, channel_ids: [] },
];

export function WatchlistView({ authStatus = null, onToast, onChanged }) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const canEdit = role === 'admin' || role === 'analyst';
  const [rules, setRules] = useState([]);
  const [channels, setChannels] = useState([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [importReplace, setImportReplace] = useState(false);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  async function load() {
    const [r, c] = await Promise.all([apiFetch('/api/watchlist'), apiFetch('/api/channels')]);
    setRules(r);
    setChannels(c);
  }

  useEffect(() => {
    load().catch((err) => onToast(err.message, 'error'));
  }, []);

  async function handleSaveRule(payload) {
    try {
      if (editingRule) {
        await apiFetch(`/api/watchlist/${editingRule.id}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('Watchlist rule updated.');
      } else {
        await apiFetch('/api/watchlist', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('Watchlist rule created.');
      }
      setModalOpen(false);
      setEditingRule(null);
      await load();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handleToggle(id) {
    try {
      await apiFetch(`/api/watchlist/${id}/toggle`, { method: 'PATCH' });
      await load();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function confirmDeleteRule() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/watchlist/${pendingDelete.id}`, { method: 'DELETE' });
      onToast(`Rule "${pendingDelete.name}" deleted.`);
      setPendingDelete(null);
      await load();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setDeleting(false);
    }
  }

  async function handleImportSubmit(e) {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/watchlist/import', {
        method: 'POST',
        body: JSON.stringify({ content: importText, replace: importReplace }),
      });
      onToast(`Imported ${res.imported} rule(s).`);
      setImportOpen(false);
      setImportText('');
      await load();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  function handleFileUpload(e) {
    const file = e.currentTarget.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setImportText(String(reader.result || ''));
    reader.readAsText(file);
  }

  async function handleLoadRecommended() {
    const existingNames = new Set(rules.map((r) => r.name));
    const missing = RECOMMENDED_STACK_RULES.filter((r) => !existingNames.has(r.name));
    if (missing.length === 0) {
      onToast('All 8 recommended stack rules are already loaded.');
      return;
    }
    try {
      const res = await apiFetch('/api/watchlist/import', {
        method: 'POST',
        body: JSON.stringify({ rules: missing, replace: false }),
      });
      onToast(`Loaded ${res.imported} recommended KEV + Critical Stack rule(s).`);
      await load();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  return (
    <div class="space-y-4">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="text-xs text-black/60 dark:text-white/60">
          Rules match vendor/product keywords, CVSS thresholds, and CISA KEV status to route alerts.
        </div>
        <div class="flex flex-wrap items-center gap-2">
          {canEdit && (
            <button type="button" onClick={handleLoadRecommended} class="vp-btn-secondary py-1.5 px-3 text-xs">
              <span>Load Recommended Stack</span>
            </button>
          )}
          <a href="/api/watchlist/export?format=json" class="vp-btn-secondary py-1.5 px-3 text-xs">
            <DownloadIcon className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </a>
          <a href="/api/watchlist/export?format=yaml" class="vp-btn-secondary py-1.5 px-3 text-xs">
            <DownloadIcon className="w-3.5 h-3.5" />
            <span>Export YAML</span>
          </a>
          {canEdit && (
            <>
              <button type="button" onClick={() => setImportOpen(true)} class="vp-btn-secondary py-1.5 px-3 text-xs">
                <UploadIcon className="w-3.5 h-3.5" />
                <span>Import</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setEditingRule(null);
                  setModalOpen(true);
                }}
                class="vp-btn-primary py-1.5 px-3 text-xs"
              >
                <PlusIcon className="w-3.5 h-3.5" />
                <span>Add Rule</span>
              </button>
            </>
          )}
        </div>
      </div>

      {rules.length === 0 ? (
        <div class="vp-card p-10 text-center">
          <div class="text-sm font-medium">No watchlist rules configured</div>
          <p class="text-xs text-black/55 dark:text-white/55 mt-1">
            Add your software stack (e.g., Microsoft, Fortinet, VMware, Chrome) or a catch-all CISA KEV rule.
          </p>
          <button
            type="button"
            onClick={() => {
              setEditingRule(null);
              setModalOpen(true);
            }}
            class="vp-btn-primary mt-4"
          >
            Create First Rule
          </button>
        </div>
      ) : (
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          {rules.map((r) => (
            <div key={r.id} class="vp-card p-5 flex flex-col justify-between gap-4">
              <div>
                <div class="flex items-start justify-between gap-3">
                  <div>
                    <div class="text-sm font-semibold">{r.name}</div>
                    <div class="flex flex-wrap gap-1.5 mt-2">
                      {r.vendor_keyword && (
                        <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.08]">Vendor: {r.vendor_keyword}</span>
                      )}
                      {r.product_keyword && (
                        <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.08]">Product: {r.product_keyword}</span>
                      )}
                      <span class="vp-badge bg-blue-500/12 text-blue-700 dark:text-blue-300">
                        CVSS &ge; {r.min_cvss.toFixed(1)}
                      </span>
                      {r.min_blog_sources > 0 && (
                        <span class="vp-badge bg-indigo-500/12 text-indigo-700 dark:text-indigo-300">
                          Trending &ge; {r.min_blog_sources} sources
                        </span>
                      )}
                      {r.kev_only && <span class="vp-badge bg-red-600 text-white">KEV Only</span>}
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={!canEdit}
                    onClick={() => canEdit && handleToggle(r.id)}
                    class={`w-10 h-6 rounded-full p-0.5 transition shrink-0 disabled:opacity-50 ${
                      r.enabled ? 'bg-[#34C759]' : 'bg-black/20 dark:bg-white/20'
                    }`}
                    aria-label="Toggle rule"
                  >
                    <div
                      class={`w-5 h-5 rounded-full bg-white shadow transition-transform ${
                        r.enabled ? 'translate-x-4' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>
              </div>

              <div class="flex items-center justify-between pt-3 border-t border-black/[0.06] dark:border-white/[0.08] text-xs">
                <div class="flex items-center flex-wrap gap-1.5 text-black/50 dark:text-white/50">
                  <span>
                    {r.channel_ids?.length ? `${r.channel_ids.length} targeted channel(s)` : 'All alert channels (excl. PSA)'}
                  </span>
                  {r.channel_ids?.some((cid) =>
                    channels.some((ch) => ch.id === cid && ch.channel_type === 'connectwise'),
                  ) && (
                    <span class="vp-badge bg-amber-500/12 text-amber-700 dark:text-amber-300 border border-amber-500/20">
                      ConnectWise PSA
                    </span>
                  )}
                </div>
                {canEdit && (
                  <div class="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingRule(r);
                        setModalOpen(true);
                      }}
                      class="vp-btn-secondary py-1 px-2 text-xs"
                    >
                      <EditIcon className="w-3.5 h-3.5" />
                    </button>
                    <button type="button" onClick={() => setPendingDelete(r)} class="vp-btn-secondary py-1 px-2 text-xs text-red-600">
                      <TrashIcon className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <RuleModal
        open={modalOpen}
        initialRule={editingRule}
        channels={channels}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveRule}
      />

      {importOpen && (
        <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/30 backdrop-blur-[2px] p-4" onClick={() => setImportOpen(false)}>
          <div class="vp-card w-full max-w-lg p-6" onClick={(e) => e.stopPropagation()}>
            <div class="flex items-center justify-between pb-3 border-b border-black/[0.06] dark:border-white/[0.08]">
              <h2 class="text-base font-semibold">Import Watchlist Rules (JSON / YAML)</h2>
              <button type="button" onClick={() => setImportOpen(false)} class="vp-btn-secondary p-1.5 rounded-lg">
                <CloseIcon className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleImportSubmit} class="space-y-4 mt-4">
              <div>
                <label class="block text-xs font-medium mb-1">Upload File (Optional)</label>
                <input type="file" accept=".json,.yaml,.yml" onChange={handleFileUpload} class="text-xs" />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Paste JSON or YAML</label>
                <textarea
                  required
                  rows={8}
                  class="vp-input font-mono text-xs"
                  placeholder={'rules:\n  - name: Microsoft Critical\n    vendor_keyword: microsoft\n    min_cvss: 8.0'}
                  value={importText}
                  onInput={(e) => setImportText(e.currentTarget.value)}
                />
              </div>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={importReplace}
                  onChange={(e) => setImportReplace(e.currentTarget.checked)}
                  class="rounded accent-[#0071E3]"
                />
                <span>Replace existing rules</span>
              </label>
              <div class="flex justify-end gap-2">
                <button type="button" onClick={() => setImportOpen(false)} class="vp-btn-secondary">Cancel</button>
                <button type="submit" class="vp-btn-primary">Import Rules</button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(pendingDelete)}
        title="Delete Watchlist Rule"
        message={`Remove rule "${pendingDelete?.name || ''}" and re-evaluate matched vulnerabilities?`}
        confirmLabel="Delete Rule"
        danger
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDeleteRule}
      />
    </div>
  );
}
