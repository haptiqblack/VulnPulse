import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate, safeUrl } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import { BellIcon, EditIcon, ExternalIcon, PlusIcon, RefreshIcon, SearchIcon, TrashIcon } from '../components/Icons';
import { FeedModal } from '../components/FeedModal';
import { Select } from '../components/Select';
import { VendorLogo } from '../components/VendorBrand';

export function FeedsView({ authStatus = null, onToast, onSelectCve, refreshKey }) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const canEdit = role === 'admin' || role === 'analyst';
  const [tab, setTab] = useState('items'); // items | manage
  const [feeds, setFeeds] = useState([]);
  const [channels, setChannels] = useState([]);
  const [items, setItems] = useState([]);
  const [itemsLoading, setItemsLoading] = useState(true);
  const [feedFilter, setFeedFilter] = useState('');
  const [query, setQuery] = useState('');
  const [onlyCve, setOnlyCve] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingFeed, setEditingFeed] = useState(null);
  const [pollingId, setPollingId] = useState(null);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  async function loadFeeds() {
    const [data, ch] = await Promise.all([
      apiFetch('/api/feeds?exclude_category=Vendor%20Blog'),
      apiFetch('/api/channels'),
    ]);
    setFeeds(data);
    setChannels(ch);
  }

  async function loadItems() {
    setItemsLoading(true);
    try {
      const params = new URLSearchParams({ limit: '50', exclude_category: 'Vendor Blog' });
      if (feedFilter) params.set('feed_id', feedFilter);
      if (query.trim()) params.set('q', query.trim());
      if (onlyCve) params.set('has_cve', 'true');
      const data = await apiFetch(`/api/feeds/items?${params.toString()}`);
      setItems(data.items || []);
    } finally {
      setItemsLoading(false);
    }
  }

  useEffect(() => {
    loadFeeds().catch(() => {});
  }, [refreshKey]);

  useEffect(() => {
    loadItems().catch(() => {});
  }, [feedFilter, query, onlyCve, refreshKey]);

  async function handleSaveFeed(payload) {
    try {
      if (editingFeed) {
        await apiFetch(`/api/feeds/${editingFeed.id}`, { method: 'PUT', body: JSON.stringify(payload) });
        onToast('Feed updated.');
      } else {
        await apiFetch('/api/feeds', { method: 'POST', body: JSON.stringify(payload) });
        onToast('Feed added.');
      }
      setModalOpen(false);
      setEditingFeed(null);
      await loadFeeds();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handlePollFeed(id) {
    setPollingId(id);
    try {
      const res = await apiFetch(`/api/feeds/${id}/poll`, { method: 'POST' });
      const first = res.results?.[0];
      if (first?.status === 'error') {
        onToast(`Feed error: ${first.error}`, 'error');
      } else {
        onToast(`Feed synced (${first?.items ?? 0} entries checked).`);
      }
      await Promise.all([loadFeeds(), loadItems()]);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setPollingId(null);
    }
  }

  async function handleToggle(id) {
    try {
      await apiFetch(`/api/feeds/${id}/toggle`, { method: 'PATCH' });
      await loadFeeds();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handleToggleNotify(id) {
    try {
      await apiFetch(`/api/feeds/${id}/toggle-notify`, { method: 'PATCH' });
      await loadFeeds();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function confirmDeleteFeed() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/feeds/${pendingDelete.id}`, { method: 'DELETE' });
      onToast(`Feed "${pendingDelete.name}" deleted.`);
      setPendingDelete(null);
      await Promise.all([loadFeeds(), loadItems()]);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div class="space-y-4">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex p-1 rounded-xl bg-black/[0.04] dark:bg-white/[0.06]">
          <button
            type="button"
            onClick={() => setTab('items')}
            class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
              tab === 'items' ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
            }`}
          >
            Latest Advisories
          </button>
          <button
            type="button"
            onClick={() => setTab('manage')}
            class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
              tab === 'manage' ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
            }`}
          >
            Manage Feeds ({feeds.length})
          </button>
        </div>

        {tab === 'items' ? (
          <div class="flex flex-wrap items-center gap-2">
            <div class="relative w-52">
              <SearchIcon className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
              <input
                type="search"
                class="vp-input pl-8 py-1.5 text-xs"
                placeholder="Search advisories or CVE..."
                value={query}
                onInput={(e) => setQuery(e.currentTarget.value)}
              />
            </div>
            <Select
              compact
              className="w-44"
              value={feedFilter}
              onChange={setFeedFilter}
              ariaLabel="Filter by source"
              options={[
                { value: '', label: 'All Sources' },
                ...feeds.map((f) => ({ value: String(f.id), label: f.name })),
              ]}
            />
            <label class="flex items-center gap-1.5 text-xs cursor-pointer px-2">
              <input type="checkbox" checked={onlyCve} onChange={(e) => setOnlyCve(e.currentTarget.checked)} class="accent-[#0071E3]" />
              <span>Has CVE</span>
            </label>
          </div>
        ) : (
          canEdit && (
            <button
              type="button"
              onClick={() => {
                setEditingFeed(null);
                setModalOpen(true);
              }}
              class="vp-btn-primary py-1.5 px-3 text-xs"
            >
              <PlusIcon className="w-3.5 h-3.5" />
              <span>Add Custom Feed</span>
            </button>
          )
        )}
      </div>

      {tab === 'items' ? (
        <div class="space-y-3">
          {itemsLoading && items.length === 0 ? (
            [0, 1, 2, 3].map((i) => (
              <div key={`feed-sk-${i}`} class="vp-card p-4 space-y-2">
                <div class="vp-skeleton h-4 w-36" />
                <div class="vp-skeleton h-4 w-2/3" />
                <div class="vp-skeleton h-3 w-full" />
              </div>
            ))
          ) : items.length === 0 ? (
            <div class="vp-card p-10 text-center text-xs text-black/50 dark:text-white/50">
              No advisory items cached yet. Click <strong>Sync Now</strong> in the top bar or poll a feed from Manage Feeds.
            </div>
          ) : (
            items.map((item) => {
              const href = safeUrl(item.link);
              return (
                <div key={item.id} class="vp-card-list-item p-4 space-y-2">
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex items-center gap-2">
                      <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.08]">{item.feed_name}</span>
                      <span class="text-[11px] text-black/45 dark:text-white/45">{formatDate(item.published_at || item.created_at)}</span>
                    </div>
                    {href && (
                      <a
                        href={href}
                        target="_blank"
                        rel="noopener noreferrer"
                        class="inline-flex items-center gap-1 text-xs text-[#0071E3] hover:underline"
                      >
                        <span>Open</span>
                        <ExternalIcon className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                <div class="text-sm font-medium">{item.title}</div>
                {item.summary && <p class="text-xs text-black/65 dark:text-white/65 leading-relaxed">{item.summary}</p>}
                {item.cve_ids?.length > 0 && (
                  <div class="flex flex-wrap gap-1.5 pt-1">
                    {item.cve_ids.map((cid) => (
                      <button
                        key={cid}
                        type="button"
                        onClick={() => onSelectCve(cid)}
                        class="vp-badge font-mono bg-[#0071E3]/10 text-[#0071E3] hover:bg-[#0071E3]/20 transition"
                      >
                        {cid}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              );
            })
          )}
        </div>
      ) : (
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          {feeds.map((f) => (
            <div key={f.id} class="vp-card p-5 space-y-3">
              <div class="flex items-start justify-between gap-3">
                <div class="flex items-center gap-2.5 min-w-0">
                  <VendorLogo feedId={f.id} name={f.name} url={f.url} size="sm" version={f.icon_version} />
                  <div class="min-w-0">
                    <div class="flex items-center gap-2 flex-wrap">
                      <span class="text-sm font-semibold">{f.name}</span>
                      <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.08]">{f.category}</span>
                      {f.notify_enabled && (
                        <span class="vp-badge bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">Alerts On</span>
                      )}
                    </div>
                    <div class="text-xs text-black/50 dark:text-white/50 truncate mt-1">{f.url}</div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={!canEdit}
                  onClick={() => canEdit && handleToggle(f.id)}
                  class={`w-10 h-6 rounded-full p-0.5 transition shrink-0 disabled:opacity-50 ${
                    f.enabled ? 'bg-[#34C759]' : 'bg-black/20 dark:bg-white/20'
                  }`}
                >
                  <div class={`w-5 h-5 rounded-full bg-white shadow transition-transform ${f.enabled ? 'translate-x-4' : 'translate-x-0'}`} />
                </button>
              </div>

              {f.last_error && (
                <div class="text-[11px] text-red-600 dark:text-red-400 bg-red-500/10 rounded-lg px-2.5 py-1.5">
                  {f.last_error}
                </div>
              )}

              <div class="flex items-center justify-between pt-2 border-t border-black/[0.06] dark:border-white/[0.08] text-xs text-black/50 dark:text-white/50">
                <span>{f.item_count} items • {f.last_polled_at ? formatDate(f.last_polled_at) : 'Never polled'}</span>
                {canEdit && (
                  <div class="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleToggleNotify(f.id)}
                      class={`vp-btn-secondary py-1 px-2 text-xs ${f.notify_enabled ? 'text-emerald-600' : ''}`}
                      title="Toggle notifications"
                    >
                      <BellIcon className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingFeed(f);
                        setModalOpen(true);
                      }}
                      class="vp-btn-secondary py-1 px-2 text-xs"
                      title="Edit feed"
                    >
                      <EditIcon className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={pollingId === f.id}
                      onClick={() => handlePollFeed(f.id)}
                      class="vp-btn-secondary py-1 px-2.5 text-xs"
                    >
                      <RefreshIcon className={`w-3.5 h-3.5 ${pollingId === f.id ? 'animate-spin' : ''}`} />
                      <span>Poll</span>
                    </button>
                    <button type="button" onClick={() => setPendingDelete(f)} class="vp-btn-secondary py-1 px-2 text-xs text-red-600">
                      <TrashIcon className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <FeedModal
        open={modalOpen}
        initialFeed={editingFeed}
        channels={channels}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveFeed}
        onLogoChanged={() => {
          loadFeeds().catch(() => {});
          loadItems().catch(() => {});
        }}
      />

      <ConfirmModal
        open={Boolean(pendingDelete)}
        title="Delete Security Feed"
        message={`Remove feed "${pendingDelete?.name || ''}" and its cached feed items?`}
        confirmLabel="Delete Feed"
        danger
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDeleteFeed}
      />
    </div>
  );
}
