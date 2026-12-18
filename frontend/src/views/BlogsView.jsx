import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate, safeUrl } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import { FeedModal } from '../components/FeedModal';
import { getVendorBrand, VendorLogo } from '../components/VendorBrand';
import {
  BellIcon,
  EditIcon,
  ExternalIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  SendIcon,
  TrashIcon,
} from '../components/Icons';

export function BlogsView({ authStatus = null, onToast, onSelectCve, refreshKey }) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const canEdit = role === 'admin' || role === 'analyst';
  const [blogs, setBlogs] = useState([]);
  const [articles, setArticles] = useState([]);
  const [articlesLoading, setArticlesLoading] = useState(true);
  const [channels, setChannels] = useState([]);
  const [selectedBlogId, setSelectedBlogId] = useState('');
  const [query, setQuery] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingBlog, setEditingBlog] = useState(null);
  const [pollingId, setPollingId] = useState(null);
  const [pollingAll, setPollingAll] = useState(false);
  const [testingId, setTestingId] = useState(null);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  async function loadBlogs() {
    const [b, ch] = await Promise.all([
      apiFetch('/api/feeds?category=Vendor%20Blog'),
      apiFetch('/api/channels'),
    ]);
    setBlogs(b);
    setChannels(ch);
  }

  async function loadArticles() {
    setArticlesLoading(true);
    try {
      const params = new URLSearchParams({ category: 'Vendor Blog', limit: '60' });
      if (selectedBlogId) params.set('feed_id', selectedBlogId);
      if (query.trim()) params.set('q', query.trim());
      const data = await apiFetch(`/api/feeds/items?${params.toString()}`);
      setArticles(data.items || []);
    } finally {
      setArticlesLoading(false);
    }
  }

  useEffect(() => {
    loadBlogs().catch(() => {});
  }, [refreshKey]);

  useEffect(() => {
    loadArticles().catch(() => {});
  }, [selectedBlogId, query, refreshKey]);

  async function handleSaveBlog(payload) {
    try {
      if (editingBlog) {
        await apiFetch(`/api/feeds/${editingBlog.id}`, { method: 'PUT', body: JSON.stringify(payload) });
        onToast('Vendor blog updated.');
      } else {
        await apiFetch('/api/feeds', { method: 'POST', body: JSON.stringify(payload) });
        onToast('Vendor blog added.');
      }
      setModalOpen(false);
      setEditingBlog(null);
      await Promise.all([loadBlogs(), loadArticles()]);
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handlePollOne(id) {
    setPollingId(id);
    try {
      const res = await apiFetch(`/api/feeds/${id}/poll`, { method: 'POST' });
      const first = res.results?.[0];
      if (first?.status === 'error') {
        onToast(`Feed error: ${first.error}`, 'error');
      } else {
        onToast(`Synced (${first?.items ?? 0} posts, ${first?.alerts_sent ?? 0} alert(s) sent).`);
      }
      await Promise.all([loadBlogs(), loadArticles()]);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setPollingId(null);
    }
  }

  async function handlePollAll() {
    setPollingAll(true);
    try {
      await Promise.all(blogs.filter((b) => b.enabled).map((b) => apiFetch(`/api/feeds/${b.id}/poll`, { method: 'POST' })));
      onToast('Vendor blogs synchronized.');
      await Promise.all([loadBlogs(), loadArticles()]);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setPollingAll(false);
    }
  }

  async function handleToggleNotify(blog) {
    try {
      const updated = await apiFetch(`/api/feeds/${blog.id}/toggle-notify`, { method: 'PATCH' });
      onToast(
        updated.notify_enabled
          ? `Notifications enabled for ${blog.name}.`
          : `Notifications paused for ${blog.name}.`
      );
      await loadBlogs();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handleTestNotify(blog) {
    setTestingId(blog.id);
    try {
      const res = await apiFetch(`/api/feeds/${blog.id}/test-notify`, { method: 'POST' });
      const sent = res.dispatch?.sent ?? 0;
      const failed = res.dispatch?.failed ?? 0;
      if (sent > 0) {
        onToast(`Sent test article notification for ${blog.name} (${sent} channel${sent > 1 ? 's' : ''}).`);
      } else if (failed > 0) {
        onToast('Test article notification failed. Check Settings -> Notifications -> Delivery Log.', 'error');
      } else {
        onToast('No enabled chat/webhook/email channels to notify yet.', 'error');
      }
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setTestingId(null);
    }
  }

  async function confirmDeleteBlog() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/feeds/${pendingDelete.id}`, { method: 'DELETE' });
      onToast(`Vendor blog "${pendingDelete.name}" removed.`);
      if (String(pendingDelete.id) === selectedBlogId) setSelectedBlogId('');
      setPendingDelete(null);
      await Promise.all([loadBlogs(), loadArticles()]);
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div class="space-y-5">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setSelectedBlogId('')}
            class={`px-3 py-1.5 rounded-xl text-xs font-medium transition ${
              selectedBlogId === ''
                ? 'bg-[#0071E3] text-white'
                : 'bg-black/[0.05] dark:bg-white/[0.07] hover:bg-black/[0.09]'
            }`}
          >
            All Vendors
          </button>
          {blogs.map((b) => {
            const brand = getVendorBrand(b.name, b.url);
            const active = selectedBlogId === String(b.id);
            return (
              <button
                key={b.id}
                type="button"
                onClick={() => setSelectedBlogId(String(b.id))}
                class={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium transition ${
                  active
                    ? brand.activePillClass
                    : `bg-black/[0.04] dark:bg-white/[0.06] hover:bg-black/[0.08] dark:hover:bg-white/[0.1] ${brand.textClass}`
                }`}
              >
                <VendorLogo feedId={b.id} name={b.name} url={b.url} size="xs" inverted={active} version={b.icon_version} />
                <span>{b.name}</span>
              </button>
            );
          })}
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <div class="relative w-48">
            <SearchIcon className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
            <input
              type="search"
              class="vp-input pl-8 py-1.5 text-xs"
              placeholder="Search articles..."
              value={query}
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </div>
          {canEdit && (
            <>
              <button type="button" onClick={handlePollAll} disabled={pollingAll} class="vp-btn-secondary py-1.5 px-3 text-xs">
                <RefreshIcon className={`w-3.5 h-3.5 ${pollingAll ? 'animate-spin' : ''}`} />
                <span>{pollingAll ? 'Polling...' : 'Poll Blogs'}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setEditingBlog(null);
                  setModalOpen(true);
                }}
                class="vp-btn-primary py-1.5 px-3 text-xs"
              >
                <PlusIcon className="w-3.5 h-3.5" />
                <span>Add Blog</span>
              </button>
            </>
          )}
        </div>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
        {blogs.map((b) => {
          const brand = getVendorBrand(b.name, b.url);
          return (
            <div key={b.id} class="vp-card overflow-hidden flex flex-col">
              <div class={`h-1 w-full ${brand.barClass}`} />
              <div class="p-4 space-y-3 flex-1 flex flex-col justify-between">
                <div class="flex items-start justify-between gap-2">
                  <div class="flex items-center gap-2.5 min-w-0">
                    <VendorLogo feedId={b.id} name={b.name} url={b.url} size="md" version={b.icon_version} />
                    <div class="min-w-0">
                      <div class={`text-sm font-semibold truncate ${brand.textClass}`}>{b.name}</div>
                      <div class="text-[11px] text-black/50 dark:text-white/50 truncate mt-0.5">
                        {b.item_count} posts • {b.last_polled_at ? formatDate(b.last_polled_at) : 'Not polled yet'}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!canEdit}
                    onClick={() => canEdit && handleToggleNotify(b)}
                    class={`vp-badge shrink-0 transition ${canEdit ? 'cursor-pointer' : 'opacity-70'} ${
                      b.notify_enabled
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25'
                        : 'bg-black/[0.06] text-black/55 dark:bg-white/[0.08] dark:text-white/55'
                    }`}
                    title="Toggle outbound notifications for new posts"
                  >
                    <BellIcon className="w-3 h-3" />
                    <span>{b.notify_enabled ? 'Alerts On' : 'Alerts Off'}</span>
                  </button>
                </div>

                {b.last_error && (
                  <div class="text-[11px] text-red-600 dark:text-red-400 bg-red-500/10 rounded-lg px-2 py-1 truncate" title={b.last_error}>
                    {b.last_error}
                  </div>
                )}

                {canEdit && (
                  <div class="flex items-center justify-between pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
                    <button
                      type="button"
                      disabled={testingId === b.id}
                      onClick={() => handleTestNotify(b)}
                      class="vp-btn-secondary py-1 px-2.5 text-[11px]"
                    >
                      <SendIcon className="w-3 h-3" />
                      <span>{testingId === b.id ? 'Sending...' : 'Test Alert'}</span>
                    </button>
                    <div class="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={pollingId === b.id}
                        onClick={() => handlePollOne(b.id)}
                        class="vp-btn-secondary py-1 px-2 text-xs"
                        title="Poll now"
                      >
                        <RefreshIcon className={`w-3.5 h-3.5 ${pollingId === b.id ? 'animate-spin' : ''}`} />
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setEditingBlog(b);
                          setModalOpen(true);
                        }}
                        class="vp-btn-secondary py-1 px-2 text-xs"
                        title="Edit"
                      >
                        <EditIcon className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setPendingDelete(b)}
                        class="vp-btn-secondary py-1 px-2 text-xs text-red-600"
                        title="Remove"
                      >
                        <TrashIcon className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div class="space-y-3">
        {articlesLoading && articles.length === 0 ? (
          [0, 1, 2, 3].map((i) => (
            <div key={`blog-sk-${i}`} class="vp-card p-5 space-y-2.5">
              <div class="vp-skeleton h-4 w-40" />
              <div class="vp-skeleton h-4 w-3/4" />
              <div class="vp-skeleton h-3 w-full" />
            </div>
          ))
        ) : articles.length === 0 ? (
          <div class="vp-card p-10 text-center text-xs text-black/50 dark:text-white/50">
            No vendor blog posts cached yet. Click <strong>Poll Blogs</strong> above to fetch the latest articles from Sophos, Huntress, and CrowdStrike.
          </div>
        ) : (
          articles.map((item) => {
            const brand = getVendorBrand(item.feed_name, item.link);
            const href = safeUrl(item.link);
            return (
              <div
                key={item.id}
                class="vp-card-list-item p-5 space-y-2 border-l-[3px]"
                style={{ borderLeftColor: brand.colorHex }}
              >
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2">
                    <VendorLogo feedId={item.feed_id} name={item.feed_name} url={item.link} size="sm" version={item.icon_version} />
                    <span class={`vp-badge ${brand.pillClass}`}>{item.feed_name}</span>
                    <span class="text-[11px] text-black/45 dark:text-white/45">
                      {formatDate(item.published_at || item.created_at)}
                    </span>
                  </div>
                  {href && (
                    <a
                      href={href}
                      target="_blank"
                      rel="noopener noreferrer"
                      class={`inline-flex items-center gap-1 text-xs font-medium hover:underline ${brand.textClass}`}
                    >
                      <span>Read Full Article</span>
                      <ExternalIcon className="w-3 h-3" />
                    </a>
                  )}
                </div>

                <div class="text-sm font-semibold">{item.title}</div>
                {item.summary && <p class="text-xs text-black/70 dark:text-white/70 leading-relaxed">{item.summary}</p>}

                {item.cve_ids?.length > 0 && (
                  <div class="flex flex-wrap gap-1.5 pt-1">
                    {item.cve_ids.map((cid) => (
                      <button
                        key={cid}
                        type="button"
                        onClick={() => onSelectCve(cid)}
                        class="vp-badge font-mono bg-red-500/10 text-red-700 dark:text-red-300 hover:bg-red-500/20 transition"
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

      <FeedModal
        open={modalOpen}
        initialFeed={editingBlog}
        channels={channels}
        defaultCategory="Vendor Blog"
        defaultNotify={true}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveBlog}
        onLogoChanged={() => {
          loadBlogs().catch(() => {});
          loadArticles().catch(() => {});
        }}
      />

      <ConfirmModal
        open={Boolean(pendingDelete)}
        title="Remove Vendor Blog"
        message={`Remove "${pendingDelete?.name || ''}" and its cached vendor blog posts?`}
        confirmLabel="Remove Blog"
        danger
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDeleteBlog}
      />
    </div>
  );
}
