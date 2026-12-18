import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ChannelModal } from '../components/ChannelModal';
import { ConfirmModal } from '../components/ConfirmModal';
import { EditIcon, PlusIcon, RefreshIcon, SendIcon, TrashIcon } from '../components/Icons';

const PSA_TYPES = new Set(['connectwise']);
const STATUS_FILTERS = [
  { id: '', label: 'All' },
  { id: 'failed', label: 'Failed' },
  { id: 'sent', label: 'Sent' },
  { id: 'pending_digest', label: 'Pending Digest' },
  { id: 'skipped', label: 'Skipped' },
  { id: 'retried', label: 'Retried' },
  { id: 'dismissed', label: 'Dismissed' },
];

export function ChannelsView({ authStatus = null, initialRoute = null, onToast, onChanged }) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = role === 'admin';
  const canEdit = role === 'admin' || role === 'analyst';
  const [tab, setTab] = useState(!isAdmin ? 'history' : initialRoute?.tab || 'channels'); // channels | history
  const [statusFilter, setStatusFilter] = useState(initialRoute?.status || '');
  const [channels, setChannels] = useState([]);
  const [channelTypes, setChannelTypes] = useState([]);
  const [history, setHistory] = useState([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingChannel, setEditingChannel] = useState(null);
  const [testingId, setTestingId] = useState(null);
  const [retryingId, setRetryingId] = useState(null);
  const [dismissingId, setDismissingId] = useState(null);
  const [confirmDismissAllOpen, setConfirmDismissAllOpen] = useState(false);
  const [dismissingAll, setDismissingAll] = useState(false);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  async function loadAll(activeStatus = statusFilter) {
    const histParams = new URLSearchParams({ limit: '50' });
    if (activeStatus) histParams.set('status', activeStatus);
    const [types, list, hist] = await Promise.all([
      isAdmin ? apiFetch('/api/channels/types') : Promise.resolve([]),
      apiFetch('/api/channels'),
      apiFetch(`/api/alerts?${histParams.toString()}`),
    ]);
    setChannelTypes((types || []).filter((t) => !PSA_TYPES.has(t.channel_type)));
    setChannels((list || []).filter((c) => !PSA_TYPES.has(c.channel_type)));
    setHistory(hist.items || []);
  }

  useEffect(() => {
    if (initialRoute?.nonce) {
      setTab(!isAdmin ? 'history' : initialRoute.tab || 'history');
      setStatusFilter(initialRoute.status || '');
    } else if (!isAdmin) {
      setTab('history');
    }
  }, [initialRoute?.nonce, isAdmin]);

  useEffect(() => {
    loadAll(statusFilter).catch((err) => onToast(err.message, 'error'));
  }, [statusFilter]);

  async function handleSaveChannel(payload) {
    try {
      if (editingChannel) {
        await apiFetch(`/api/channels/${editingChannel.id}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('Channel updated.');
      } else {
        await apiFetch('/api/channels', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('Channel added.');
      }
      setModalOpen(false);
      setEditingChannel(null);
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function handleTest(ch) {
    setTestingId(ch.id);
    try {
      const res = await apiFetch(`/api/channels/${ch.id}/test`, { method: 'POST' });
      onToast(res.detail, res.ok ? 'success' : 'error');
      await loadAll();
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setTestingId(null);
    }
  }

  async function handleRetry(h) {
    setRetryingId(h.id);
    try {
      const res = await apiFetch(`/api/alerts/${h.id}/retry`, { method: 'POST' });
      onToast(res.detail || `Retry status: ${res.status}`, res.ok ? 'success' : 'error');
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Retry failed.', 'error');
    } finally {
      setRetryingId(null);
    }
  }

  async function handleDismiss(h) {
    setDismissingId(h.id);
    try {
      await apiFetch(`/api/alerts/${h.id}/dismiss`, { method: 'POST' });
      onToast(`Dismissed alert for ${h.cve_id}.`);
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Could not dismiss alert.', 'error');
    } finally {
      setDismissingId(null);
    }
  }

  async function confirmDismissAll() {
    setDismissingAll(true);
    try {
      const res = await apiFetch('/api/alerts/dismiss-failed', { method: 'POST' });
      onToast(`Dismissed ${res.dismissed ?? 0} failed alert(s).`);
      setConfirmDismissAllOpen(false);
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message || 'Could not dismiss failed alerts.', 'error');
    } finally {
      setDismissingAll(false);
    }
  }

  async function handleToggle(id) {
    try {
      await apiFetch(`/api/channels/${id}/toggle`, { method: 'PATCH' });
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    }
  }

  async function confirmDeleteChannel() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/channels/${pendingDelete.id}`, { method: 'DELETE' });
      onToast(`Channel "${pendingDelete.name}" removed.`);
      setPendingDelete(null);
      await loadAll();
      onChanged?.();
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setDeleting(false);
    }
  }

  const typeDisplay = (t) => channelTypes.find((m) => m.channel_type === t)?.display_name || t;

  return (
    <div class="space-y-4">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex p-1 rounded-xl bg-black/[0.04] dark:bg-white/[0.06]">
          {isAdmin && (
            <button
              type="button"
              onClick={() => setTab('channels')}
              class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                tab === 'channels' ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
              }`}
            >
              Notification Channels ({channels.length})
            </button>
          )}
          <button
            type="button"
            onClick={() => setTab('history')}
            class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
              tab === 'history' ? 'bg-white dark:bg-[#1E2026] shadow-sm' : 'text-black/60 dark:text-white/60'
            }`}
          >
            Delivery Log ({history.length})
          </button>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={() => {
              setEditingChannel(null);
              setModalOpen(true);
            }}
            class="vp-btn-primary py-1.5 px-3 text-xs"
          >
            <PlusIcon className="w-3.5 h-3.5" />
            <span>Add Channel</span>
          </button>
        )}
      </div>

      {tab === 'channels' && isAdmin ? (
        channels.length === 0 ? (
          <div class="vp-card p-10 text-center">
            <div class="text-sm font-medium">No notification channels configured</div>
            <p class="text-xs text-black/55 dark:text-white/55 mt-1">
              Connect Microsoft Teams, Slack, Discord, Telegram, Generic Webhooks, or SMTP Email. Configure ConnectWise PSA under Settings → Integrations.
            </p>
            <button
              type="button"
              onClick={() => {
                setEditingChannel(null);
                setModalOpen(true);
              }}
              class="vp-btn-primary mt-4"
            >
              Add First Channel
            </button>
          </div>
        ) : (
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            {channels.map((ch) => (
              <div key={ch.id} class="vp-card p-5 flex flex-col justify-between gap-4">
                <div class="flex items-start justify-between gap-3">
                  <div>
                    <div class="text-sm font-semibold">{ch.name}</div>
                    <div class="flex items-center flex-wrap gap-1.5 mt-1.5">
                      <span class="vp-badge bg-[#0071E3]/10 text-[#0071E3] dark:text-[#4DA3FF]">
                        {typeDisplay(ch.channel_type)}
                      </span>
                      {ch.last_test_status && (
                        <span
                          class={`vp-badge ${
                            ch.last_test_status === 'sent'
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-red-500/15 text-red-700 dark:text-red-300'
                          }`}
                        >
                          Last test: {ch.last_test_status}
                        </span>
                      )}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleToggle(ch.id)}
                    class={`w-10 h-6 rounded-full p-0.5 transition shrink-0 ${
                      ch.enabled ? 'bg-[#34C759]' : 'bg-black/20 dark:bg-white/20'
                    }`}
                  >
                    <div class={`w-5 h-5 rounded-full bg-white shadow transition-transform ${ch.enabled ? 'translate-x-4' : 'translate-x-0'}`} />
                  </button>
                </div>

                {ch.last_test_error && (
                  <div class="text-[11px] text-red-600 dark:text-red-400 bg-red-500/10 rounded-lg px-2.5 py-1.5">
                    {ch.last_test_error}
                  </div>
                )}

                <div class="flex items-center justify-between gap-2 pt-3 border-t border-black/[0.06] dark:border-white/[0.08]">
                  <button
                    type="button"
                    disabled={testingId === ch.id}
                    onClick={() => handleTest(ch)}
                    class="vp-btn-secondary py-1.5 px-3 text-xs"
                  >
                    <SendIcon className="w-3.5 h-3.5" />
                    <span>{testingId === ch.id ? 'Sending...' : 'Send Test Alert'}</span>
                  </button>
                  <div class="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingChannel(ch);
                        setModalOpen(true);
                      }}
                      class="vp-btn-secondary py-1.5 px-2 text-xs"
                    >
                      <EditIcon className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setPendingDelete(ch)}
                      class="vp-btn-secondary py-1.5 px-2 text-xs text-red-600"
                    >
                      <TrashIcon className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )
      ) : (
        <div class="space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-1.5">
              {STATUS_FILTERS.map((sf) => (
                <button
                  key={sf.id || 'all'}
                  type="button"
                  onClick={() => setStatusFilter(sf.id)}
                  class={`px-2.5 py-1 rounded-lg text-xs font-medium transition ${
                    statusFilter === sf.id
                      ? 'bg-[#0071E3] text-white'
                      : 'bg-black/[0.05] dark:bg-white/[0.07] text-black/70 dark:text-white/70 hover:bg-black/[0.09] dark:hover:bg-white/[0.11]'
                  }`}
                >
                  {sf.label}
                </button>
              ))}
            </div>

            {canEdit && history.some((h) => h.status === 'failed') && (
              <button
                type="button"
                onClick={() => setConfirmDismissAllOpen(true)}
                class="vp-btn-secondary py-1 px-2.5 text-xs"
              >
                Dismiss All Failed
              </button>
            )}
          </div>

          <div class="vp-card overflow-hidden">
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead>
                  <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                    <th class="py-3 px-4 font-medium">CVE</th>
                    <th class="py-3 px-4 font-medium">Channel</th>
                    <th class="py-3 px-4 font-medium">Stage</th>
                    <th class="py-3 px-4 font-medium">Status</th>
                    <th class="py-3 px-4 font-medium">Detail</th>
                    <th class="py-3 px-4 font-medium">Time</th>
                    <th class="py-3 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                  {history.length === 0 ? (
                    <tr>
                      <td colSpan={7} class="py-8 text-center text-black/50 dark:text-white/50">
                        {statusFilter ? `No "${statusFilter}" deliveries found.` : 'No alerts dispatched yet.'}
                      </td>
                    </tr>
                  ) : (
                    history.map((h) => {
                      const canRetry =
                        canEdit &&
                        (h.status === 'failed' || h.status === 'skipped') &&
                        h.channel_id &&
                        h.stage !== 'blog_post' &&
                        h.stage !== 'test';
                      const canDismiss = canEdit && h.status === 'failed';
                      return (
                        <tr key={h.id}>
                          <td class="py-2.5 px-4 font-mono font-semibold">{h.cve_id}</td>
                          <td class="py-2.5 px-4">{h.channel_name}</td>
                          <td class="py-2.5 px-4">{h.stage}</td>
                          <td class="py-2.5 px-4">
                            <span
                              class={`vp-badge ${
                                h.status === 'sent'
                                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                  : h.status === 'failed'
                                  ? 'bg-red-500/15 text-red-700 dark:text-red-300'
                                  : h.status === 'retried' || h.status === 'dismissed'
                                  ? 'bg-black/[0.08] dark:bg-white/[0.12] text-black/60 dark:text-white/60'
                                  : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              }`}
                            >
                              {h.status}
                            </span>
                          </td>
                          <td class="py-2.5 px-4 max-w-sm truncate text-black/65 dark:text-white/65">{h.detail}</td>
                          <td class="py-2.5 px-4 whitespace-nowrap text-black/50 dark:text-white/50">{formatDate(h.created_at)}</td>
                          <td class="py-2.5 px-4 text-right whitespace-nowrap">
                            <div class="inline-flex items-center gap-1.5">
                              {canRetry && (
                                <button
                                  type="button"
                                  disabled={retryingId === h.id || dismissingId === h.id}
                                  onClick={() => handleRetry(h)}
                                  class="vp-btn-secondary py-1 px-2 text-[11px]"
                                >
                                  <RefreshIcon className={`w-3 h-3 ${retryingId === h.id ? 'animate-spin' : ''}`} />
                                  <span>{retryingId === h.id ? 'Retrying...' : 'Retry'}</span>
                                </button>
                              )}
                              {canDismiss && (
                                <button
                                  type="button"
                                  disabled={dismissingId === h.id || retryingId === h.id}
                                  onClick={() => handleDismiss(h)}
                                  class="vp-btn-secondary py-1 px-2 text-[11px]"
                                >
                                  <span>{dismissingId === h.id ? 'Dismissing...' : 'Dismiss'}</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <ChannelModal
        open={modalOpen}
        initialChannel={editingChannel}
        channelTypes={channelTypes}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveChannel}
      />

      <ConfirmModal
        open={Boolean(pendingDelete)}
        title="Delete Notification Channel"
        message={`Remove "${pendingDelete?.name || ''}"? Alerts will no longer be delivered to this channel.`}
        confirmLabel="Delete Channel"
        danger
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDeleteChannel}
      />

      <ConfirmModal
        open={confirmDismissAllOpen}
        title="Dismiss All Failed Alerts"
        message="Mark all failed delivery log entries as dismissed? This clears active failure alarms while keeping the historical audit rows."
        confirmLabel="Dismiss All"
        busy={dismissingAll}
        onCancel={() => setConfirmDismissAllOpen(false)}
        onConfirm={confirmDismissAll}
      />
    </div>
  );
}
