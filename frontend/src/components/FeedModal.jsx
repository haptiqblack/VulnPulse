import { useEffect, useState } from 'preact/hooks';
import { apiFetch } from '../api';
import { CloseIcon } from './Icons';
import { Select } from './Select';
import { TagInput } from './TagInput';
import { bustVendorIconCache, VendorLogo } from './VendorBrand';

export function FeedModal({
  open,
  initialFeed,
  channels = [],
  defaultCategory = 'Advisory',
  defaultNotify = false,
  onClose,
  onSave,
  onLogoChanged,
}) {
  const [form, setForm] = useState({
    name: '',
    url: '',
    category: defaultCategory,
    enabled: true,
    notify_enabled: defaultNotify,
    notify_channel_ids: [],
    keyword_filter: '',
  });
  const [saving, setSaving] = useState(false);
  const [logoBusy, setLogoBusy] = useState(false);
  const [logoMsg, setLogoMsg] = useState(null);
  const [logoVer, setLogoVer] = useState('');
  const [hasCustomLogo, setHasCustomLogo] = useState(false);

  useEffect(() => {
    setLogoMsg(null);
    if (initialFeed) {
      setHasCustomLogo(Boolean(initialFeed.has_custom_icon));
      setLogoVer(initialFeed.icon_version || '');
      setForm({
        name: initialFeed.name || '',
        url: initialFeed.url || '',
        category: initialFeed.category || defaultCategory,
        enabled: Boolean(initialFeed.enabled),
        notify_enabled: Boolean(initialFeed.notify_enabled),
        notify_channel_ids: initialFeed.notify_channel_ids || [],
        keyword_filter: initialFeed.keyword_filter || '',
      });
    } else {
      setHasCustomLogo(false);
      setForm({
        name: '',
        url: '',
        category: defaultCategory,
        enabled: true,
        notify_enabled: defaultNotify,
        notify_channel_ids: [],
        keyword_filter: '',
      });
    }
  }, [initialFeed, open, defaultCategory, defaultNotify]);

  if (!open) return null;

  function toggleChannelId(cid) {
    setForm((prev) => {
      const exists = prev.notify_channel_ids.includes(cid);
      return {
        ...prev,
        notify_channel_ids: exists
          ? prev.notify_channel_ids.filter((id) => id !== cid)
          : [...prev.notify_channel_ids, cid],
      };
    });
  }

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    try {
      await onSave(form);
    } finally {
      setSaving(false);
    }
  }

  async function handleLogoUpload(e) {
    const file = e.currentTarget.files?.[0];
    e.currentTarget.value = '';
    if (!file || !initialFeed?.id) return;
    if (file.size > 256 * 1024) {
      setLogoMsg({ ok: false, text: 'Image must be 256 KB or smaller.' });
      return;
    }
    setLogoBusy(true);
    setLogoMsg(null);
    try {
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(new Error('Failed to read image file.'));
        reader.readAsDataURL(file);
      });
      const res = await apiFetch(`/api/feeds/${initialFeed.id}/icon`, {
        method: 'POST',
        body: JSON.stringify({ image_base64: dataUrl }),
      });
      bustVendorIconCache(initialFeed.id);
      setLogoVer(res.icon_version || String(Date.now()));
      setHasCustomLogo(true);
      setLogoMsg({ ok: true, text: 'Custom vendor logo saved.' });
      onLogoChanged?.();
    } catch (err) {
      setLogoMsg({ ok: false, text: err.message || 'Logo upload failed.' });
    } finally {
      setLogoBusy(false);
    }
  }

  async function handleLogoReset() {
    if (!initialFeed?.id) return;
    setLogoBusy(true);
    setLogoMsg(null);
    try {
      await apiFetch(`/api/feeds/${initialFeed.id}/icon`, { method: 'DELETE' });
      bustVendorIconCache(initialFeed.id);
      setLogoVer(String(Date.now()));
      setHasCustomLogo(false);
      setLogoMsg({ ok: true, text: 'Reset to auto-fetched vendor logo.' });
      onLogoChanged?.();
    } catch (err) {
      setLogoMsg({ ok: false, text: err.message || 'Could not reset logo.' });
    } finally {
      setLogoBusy(false);
    }
  }

  return (
    <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/30 backdrop-blur-[2px] p-4" onClick={onClose}>
      <div class="vp-card w-full max-w-lg p-6 max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div class="flex items-center justify-between pb-3 border-b border-black/[0.06] dark:border-white/[0.08]">
          <h2 class="text-base font-semibold">
            {initialFeed ? 'Edit Feed / Blog' : defaultCategory === 'Vendor Blog' ? 'Add Vendor Blog' : 'Add Security Feed'}
          </h2>
          <button type="button" onClick={onClose} class="vp-btn-secondary p-1.5 rounded-lg">
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={submit} class="space-y-4 mt-4">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-xs font-medium mb-1">Feed Name *</label>
              <input
                required
                class="vp-input"
                placeholder="e.g., SentinelOne Labs"
                value={form.name}
                onInput={(e) => setForm({ ...form, name: e.currentTarget.value })}
              />
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Category</label>
              <Select
                value={form.category}
                onChange={(val) => setForm({ ...form, category: val })}
                ariaLabel="Feed Category"
                options={['Vendor Blog', 'Vendor', 'Government', 'News', 'Advisory']}
              />
            </div>
          </div>

          <div>
            <label class="block text-xs font-medium mb-1">RSS / Atom URL *</label>
            <input
              required
              type="url"
              class="vp-input"
              placeholder="https://example.com/blog/feed/"
              value={form.url}
              onInput={(e) => setForm({ ...form, url: e.currentTarget.value })}
            />
          </div>

          <div class="p-3.5 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] space-y-3">
            <label class="flex items-center justify-between gap-2 text-xs font-medium cursor-pointer">
              <span>Send notifications when new posts are published</span>
              <input
                type="checkbox"
                checked={form.notify_enabled}
                onChange={(e) => setForm({ ...form, notify_enabled: e.currentTarget.checked })}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
            </label>

            {form.notify_enabled && (
              <>
                <div>
                  <label class="block text-xs font-medium mb-1">Optional Keyword Filter</label>
                  <TagInput
                    ariaLabel="Optional Keyword Filter"
                    placeholder="ransomware, zero-day, fortinet (leave empty for all posts)"
                    value={form.keyword_filter}
                    onChange={(val) => setForm({ ...form, keyword_filter: val })}
                  />
                  <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                    Existing posts are seeded silently on the first poll; only future posts trigger alerts.
                  </p>
                </div>

                <div>
                  <label class="block text-xs font-medium mb-1">Target Channels</label>
                  <p class="text-[11px] text-black/45 dark:text-white/45 mb-1.5">
                    Leave unchecked to send to all enabled chat, webhook, and email channels (skips ConnectWise PSA).
                  </p>
                  <div class="flex flex-wrap gap-2">
                    {channels.map((ch) => (
                      <label
                        key={ch.id}
                        class={`flex items-center gap-1.5 px-2.5 py-1 rounded-xl text-xs border cursor-pointer transition ${
                          form.notify_channel_ids.includes(ch.id)
                            ? 'border-[#0071E3] bg-[#0071E3]/10 text-[#0071E3]'
                            : 'border-black/10 dark:border-white/10'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={form.notify_channel_ids.includes(ch.id)}
                          onChange={() => toggleChannelId(ch.id)}
                          class="accent-[#0071E3]"
                        />
                        <span>{ch.name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>

          {initialFeed?.id && (
            <div class="p-3.5 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] space-y-2.5">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="flex items-center gap-3">
                  <VendorLogo
                    feedId={initialFeed.id}
                    name={form.name}
                    url={form.url}
                    size="md"
                    version={logoVer}
                  />
                  <div>
                    <div class="text-xs font-medium">Vendor Logo</div>
                    <div class="text-[11px] text-black/50 dark:text-white/50">
                      {hasCustomLogo ? 'Using custom uploaded logo' : 'Auto-fetched site icon (PNG/JPG/WEBP/ICO, max 256 KB)'}
                    </div>
                  </div>
                </div>
                <div class="flex items-center gap-2">
                  <label class="vp-btn-secondary py-1 px-2.5 text-xs cursor-pointer">
                    <span>{logoBusy ? 'Uploading...' : 'Upload Logo'}</span>
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
                      disabled={logoBusy}
                      class="hidden"
                      onChange={handleLogoUpload}
                    />
                  </label>
                  {hasCustomLogo && (
                    <button
                      type="button"
                      disabled={logoBusy}
                      onClick={handleLogoReset}
                      class="vp-btn-secondary py-1 px-2.5 text-xs"
                    >
                      Reset
                    </button>
                  )}
                </div>
              </div>
              {logoMsg && (
                <div
                  class={`text-[11px] px-2.5 py-1 rounded-lg ${
                    logoMsg.ok
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-red-500/10 text-red-700 dark:text-red-300'
                  }`}
                >
                  {logoMsg.text}
                </div>
              )}
            </div>
          )}

          <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
            <button type="button" onClick={onClose} class="vp-btn-secondary">Cancel</button>
            <button type="submit" disabled={saving} class="vp-btn-primary">
              {saving ? 'Saving...' : initialFeed ? 'Save Changes' : 'Add Feed'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
