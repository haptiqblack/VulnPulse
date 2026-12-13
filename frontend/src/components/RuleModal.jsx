import { useEffect, useState } from 'preact/hooks';
import { CloseIcon } from './Icons';
import { TagInput } from './TagInput';

const PRESETS = [
  { label: 'All CISA KEVs', name: 'All CISA KEVs', vendor_keyword: '', product_keyword: '', min_cvss: 0, min_blog_sources: 0, kev_only: true },
  { label: 'Trending (3+ Blogs)', name: '[Trending] 3+ Security Sources', vendor_keyword: '', product_keyword: '', min_cvss: 0, min_blog_sources: 3, kev_only: false },
  { label: 'Microsoft Critical', name: 'Microsoft Critical', vendor_keyword: 'microsoft', product_keyword: '', min_cvss: 8.0, min_blog_sources: 0, kev_only: false },
  { label: 'Edge & VPN Appliances', name: 'Network Edge Vendors', vendor_keyword: 'fortinet,palo alto,cisco,ivanti,citrix', product_keyword: '', min_cvss: 7.0, min_blog_sources: 0, kev_only: false },
];

export function RuleModal({ open, initialRule, channels, onClose, onSave }) {
  const [form, setForm] = useState({
    name: '',
    vendor_keyword: '',
    product_keyword: '',
    min_cvss: 0,
    min_blog_sources: 0,
    kev_only: false,
    enabled: true,
    channel_ids: [],
  });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (initialRule) {
      setForm({
        name: initialRule.name || '',
        vendor_keyword: initialRule.vendor_keyword || '',
        product_keyword: initialRule.product_keyword || '',
        min_cvss: initialRule.min_cvss ?? 0,
        min_blog_sources: initialRule.min_blog_sources ?? 0,
        kev_only: Boolean(initialRule.kev_only),
        enabled: Boolean(initialRule.enabled),
        channel_ids: initialRule.channel_ids || [],
      });
    } else {
      setForm({
        name: '',
        vendor_keyword: '',
        product_keyword: '',
        min_cvss: 0,
        min_blog_sources: 0,
        kev_only: false,
        enabled: true,
        channel_ids: [],
      });
    }
  }, [initialRule, open]);

  if (!open) return null;

  function toggleChannelId(cid) {
    setForm((prev) => {
      const exists = prev.channel_ids.includes(cid);
      return {
        ...prev,
        channel_ids: exists ? prev.channel_ids.filter((id) => id !== cid) : [...prev.channel_ids, cid],
      };
    });
  }

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    try {
      await onSave({
        ...form,
        min_cvss: Number(form.min_cvss) || 0,
        min_blog_sources: Math.max(0, Math.min(20, parseInt(form.min_blog_sources, 10) || 0)),
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/30 backdrop-blur-[2px] p-4" onClick={onClose}>
      <div class="vp-card vp-modal-in w-full max-w-xl p-6 max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div class="flex items-center justify-between pb-3 border-b border-black/[0.06] dark:border-white/[0.08]">
          <h2 class="text-base font-semibold">{initialRule ? 'Edit Watchlist Rule' : 'New Watchlist Rule'}</h2>
          <button type="button" onClick={onClose} class="vp-btn-secondary p-1.5 rounded-lg">
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        {!initialRule && (
          <div class="mt-3">
            <div class="text-[11px] text-black/50 dark:text-white/50 mb-1.5">Quick Presets</div>
            <div class="flex flex-wrap gap-1.5">
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setForm((prev) => ({ ...prev, ...p }))}
                  class="px-2.5 py-1 rounded-full text-xs bg-black/[0.05] dark:bg-white/[0.08] hover:bg-[#0071E3]/15 hover:text-[#0071E3] transition"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <form onSubmit={submit} class="space-y-4 mt-4">
          <div>
            <label class="block text-xs font-medium mb-1">Rule Name *</label>
            <input
              required
              class="vp-input"
              placeholder="e.g., Fortinet & Cisco Edge"
              value={form.name}
              onInput={(e) => setForm({ ...form, name: e.currentTarget.value })}
            />
          </div>

          <div class="space-y-3">
            <div>
              <label class="block text-xs font-medium mb-1">Vendor Keywords</label>
              <TagInput
                ariaLabel="Vendor Keywords"
                placeholder="e.g., fortinet, ubiquiti, meraki (press Enter or paste list)"
                value={form.vendor_keyword}
                onChange={(val) => setForm({ ...form, vendor_keyword: val })}
              />
              <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                Type a keyword and press Enter, or paste a comma/newline-separated list. Matches any keyword (OR); leave empty for any.
              </p>
            </div>
            <div>
              <label class="block text-xs font-medium mb-1">Product Keywords</label>
              <TagInput
                ariaLabel="Product Keywords"
                placeholder="e.g., windows, exchange, active directory (press Enter or paste list)"
                value={form.product_keyword}
                onChange={(val) => setForm({ ...form, product_keyword: val })}
              />
              <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
                Type a keyword and press Enter, or paste a comma/newline-separated list. Matches any keyword (OR); leave empty for any.
              </p>
            </div>
          </div>

          <div class="grid grid-cols-2 gap-3 items-center">
            <div>
              <label class="block text-xs font-medium mb-1">Minimum CVSS ({Number(form.min_cvss).toFixed(1)})</label>
              <input
                type="range"
                min="0"
                max="10"
                step="0.5"
                value={form.min_cvss}
                onInput={(e) => setForm({ ...form, min_cvss: parseFloat(e.currentTarget.value) })}
                class="w-full accent-[#0071E3]"
              />
            </div>

            <label class="flex items-center gap-2.5 text-xs font-medium pt-4 cursor-pointer">
              <input
                type="checkbox"
                checked={form.kev_only}
                onChange={(e) => setForm({ ...form, kev_only: e.currentTarget.checked })}
                class="rounded accent-[#0071E3] w-4 h-4"
              />
              <span>Trigger on CISA KEV only</span>
            </label>
          </div>

          <div>
            <label class="block text-xs font-medium mb-1">Min Blog / Feed Sources</label>
            <input
              type="number"
              min="0"
              max="20"
              class="vp-input font-mono w-32"
              value={form.min_blog_sources ?? 0}
              onInput={(e) => {
                const raw = parseInt(e.currentTarget.value, 10);
                setForm({ ...form, min_blog_sources: Number.isNaN(raw) ? 0 : Math.max(0, Math.min(20, raw)) });
              }}
            />
            <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">
              Set to 3 to match any CVE discussed by 3+ distinct security blogs/feeds (even outside your vendor list). 0 = off.
            </p>
          </div>

          <div>
            <label class="block text-xs font-medium mb-1">Target Notification Channels</label>
            <p class="text-[11px] text-black/45 dark:text-white/45 mb-2">
              Leave all unchecked to notify chat, webhook, and email channels. ConnectWise PSA is opt-in only—check it explicitly to allow ticket creation.
            </p>
            {channels.length === 0 ? (
              <div class="text-xs text-black/45 dark:text-white/45 italic">No channels configured yet.</div>
            ) : (
              <div class="flex flex-wrap gap-2">
                {channels.map((ch) => (
                  <label
                    key={ch.id}
                    class={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs border cursor-pointer transition ${
                      form.channel_ids.includes(ch.id)
                        ? 'border-[#0071E3] bg-[#0071E3]/10 text-[#0071E3]'
                        : 'border-black/10 dark:border-white/10'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={form.channel_ids.includes(ch.id)}
                      onChange={() => toggleChannelId(ch.id)}
                      class="accent-[#0071E3]"
                    />
                    <span>
                      {ch.name}
                      {ch.channel_type === 'connectwise' ? ' (PSA)' : ''}
                    </span>
                  </label>
                ))}
              </div>
            )}
          </div>

          <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
            <button type="button" onClick={onClose} class="vp-btn-secondary">Cancel</button>
            <button type="submit" disabled={saving} class="vp-btn-primary">
              {saving ? 'Saving...' : initialRule ? 'Save Changes' : 'Create Rule'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
