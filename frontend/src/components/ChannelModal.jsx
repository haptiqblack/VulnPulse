import { useEffect, useState } from 'preact/hooks';
import { apiFetch } from '../api';
import { CloseIcon, RefreshIcon } from './Icons';
import { Select } from './Select';

const CW_SELECT_FIELDS = new Set([
  'board_name',
  'priority_name',
  'type_name',
  'subtype_name',
  'item_name',
  'closed_status_name',
  'acknowledged_status_name',
]);

export function ChannelModal({ open, initialChannel, channelTypes, onClose, onSave }) {
  const [channelType, setChannelType] = useState('teams');
  const [name, setName] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [config, setConfig] = useState({});
  const [saving, setSaving] = useState(false);
  const [cwOptions, setCwOptions] = useState(null);
  const [cwLoading, setCwLoading] = useState(false);
  const [cwMessage, setCwMessage] = useState(null);
  const [manualMode, setManualMode] = useState(false);

  useEffect(() => {
    if (!open) return;
    setCwOptions(null);
    setCwMessage(null);
    setManualMode(false);
    if (initialChannel) {
      setChannelType(initialChannel.channel_type);
      setName(initialChannel.name);
      setEnabled(Boolean(initialChannel.enabled));
      setConfig(initialChannel.config || {});
    } else {
      const firstType = channelTypes[0]?.channel_type || 'teams';
      setChannelType(firstType);
      setName('');
      setEnabled(true);
      const defaults = {};
      (channelTypes[0]?.config_fields || []).forEach((f) => {
        if (f.default !== '' && f.default !== undefined) defaults[f.key] = f.default;
      });
      setConfig(defaults);
    }
  }, [initialChannel, open, channelTypes]);

  if (!open) return null;

  const activeMeta = channelTypes.find((t) => t.channel_type === channelType) || channelTypes[0];

  function handleTypeChange(newType) {
    setChannelType(newType);
    setCwOptions(null);
    setCwMessage(null);
    setManualMode(false);
    const meta = channelTypes.find((t) => t.channel_type === newType);
    const defaults = {};
    (meta?.config_fields || []).forEach((f) => {
      if (f.default !== '' && f.default !== undefined) defaults[f.key] = f.default;
    });
    setConfig(defaults);
  }

  async function loadCwOptions(boardOverride, configOverride) {
    const activeCfg = configOverride || config;
    const boardName = boardOverride !== undefined ? boardOverride : (activeCfg.board_name || '');
    setCwLoading(true);
    setCwMessage(null);
    try {
      const data = await apiFetch('/api/channels/connectwise/options', {
        method: 'POST',
        body: JSON.stringify({
          channel_id: initialChannel?.id || null,
          config: activeCfg,
          board_name: boardName,
        }),
      });
      setCwOptions(data);
      setManualMode(false);
      if (data.warnings?.length) {
        setCwMessage({ ok: false, text: data.warnings.join(' ') });
      } else {
        const boardNote = data.selected_board ? ` and statuses/types for "${data.selected_board}"` : '';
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

  function buildCwSelectOptions(field) {
    const val = String(config[field.key] ?? '');
    let rawList = [];
    let emptyLabel = '(None)';
    if (field.key === 'board_name') {
      rawList = cwOptions.boards || [];
      emptyLabel = 'Select a Service Board...';
    } else if (field.key === 'priority_name') {
      rawList = cwOptions.priorities || [];
      emptyLabel = '(Default / None)';
    } else if (field.key === 'type_name') {
      rawList = cwOptions.types || [];
    } else if (field.key === 'subtype_name') {
      rawList = cwOptions.subtypes || [];
    } else if (field.key === 'item_name') {
      rawList = cwOptions.items || [];
    } else if (field.key === 'closed_status_name') {
      rawList = cwOptions.closed_statuses?.length
        ? cwOptions.closed_statuses
        : (cwOptions.statuses || []).map((s) => s.name);
    } else if (field.key === 'acknowledged_status_name') {
      rawList = (cwOptions.statuses || []).map((s) => s.name);
    }

    const opts = [{ value: '', label: emptyLabel }];
    const seen = new Set(['']);
    if (val && !rawList.includes(val)) {
      opts.push({ value: val, label: `${val} (Current)` });
      seen.add(val);
    }
    rawList.forEach((item) => {
      if (item && !seen.has(item)) {
        seen.add(item);
        opts.push({ value: item, label: item });
      }
    });
    return opts;
  }

  const fields = activeMeta?.config_fields || [];
  const sections = [];
  fields.forEach((f) => {
    const secTitle = f.section || '';
    const existing = sections.find((s) => s.title === secTitle);
    if (existing) {
      existing.items.push(f);
    } else {
      sections.push({ title: secTitle, items: [f] });
    }
  });

  function renderFieldControl(field) {
    if (field.type === 'checkbox') {
      return (
        <label class="flex items-center gap-2 text-xs font-medium cursor-pointer">
          <input
            type="checkbox"
            class="rounded border-black/20 dark:border-white/25 text-[#0071E3] focus:ring-[#0071E3]"
            checked={Boolean(config[field.key] ?? field.default ?? false)}
            onChange={(e) => setConfig({ ...config, [field.key]: e.currentTarget.checked })}
          />
          <span>{field.label}</span>
        </label>
      );
    }

    const useCwSelect = channelType === 'connectwise' && cwOptions && !manualMode && CW_SELECT_FIELDS.has(field.key);
    return (
      <>
        <label class="block text-xs font-medium mb-1">
          {field.label} {field.required ? '*' : ''}
        </label>
        {field.type === 'select' ? (
          <Select
            value={config[field.key] ?? field.default ?? ''}
            onChange={(val) => setConfig({ ...config, [field.key]: val })}
            ariaLabel={field.label}
            options={field.options}
          />
        ) : useCwSelect ? (
          <Select
            value={config[field.key] ?? ''}
            ariaLabel={field.label}
            onChange={(val) => {
              const nextCfg = { ...config, [field.key]: val };
              setConfig(nextCfg);
              if (field.key === 'board_name' && val) {
                loadCwOptions(val, nextCfg);
              }
            }}
            options={buildCwSelectOptions(field)}
          />
        ) : (
          <input
            type={field.type === 'number' ? 'number' : field.type === 'password' ? 'password' : 'text'}
            required={field.required && !initialChannel}
            class="vp-input"
            placeholder={field.placeholder || ''}
            value={config[field.key] ?? ''}
            onInput={(e) =>
              setConfig({
                ...config,
                [field.key]: field.type === 'number' ? Number(e.currentTarget.value) : e.currentTarget.value,
              })
            }
          />
        )}
      </>
    );
  }

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    try {
      await onSave({
        name: name.trim(),
        channel_type: channelType,
        enabled,
        config,
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/30 backdrop-blur-[2px] p-4" onClick={onClose}>
      <div class="vp-card w-full max-w-lg p-6 max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div class="flex items-center justify-between pb-3 border-b border-black/[0.06] dark:border-white/[0.08]">
          <h2 class="text-base font-semibold">
            {initialChannel ? 'Edit Notification Channel' : 'Add Notification Channel'}
          </h2>
          <button type="button" onClick={onClose} class="vp-btn-secondary p-1.5 rounded-lg">
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={submit} class="space-y-4 mt-4">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label class="block text-xs font-medium mb-1">Integration Type</label>
              <Select
                value={channelType}
                disabled={Boolean(initialChannel)}
                onChange={handleTypeChange}
                ariaLabel="Integration Type"
                options={channelTypes.map((t) => ({
                  value: t.channel_type,
                  label: t.display_name,
                }))}
              />
            </div>

            <div>
              <label class="block text-xs font-medium mb-1">Channel Name *</label>
              <input
                required
                class="vp-input"
                placeholder="e.g., SecOps Teams"
                value={name}
                onInput={(e) => setName(e.currentTarget.value)}
              />
            </div>
          </div>

          {activeMeta?.description && (
            <p class="text-xs text-black/55 dark:text-white/55">{activeMeta.description}</p>
          )}

          <div class="space-y-4">
            {sections.map((sec, idx) => (
              <div
                key={sec.title || idx}
                class={idx > 0 ? 'pt-3 border-t border-black/[0.06] dark:border-white/[0.08] space-y-3' : 'space-y-3'}
              >
                {(sec.title || (channelType === 'connectwise' && sec.title === 'Ticket Creation Defaults')) && (
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    {sec.title && (
                      <h3 class="text-[11px] font-semibold uppercase tracking-wider text-black/50 dark:text-white/45">
                        {sec.title}
                      </h3>
                    )}
                    {channelType === 'connectwise' && sec.title === 'Ticket Creation Defaults' && (
                      <div class="flex items-center gap-2">
                        {cwOptions && (
                          <button
                            type="button"
                            onClick={() => setManualMode((m) => !m)}
                            class="text-[11px] text-[#0071E3] hover:underline"
                          >
                            {manualMode ? 'Use dropdowns' : 'Switch to manual typing'}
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
                    )}
                  </div>
                )}

                {channelType === 'connectwise' && sec.title === 'Ticket Creation Defaults' && cwMessage && (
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

                {sec.items.map((field) => (
                  <div key={field.key}>
                    {renderFieldControl(field)}
                    {field.help && <p class="text-[11px] text-black/45 dark:text-white/45 mt-1">{field.help}</p>}
                  </div>
                ))}
              </div>
            ))}
          </div>

          <label class="flex items-center gap-2 text-xs font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.currentTarget.checked)}
              class="rounded accent-[#0071E3] w-4 h-4"
            />
            <span>Channel enabled</span>
          </label>

          <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
            <button type="button" onClick={onClose} class="vp-btn-secondary">Cancel</button>
            <button type="submit" disabled={saving} class="vp-btn-primary">
              {saving ? 'Saving...' : initialChannel ? 'Save Channel' : 'Create Channel'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
