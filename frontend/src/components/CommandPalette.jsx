import { useEffect, useRef, useState } from 'preact/hooks';
import { SearchIcon } from './Icons';

const CVE_PATTERN = /^CVE-\d{4}-\d+$/i;

export function CommandPalette({
  open,
  authStatus = null,
  onClose,
  onNavigate,
  onSelectCve,
  onToggleTheme,
  onToggleAnimatedBg,
  onSyncAll,
  darkMode,
  animatedBg,
}) {
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef(null);
  const isAdmin = String(authStatus?.role || 'admin').toLowerCase() === 'admin';

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIdx(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  if (!open) return null;

  const trimmed = query.trim();
  const baseCommands = [
    { id: 'nav-dashboard', group: 'Navigate', label: 'Dashboard', hint: 'Overview & analytics', run: () => onNavigate('dashboard') },
    { id: 'nav-vulns', group: 'Navigate', label: 'Vulnerabilities', hint: 'Browse CVEs & KEVs', run: () => onNavigate('vulnerabilities') },
    { id: 'nav-watchlist', group: 'Navigate', label: 'Watchlist Rules', hint: 'Vendor & product matching', run: () => onNavigate('watchlist') },
    { id: 'nav-blogs', group: 'Navigate', label: 'Vendor Blogs', hint: 'Sophos, Huntress, CrowdStrike', run: () => onNavigate('blogs') },
    { id: 'nav-feeds', group: 'Navigate', label: 'Security Feeds', hint: 'RSS & advisory streams', run: () => onNavigate('feeds') },
    {
      id: 'nav-channels',
      group: 'Settings',
      label: 'Notifications',
      hint: 'Teams, Slack, Discord, Telegram, Email & delivery log',
      run: () => onNavigate('settings', { settingsTab: 'notifications' }),
    },
    {
      id: 'nav-integrations',
      group: 'Settings',
      label: 'Integrations',
      hint: 'ConnectWise PSA & NinjaOne RMM',
      adminOnly: true,
      run: () => onNavigate('settings', { settingsTab: 'integrations' }),
    },
    {
      id: 'nav-settings',
      group: 'Settings',
      label: 'General & Polling',
      hint: 'Intervals, NVD API key & security posture',
      adminOnly: true,
      run: () => onNavigate('settings', { settingsTab: 'general' }),
    },
    {
      id: 'nav-users',
      group: 'Settings',
      label: 'Users & Roles',
      hint: 'Manage accounts & RBAC permissions',
      adminOnly: true,
      run: () => onNavigate('settings', { settingsTab: 'users' }),
    },
    {
      id: 'nav-backups',
      group: 'Settings',
      label: 'Local Backups',
      hint: 'Automated WAL snapshots & retention',
      adminOnly: true,
      run: () => onNavigate('settings', { settingsTab: 'backups' }),
    },
    {
      id: 'nav-audit',
      group: 'Settings',
      label: 'Audit Logs',
      hint: 'Activity & security trail exports',
      adminOnly: true,
      run: () => onNavigate('settings', { settingsTab: 'audit' }),
    },
    {
      id: 'preset-critical-kev',
      group: 'Quick Filters',
      label: 'Show Critical KEVs',
      hint: 'Filter Vulnerabilities → Critical + KEV',
      run: () => onNavigate('vulnerabilities', { kevOnly: true, severity: 'CRITICAL', segment: 'open' }),
    },
    { id: 'act-sync', group: 'Actions', label: 'Sync All Feeds Now', hint: 'Poll KEV, NVD, RSS & ConnectWise', run: () => onSyncAll?.() },
    {
      id: 'act-theme',
      group: 'Appearance',
      label: darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode',
      hint: 'Theme toggle',
      run: () => onToggleTheme?.(),
    },
    {
      id: 'act-bg',
      group: 'Appearance',
      label: animatedBg ? 'Disable Moving Dot Background' : 'Enable Moving Dot Background',
      hint: 'Background canvas toggle',
      run: () => onToggleAnimatedBg?.(),
    },
  ].filter((c) => isAdmin || !c.adminOnly);

  const dynamicItems = [];
  if (trimmed) {
    if (CVE_PATTERN.test(trimmed)) {
      const upper = trimmed.toUpperCase();
      dynamicItems.push({
        id: 'open-cve',
        group: 'Jump',
        label: `Inspect ${upper}`,
        hint: 'Open CVE detail drawer',
        run: () => onSelectCve(upper),
      });
    }
    dynamicItems.push({
      id: 'search-vulns',
      group: 'Search',
      label: `Search Vulnerabilities for "${trimmed}"`,
      hint: 'Filter CVE table',
      run: () => onNavigate('vulnerabilities', { query: trimmed }),
    });
  }

  const qLower = trimmed.toLowerCase();
  const filtered = qLower
    ? [
        ...dynamicItems,
        ...baseCommands.filter(
          (c) =>
            c.label.toLowerCase().includes(qLower) ||
            c.hint.toLowerCase().includes(qLower) ||
            c.group.toLowerCase().includes(qLower),
        ),
      ]
    : baseCommands;

  function executeItem(item) {
    onClose();
    item.run();
  }

  function handleKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length ? (i + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === 'Enter' && filtered[activeIdx]) {
      e.preventDefault();
      executeItem(filtered[activeIdx]);
    }
  }

  return (
    <div
      class="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-black/35 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        class="vp-card vp-modal-in w-full max-w-lg overflow-hidden shadow-2xl"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div class="flex items-center gap-2.5 px-4 py-3 border-b border-black/[0.06] dark:border-white/[0.08]">
          <SearchIcon className="w-4 h-4 text-black/45 dark:text-white/45 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            class="w-full bg-transparent text-sm focus:outline-none placeholder-black/40 dark:placeholder-white/40"
            placeholder="Type a CVE ID, page, or command..."
            value={query}
            onInput={(e) => {
              setQuery(e.currentTarget.value);
              setActiveIdx(0);
            }}
          />
          <kbd class="px-1.5 py-0.5 text-[10px] font-mono rounded bg-black/[0.06] dark:bg-white/[0.1] text-black/55 dark:text-white/55">
            ESC
          </kbd>
        </div>

        <div class="max-h-80 overflow-y-auto p-1.5 space-y-0.5">
          {filtered.length === 0 ? (
            <div class="py-8 text-center text-xs text-black/50 dark:text-white/50">No matching commands.</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => executeItem(item)}
                class={`w-full flex items-center justify-between gap-3 px-3 py-2 rounded-xl text-left text-xs transition ${
                  idx === activeIdx
                    ? 'bg-[#0071E3] text-white'
                    : 'hover:bg-black/[0.04] dark:hover:bg-white/[0.05]'
                }`}
              >
                <div class="min-w-0">
                  <div class="font-medium truncate">{item.label}</div>
                  <div class={`text-[11px] truncate ${idx === activeIdx ? 'text-white/80' : 'text-black/50 dark:text-white/50'}`}>
                    {item.hint}
                  </div>
                </div>
                <span
                  class={`text-[10px] font-medium px-1.5 py-0.5 rounded shrink-0 ${
                    idx === activeIdx
                      ? 'bg-white/20 text-white'
                      : 'bg-black/[0.05] dark:bg-white/[0.08] text-black/55 dark:text-white/55'
                  }`}
                >
                  {item.group}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
