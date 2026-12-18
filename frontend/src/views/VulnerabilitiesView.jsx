import { useEffect, useRef, useState } from 'preact/hooks';
import { apiFetch, formatDate, safeUrl, severityClasses } from '../api';
import { CheckIcon, ChevronDownIcon, ChevronUpIcon, CopyIcon, DownloadIcon, SearchIcon } from '../components/Icons';
import { Select } from '../components/Select';

const DEFAULT_SORT_DIRS = {
  recent: 'desc',
  cve_id: 'desc',
  vendor: 'asc',
  cvss: 'desc',
  epss: 'desc',
  rules: 'desc',
  status: 'asc',
  kev_due: 'asc',
  trending: 'desc',
};

const VALID_LIMITS = new Set([25, 50, 100]);

function loadSavedSort() {
  try {
    const rawSort = localStorage.getItem('vp_vuln_sort') || 'recent';
    const sort = Object.prototype.hasOwnProperty.call(DEFAULT_SORT_DIRS, rawSort) ? rawSort : 'recent';
    const rawDir = localStorage.getItem('vp_vuln_sort_dir');
    const dir = rawDir === 'asc' || rawDir === 'desc' ? rawDir : DEFAULT_SORT_DIRS[sort];
    return { sort, dir };
  } catch {
    return { sort: 'recent', dir: 'desc' };
  }
}

function saveUserSort(sort, dir) {
  try {
    localStorage.setItem('vp_vuln_sort', sort);
    localStorage.setItem('vp_vuln_sort_dir', dir);
  } catch {
    // ignore storage errors
  }
}

function loadSavedLimit() {
  try {
    const n = Number(localStorage.getItem('vp_vuln_limit'));
    return VALID_LIMITS.has(n) ? n : 50;
  } catch {
    return 50;
  }
}

function getKevDueBadge(v) {
  if (!v.is_kev || !v.kev_due_date) return null;
  const parts = String(v.kev_due_date).split('-').map(Number);
  if (parts.length !== 3 || parts.some((p) => Number.isNaN(p))) {
    return {
      label: `Due ${v.kev_due_date}`,
      cls: 'bg-black/[0.05] dark:bg-white/[0.07] text-black/60 dark:text-white/60',
    };
  }
  const due = new Date(parts[0], parts[1] - 1, parts[2]);
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const diffDays = Math.round((due.getTime() - today.getTime()) / 86400000);
  const st = (v.status || '').toLowerCase();
  const active = st !== 'resolved' && st !== 'ignored';
  if (active && diffDays < 0) {
    return {
      label: `Overdue · ${v.kev_due_date}`,
      cls: 'bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/25',
    };
  }
  if (active && diffDays <= 7) {
    return {
      label: diffDays === 0 ? 'Due today' : `Due in ${diffDays}d`,
      cls: 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/25',
    };
  }
  return {
    label: `Due ${v.kev_due_date}`,
    cls: 'bg-black/[0.05] dark:bg-white/[0.07] text-black/60 dark:text-white/60',
  };
}

function vulnStatusClasses(status) {
  switch ((status || '').toLowerCase()) {
    case 'open':
      return 'bg-[#0071E3]/15 text-[#0071E3] dark:text-[#60A5FA]';
    case 'acknowledged':
      return 'bg-amber-500/15 text-amber-800 dark:text-amber-300';
    case 'resolved':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';
    case 'ignored':
      return 'bg-black/[0.06] dark:bg-white/[0.08] text-black/55 dark:text-white/55';
    default:
      return 'bg-black/[0.04] dark:bg-white/[0.06] text-black/45 dark:text-white/45';
  }
}

export function VulnerabilitiesView({
  authStatus = null,
  initialQuery = '',
  initialFilters = null,
  onSelectCve,
  refreshKey,
  onToast,
  onRefreshStats,
}) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const canEdit = role === 'admin' || role === 'analyst';
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState(initialQuery);
  const [segment, setSegment] = useState('open'); // open | matched | all
  const [kevOnly, setKevOnly] = useState(() => {
    try {
      return localStorage.getItem('vp_kev_only') === 'true';
    } catch {
      return false;
    }
  });
  const [activePreset, setActivePreset] = useState(''); // '' | critical_kev | ransomware_kev | unticketed_kev | trending_blogs
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [minCvss, setMinCvss] = useState('');
  const [minBlogMentions, setMinBlogMentions] = useState('');
  const [severity, setSeverity] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [psaFilter, setPsaFilter] = useState('');
  const [sort, setSort] = useState(() => loadSavedSort().sort);
  const [sortDir, setSortDir] = useState(() => loadSavedSort().dir);
  const [limit, setLimit] = useState(() => loadSavedLimit());
  const [offset, setOffset] = useState(0);
  const [copiedCve, setCopiedCve] = useState('');
  const copyTimerRef = useRef(null);
  const [localRefresh, setLocalRefresh] = useState(0);
  const [showBaseline, setShowBaseline] = useState(false);
  const [baselineDays, setBaselineDays] = useState(90);
  const [baselineBeforeDate, setBaselineBeforeDate] = useState('');
  const [baselineTarget, setBaselineTarget] = useState('resolved');
  const [baselinePreview, setBaselinePreview] = useState(null);
  const [baselineBusy, setBaselineBusy] = useState(false);

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
  }, []);

  useEffect(() => {
    setQuery(initialQuery);
    setOffset(0);
  }, [initialQuery]);

  useEffect(() => {
    if (!initialFilters) return;
    setActivePreset('');
    setOffset(0);
    if (initialFilters.reset) {
      const saved = loadSavedSort();
      setSegment('open');
      setStatusFilter('');
      setKevOnly(false);
      setRansomwareOnly(false);
      setMinCvss('');
      setMinBlogMentions('');
      setSeverity('');
      setPsaFilter('');
      setQuery('');
      setSort(saved.sort);
      setSortDir(saved.dir);
    }
    if (initialFilters.severity !== undefined) setSeverity(initialFilters.severity);
    if (initialFilters.status !== undefined) setStatusFilter(initialFilters.status);
    if (initialFilters.kevOnly !== undefined) setKevOnly(Boolean(initialFilters.kevOnly));
    if (initialFilters.segment !== undefined) setSegment(initialFilters.segment);
    if (initialFilters.psaFilter !== undefined) setPsaFilter(initialFilters.psaFilter);
    if (initialFilters.query !== undefined) setQuery(initialFilters.query);
    if (initialFilters.minBlogMentions !== undefined) setMinBlogMentions(initialFilters.minBlogMentions);
    if (initialFilters.sort !== undefined) {
      const s = Object.prototype.hasOwnProperty.call(DEFAULT_SORT_DIRS, initialFilters.sort)
        ? initialFilters.sort
        : 'recent';
      setSort(s);
      setSortDir(
        initialFilters.sortDir === 'asc' || initialFilters.sortDir === 'desc'
          ? initialFilters.sortDir
          : DEFAULT_SORT_DIRS[s],
      );
    }
  }, [initialFilters]);

  function handleColumnSort(colKey) {
    const nextDir = sort === colKey ? (sortDir === 'desc' ? 'asc' : 'desc') : (DEFAULT_SORT_DIRS[colKey] || 'desc');
    setSort(colKey);
    setSortDir(nextDir);
    setOffset(0);
    saveUserSort(colKey, nextDir);
  }

  function handleManualSortChange(val) {
    const nextSort = Object.prototype.hasOwnProperty.call(DEFAULT_SORT_DIRS, val) ? val : 'recent';
    const nextDir = DEFAULT_SORT_DIRS[nextSort];
    setSort(nextSort);
    setSortDir(nextDir);
    setOffset(0);
    saveUserSort(nextSort, nextDir);
  }

  function handleStatusFilterChange(val) {
    setActivePreset('');
    setOffset(0);
    if (segment === 'open') {
      if (val === 'open') {
        setStatusFilter('');
      } else if (val === 'catalog') {
        setSegment('all');
        setStatusFilter('catalog');
      } else {
        setSegment('matched');
        setStatusFilter(val);
      }
      return;
    }
    setStatusFilter(val);
  }

  function handleLimitChange(val) {
    const next = Number(val);
    if (!VALID_LIMITS.has(next)) return;
    setLimit(next);
    setOffset(0);
    try {
      localStorage.setItem('vp_vuln_limit', String(next));
    } catch {
      // ignore storage errors
    }
  }

  function copyCveId(e, cveId) {
    e.stopPropagation();
    const done = () => {
      setCopiedCve(cveId);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopiedCve(''), 1500);
      onToast?.(`Copied ${cveId}`);
    };
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(cveId).then(done).catch(() => onToast?.('Could not copy CVE ID.', 'error'));
    } else {
      onToast?.('Clipboard unavailable.', 'error');
    }
  }

  function toggleKevOnly() {
    const next = !kevOnly;
    setKevOnly(next);
    setActivePreset('');
    setOffset(0);
    try {
      localStorage.setItem('vp_kev_only', next ? 'true' : 'false');
    } catch {
      // ignore storage error
    }
  }

  function applyPreset(presetId) {
    if (activePreset === presetId) {
      clearAllFilters();
      return;
    }
    setActivePreset(presetId);
    setOffset(0);
    setSeverity('');
    setStatusFilter('');
    setRansomwareOnly(false);
    setMinCvss('');
    setMinBlogMentions('');
    setPsaFilter('');

    if (presetId === 'critical_kev') {
      setSegment('open');
      setKevOnly(true);
      setSeverity('CRITICAL');
      setSort('kev_due');
      setSortDir(DEFAULT_SORT_DIRS.kev_due);
    } else if (presetId === 'ransomware_kev') {
      setSegment('open');
      setKevOnly(true);
      setRansomwareOnly(true);
      setSort('kev_due');
      setSortDir(DEFAULT_SORT_DIRS.kev_due);
    } else if (presetId === 'unticketed_kev') {
      setSegment('open');
      setKevOnly(true);
      setPsaFilter('unlinked');
      setSort('cvss');
      setSortDir(DEFAULT_SORT_DIRS.cvss);
    } else if (presetId === 'trending_blogs') {
      setSegment('all');
      setKevOnly(false);
      setMinBlogMentions('1');
      setSort('trending');
      setSortDir(DEFAULT_SORT_DIRS.trending);
    }
  }

  function clearAllFilters() {
    const saved = loadSavedSort();
    setActivePreset('');
    setSegment('open');
    setStatusFilter('');
    setKevOnly(false);
    setRansomwareOnly(false);
    setMinCvss('');
    setMinBlogMentions('');
    setSeverity('');
    setPsaFilter('');
    setQuery('');
    setSort(saved.sort);
    setSortDir(saved.dir);
    setOffset(0);
    try {
      localStorage.setItem('vp_kev_only', 'false');
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    if (!showBaseline) return;
    let active = true;
    setBaselinePreview(null);
    const body = {
      target_status: baselineTarget,
      only_unticketed: true,
      dry_run: true,
      ...(baselineBeforeDate ? { before_date: baselineBeforeDate } : { older_than_days: baselineDays }),
    };
    apiFetch('/api/vulnerabilities/baseline', {
      method: 'POST',
      body: JSON.stringify(body),
    })
      .then((res) => {
        if (active) setBaselinePreview(res);
      })
      .catch(() => {
        if (active) setBaselinePreview(null);
      });
    return () => {
      active = false;
    };
  }, [showBaseline, baselineDays, baselineBeforeDate, baselineTarget, refreshKey, localRefresh]);

  async function applyBaseline() {
    setBaselineBusy(true);
    try {
      const res = await apiFetch('/api/vulnerabilities/baseline', {
        method: 'POST',
        body: JSON.stringify({
          target_status: baselineTarget,
          only_unticketed: true,
          dry_run: false,
          ...(baselineBeforeDate ? { before_date: baselineBeforeDate } : { older_than_days: baselineDays }),
        }),
      });
      onToast?.(
        `Marked ${res.updated ?? 0} watchlist CVE(s) prior to ${res.cutoff_date} as ${res.target_status}.`,
      );
      setShowBaseline(false);
      setLocalRefresh((n) => n + 1);
      onRefreshStats?.();
    } catch (err) {
      onToast?.(err.message || 'Could not baseline backlog.', 'error');
    } finally {
      setBaselineBusy(false);
    }
  }

  const effectiveStatus = segment === 'open' ? 'open' : statusFilter;

  function buildFilterParams() {
    const params = new URLSearchParams({ sort, sort_dir: sortDir });
    if (query.trim()) params.set('q', query.trim());
    if (segment === 'matched') params.set('matched_only', 'true');
    if (kevOnly) params.set('kev_only', 'true');
    if (effectiveStatus) params.set('status', effectiveStatus);
    if (ransomwareOnly) params.set('ransomware_only', 'true');
    if (minCvss) params.set('min_cvss', minCvss);
    if (minBlogMentions) params.set('min_blog_mentions', minBlogMentions);
    if (severity) params.set('severity', severity);
    if (psaFilter) params.set('psa', psaFilter);
    return params;
  }

  useEffect(() => {
    let active = true;
    setLoading(true);
    const params = buildFilterParams();
    params.set('limit', String(limit));
    params.set('offset', String(offset));

    apiFetch(`/api/vulnerabilities?${params.toString()}`)
      .then((res) => {
        if (active) {
          setItems(res.items || []);
          setTotal(res.total || 0);
        }
      })
      .catch(() => {
        if (active) {
          setItems([]);
          setTotal(0);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [query, segment, kevOnly, ransomwareOnly, minCvss, minBlogMentions, severity, effectiveStatus, psaFilter, sort, sortDir, limit, offset, refreshKey, localRefresh]);

  const segments = [
    { id: 'open', label: 'Open Queue' },
    { id: 'matched', label: 'Watchlist (All)' },
    { id: 'all', label: 'Full Catalog' },
  ];

  const presets = [
    { id: 'critical_kev', label: 'Critical KEVs' },
    { id: 'ransomware_kev', label: 'Ransomware KEVs' },
    { id: 'unticketed_kev', label: 'Unticketed KEVs' },
    { id: 'trending_blogs', label: 'Trending in Blogs' },
  ];

  const columns = [
    { key: 'cve_id', label: 'CVE ID' },
    { key: 'vendor', label: 'Vendor / Product' },
    { key: 'cvss', label: 'CVSS' },
    { key: 'epss', label: 'EPSS' },
    { key: 'rules', label: 'Rules' },
    { key: 'status', label: 'Status' },
    { key: 'recent', label: 'Updated' },
  ];

  const exportUrl = `/api/vulnerabilities/export?${buildFilterParams().toString()}`;

  const hasFilters = Boolean(
    activePreset || segment !== 'open' || statusFilter || kevOnly || ransomwareOnly || minCvss || minBlogMentions || severity || psaFilter || query.trim(),
  );

  return (
    <div class="space-y-4">
      <div class="vp-card p-4 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex flex-wrap items-center gap-2.5">
            <div class="inline-flex p-1 rounded-xl bg-black/[0.04] dark:bg-white/[0.06]">
              {segments.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => {
                    setSegment(s.id);
                    if (s.id === 'open') setStatusFilter('');
                    setActivePreset('');
                    setOffset(0);
                  }}
                  class={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                    segment === s.id
                      ? 'bg-white dark:bg-[#1E2026] shadow-sm text-[#1D1D1F] dark:text-white'
                      : 'text-black/60 dark:text-white/60 hover:text-black dark:hover:text-white'
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={toggleKevOnly}
              aria-pressed={kevOnly}
              class={`inline-flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-medium border transition ${
                kevOnly
                  ? 'bg-red-600/15 border-red-600/35 text-red-700 dark:text-red-300'
                  : 'bg-black/[0.03] dark:bg-white/[0.04] border-black/[0.08] dark:border-white/[0.08] text-black/65 dark:text-white/70 hover:bg-black/[0.06]'
              }`}
            >
              <span class={`w-2 h-2 rounded-full ${kevOnly ? 'bg-red-600' : 'bg-black/25 dark:bg-white/25'}`} />
              <span>KEV Only</span>
            </button>
          </div>

          <div class="flex flex-wrap items-center gap-2">
            <div class="relative w-52">
              <SearchIcon className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
              <input
                type="search"
                class="vp-input pl-8 py-1.5 text-xs"
                placeholder="Filter CVE, vendor, product..."
                value={query}
                onInput={(e) => {
                  setQuery(e.currentTarget.value);
                  setOffset(0);
                }}
              />
            </div>

            <Select
              compact
              className="w-36"
              value={severity}
              ariaLabel="Filter by severity"
              onChange={(val) => {
                setSeverity(val);
                setActivePreset('');
                setOffset(0);
              }}
              options={[
                { value: '', label: 'All Severities' },
                { value: 'CRITICAL', label: 'Critical' },
                { value: 'HIGH', label: 'High' },
                { value: 'MEDIUM', label: 'Medium' },
                { value: 'LOW', label: 'Low' },
                { value: 'UNKNOWN', label: 'Unknown' },
              ]}
            />

            <Select
              compact
              className="w-36"
              value={effectiveStatus}
              ariaLabel="Filter by status"
              onChange={handleStatusFilterChange}
              options={[
                { value: '', label: 'All Statuses' },
                { value: 'open', label: 'Open' },
                { value: 'acknowledged', label: 'Acknowledged' },
                { value: 'resolved', label: 'Resolved' },
                { value: 'ignored', label: 'Ignored' },
                { value: 'catalog', label: 'Catalog' },
              ]}
            />

            <Select
              compact
              className="w-36"
              value={psaFilter}
              ariaLabel="Filter by ConnectWise ticket"
              onChange={(val) => {
                setPsaFilter(val);
                setActivePreset('');
                setOffset(0);
              }}
              options={[
                { value: '', label: 'All Tickets' },
                { value: 'linked', label: 'Has CW Ticket' },
                { value: 'open_ticket', label: 'Open CW Ticket' },
                { value: 'unlinked', label: 'No CW Ticket' },
              ]}
            />

            <Select
              compact
              className="w-48"
              value={sort}
              ariaLabel="Sort vulnerabilities"
              onChange={handleManualSortChange}
              options={[
                { value: 'recent', label: 'Sort: Most Recent' },
                { value: 'cvss', label: 'Sort: Highest CVSS' },
                { value: 'epss', label: 'Sort: Highest EPSS' },
                { value: 'kev_due', label: 'Sort: KEV Due Date' },
                { value: 'trending', label: 'Sort: Trending in Blogs' },
                { value: 'cve_id', label: 'Sort: CVE ID' },
                { value: 'vendor', label: 'Sort: Vendor / Product' },
                { value: 'rules', label: 'Sort: Matched Rules' },
                { value: 'status', label: 'Sort: Status' },
              ]}
            />
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-1.5 pt-2 border-t border-black/[0.05] dark:border-white/[0.06]">
          <span class="text-[11px] font-medium text-black/45 dark:text-white/45 mr-1">Quick Presets:</span>
          {presets.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => applyPreset(p.id)}
              class={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition ${
                activePreset === p.id
                  ? 'bg-[#0071E3] text-white'
                  : 'bg-black/[0.04] dark:bg-white/[0.06] text-black/70 dark:text-white/75 hover:bg-black/[0.08] dark:hover:bg-white/[0.12]'
              }`}
            >
              {p.label}
            </button>
          ))}
          <div class="ml-auto flex items-center gap-2">
            {hasFilters && (
              <button
                type="button"
                onClick={clearAllFilters}
                class="text-[11px] text-[#0071E3] hover:underline mr-1"
              >
                Reset filters
              </button>
            )}
            <a
              href={exportUrl}
              class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium border border-black/[0.08] dark:border-white/[0.1] text-black/65 dark:text-white/70 hover:bg-black/[0.05] dark:hover:bg-white/[0.08] transition"
            >
              <DownloadIcon className="w-3 h-3" />
              <span>Export CSV</span>
            </a>
            {canEdit && (
              <button
                type="button"
                onClick={() => setShowBaseline((b) => !b)}
                class={`px-2.5 py-1 rounded-lg text-[11px] font-medium border transition ${
                  showBaseline
                    ? 'bg-black/[0.08] dark:bg-white/[0.14] border-black/[0.15] dark:border-white/[0.2]'
                    : 'border-black/[0.08] dark:border-white/[0.1] text-black/65 dark:text-white/70 hover:bg-black/[0.05] dark:hover:bg-white/[0.08]'
                }`}
              >
                Baseline Older...
              </button>
            )}
          </div>
        </div>

        {canEdit && showBaseline && (
          <div class="pt-3 border-t border-black/[0.06] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3 text-xs">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium text-black/70 dark:text-white/75">Archive watchlist CVEs older than:</span>
              {[30, 90, 180, 365].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => {
                    setBaselineDays(d);
                    setBaselineBeforeDate('');
                  }}
                  class={`px-2.5 py-1 rounded-lg text-[11px] font-mono transition ${
                    !baselineBeforeDate && baselineDays === d
                      ? 'bg-[#0071E3] text-white'
                      : 'bg-black/[0.04] dark:bg-white/[0.06] text-black/70 dark:text-white/75'
                  }`}
                >
                  {d}d
                </button>
              ))}
              <input
                type="date"
                aria-label="Custom cutoff date"
                value={baselineBeforeDate}
                onInput={(e) => setBaselineBeforeDate(e.currentTarget.value)}
                class="vp-input py-1 px-2 text-[11px] w-36 font-mono"
              />
              <Select
                compact
                className="w-36"
                value={baselineTarget}
                ariaLabel="Baseline target status"
                onChange={(val) => setBaselineTarget(val)}
                options={[
                  { value: 'resolved', label: 'Mark Resolved' },
                  { value: 'ignored', label: 'Mark Ignored' },
                ]}
              />
            </div>

            <div class="flex flex-wrap items-center gap-2.5 ml-auto">
              <span class="text-[11px] text-black/60 dark:text-white/60">
                {baselinePreview
                  ? `${baselinePreview.count} unticketed watchlist CVE(s) before ${baselinePreview.cutoff_date} (CW untouched)`
                  : 'Calculating preview...'}
              </span>
              <button
                type="button"
                disabled={baselineBusy || !baselinePreview || baselinePreview.count === 0}
                onClick={applyBaseline}
                class="vp-btn-primary py-1 px-3 text-[11px]"
              >
                {baselineBusy ? 'Updating...' : `Baseline ${baselinePreview?.count ?? 0}`}
              </button>
            </div>
          </div>
        )}
      </div>

      <div class="vp-card overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse text-xs">
            <thead>
              <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                {columns.map((col) => {
                  const active = sort === col.key;
                  const ariaSort = active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none';
                  return (
                    <th key={col.key} class="py-2.5 px-4 xl:px-5 font-medium" aria-sort={ariaSort}>
                      <button
                        type="button"
                        onClick={() => handleColumnSort(col.key)}
                        class={`group inline-flex items-center gap-1 rounded px-1 -mx-1 py-0.5 transition select-none ${
                          active
                            ? 'text-[#0071E3] dark:text-[#60A5FA] font-semibold'
                            : 'hover:text-black dark:hover:text-white'
                        }`}
                      >
                        <span>{col.label}</span>
                        {active ? (
                          sortDir === 'asc' ? (
                            <ChevronUpIcon className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <ChevronDownIcon className="w-3.5 h-3.5 shrink-0" />
                          )
                        ) : (
                          <ChevronDownIcon className="w-3 h-3 shrink-0 opacity-0 group-hover:opacity-45 transition-opacity" />
                        )}
                      </button>
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
              {loading &&
                [0, 1, 2, 3, 4, 5].map((i) => (
                  <tr key={`skel-${i}`}>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-4 w-28" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-4 w-48" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-5 w-20 rounded-full" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-4 w-12" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-5 w-24 rounded-full" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-4 w-16" /></td>
                    <td class="py-3.5 px-4 xl:px-5"><div class="vp-skeleton h-4 w-24" /></td>
                  </tr>
                ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={7} class="py-10 text-center text-black/50 dark:text-white/50">
                    {segment === 'open' ? (
                      <div class="space-y-2">
                        <div>Your Open Queue is clear &mdash; no open watchlist vulnerabilities match these filters.</div>
                        <button
                          type="button"
                          onClick={() => {
                            clearAllFilters();
                            setSegment('all');
                          }}
                          class="text-xs text-[#0071E3] hover:underline"
                        >
                          Browse Full Catalog &rarr;
                        </button>
                      </div>
                    ) : (
                      'No matching vulnerabilities found.'
                    )}
                  </td>
                </tr>
              )}
              {!loading &&
                items.map((v) => {
                  const dueBadge = getKevDueBadge(v);
                  const isCopied = copiedCve === v.cve_id;
                  return (
                  <tr
                    key={v.cve_id}
                    onClick={() => onSelectCve(v.cve_id)}
                    class="group cursor-pointer hover:bg-black/[0.025] dark:hover:bg-white/[0.03] transition"
                  >
                    <td class="py-3 px-4 xl:px-5 whitespace-nowrap">
                      <div class="flex items-center flex-wrap gap-1.5">
                        <span class="font-mono font-semibold text-[#0071E3]">{v.cve_id}</span>
                        <button
                          type="button"
                          onClick={(e) => copyCveId(e, v.cve_id)}
                          title={isCopied ? 'Copied!' : `Copy ${v.cve_id}`}
                          aria-label={`Copy ${v.cve_id}`}
                          class={`p-0.5 rounded transition ${
                            isCopied
                              ? 'text-emerald-600 dark:text-emerald-400 opacity-100'
                              : 'text-black/45 dark:text-white/45 hover:text-[#0071E3] opacity-40 group-hover:opacity-100 focus:opacity-100'
                          }`}
                        >
                          {isCopied ? <CheckIcon className="w-3.5 h-3.5" /> : <CopyIcon className="w-3 h-3" />}
                        </button>
                        {v.is_kev && <span class="vp-badge bg-red-600 text-white">KEV</span>}
                        {v.blog_source_count >= 2 && (
                          <span
                            title={`Mentioned across ${v.blog_source_count} security blogs/feeds`}
                            class="vp-badge bg-orange-500/15 text-orange-700 dark:text-orange-300"
                          >
                            Trending ({v.blog_source_count})
                          </span>
                        )}
                        {v.blog_source_count === 1 && (
                          <span
                            title="Mentioned in a vendor blog/advisory"
                            class="vp-badge bg-violet-500/15 text-violet-700 dark:text-violet-300"
                          >
                            Blog Mention
                          </span>
                        )}
                      </div>
                      {dueBadge && (
                        <div class="mt-1">
                          <span class={`vp-badge text-[10px] ${dueBadge.cls}`}>{dueBadge.label}</span>
                        </div>
                      )}
                    </td>
                    <td class="py-3 px-4 xl:px-5 max-w-md xl:max-w-xl 2xl:max-w-2xl">
                      {v.vendor || v.product ? (
                        <>
                          <div class="font-medium truncate">{`${v.vendor} ${v.product}`.trim()}</div>
                          <div class="text-[11px] text-black/50 dark:text-white/50 truncate">{v.title}</div>
                        </>
                      ) : (
                        <>
                          <div class="text-[10px] font-mono uppercase tracking-wide text-black/45 dark:text-white/45 mb-0.5">
                            Pending NVD CPE
                          </div>
                          <div class="text-xs text-black/80 dark:text-white/85 leading-snug line-clamp-2">
                            {v.description || v.title}
                          </div>
                        </>
                      )}
                    </td>
                    <td class="py-3 px-4 xl:px-5 whitespace-nowrap">
                      <span class={`vp-badge ${severityClasses(v.severity)}`}>
                        {v.cvss_score !== null ? `${v.cvss_score.toFixed(1)} ${v.severity}` : v.severity}
                      </span>
                    </td>
                    <td class="py-3 px-4 xl:px-5 whitespace-nowrap font-mono">
                      {v.epss_score !== null ? `${(v.epss_score * 100).toFixed(1)}%` : '—'}
                    </td>
                    <td class="py-3 px-4 xl:px-5 min-w-[160px]">
                      {v.matched_rules?.length > 0 ? (
                        <div class="flex flex-wrap gap-1">
                          {v.matched_rules.slice(0, 2).map((r) => (
                            <span key={r.id} class="vp-badge bg-[#0071E3]/10 text-[#0071E3] dark:text-[#4DA3FF]">
                              {r.name}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span class="text-black/35 dark:text-white/35">—</span>
                      )}
                    </td>
                    <td class="py-3 px-4 xl:px-5 min-w-[140px]">
                      <div class="flex flex-wrap items-center gap-1.5">
                        <span class={`vp-badge capitalize ${vulnStatusClasses(v.status)}`}>{v.status}</span>
                        {v.psa_tickets?.map((t) => {
                          const href = safeUrl(t.ticket_url);
                          const badgeCls = `vp-badge font-mono ${
                            t.remote_closed
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-sky-500/15 text-sky-700 dark:text-sky-300'
                          }`;
                          return href ? (
                            <a
                              key={`${t.channel_id}-${t.ticket_id}`}
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              title={`${t.channel_name}: ${t.remote_status || (t.remote_closed ? 'Closed' : 'Open')}`}
                              class={`${badgeCls} hover:underline`}
                            >
                              CW #{t.ticket_id}
                            </a>
                          ) : (
                            <span
                              key={`${t.channel_id}-${t.ticket_id}`}
                              title={`${t.channel_name}: ${t.remote_status || (t.remote_closed ? 'Closed' : 'Open')}`}
                              class={badgeCls}
                            >
                              CW #{t.ticket_id}
                            </span>
                          );
                        })}
                      </div>
                    </td>
                    <td class="py-3 px-4 xl:px-5 whitespace-nowrap text-black/50 dark:text-white/50">
                      {formatDate(v.last_modified_at || v.updated_at)}
                    </td>
                  </tr>
                  );
                })}
            </tbody>
          </table>
        </div>

        <div class="px-4 xl:px-5 py-3 border-t border-black/[0.06] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3 text-xs text-black/55 dark:text-white/55">
          <div class="flex flex-wrap items-center gap-3">
            <span>
              Showing {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {total}
            </span>
            <div class="flex items-center gap-1.5">
              <span>Rows:</span>
              <Select
                compact
                className="w-20"
                value={String(limit)}
                ariaLabel="Rows per page"
                onChange={handleLimitChange}
                options={[
                  { value: '25', label: '25' },
                  { value: '50', label: '50' },
                  { value: '100', label: '100' },
                ]}
              />
            </div>
          </div>
          <div class="flex gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              class="vp-btn-secondary py-1 px-2.5 text-xs"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
              class="vp-btn-secondary py-1 px-2.5 text-xs"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
