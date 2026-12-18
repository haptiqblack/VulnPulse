import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { CheckIcon, RefreshIcon, SearchIcon } from './Icons';
import { Select } from './Select';

const CONFIDENCE_LABELS = {
  exact: 'Exact match',
  high: 'Name match',
  suggested: 'Similar name',
};

export function CompanyMappingPanel({ onOpenConnectWise, onOpenNinjaOne, onToast, onChanged }) {
  const [data, setData] = useState(null);
  const [edits, setEdits] = useState({});
  const [filter, setFilter] = useState('all'); // 'all' | 'matched' | 'suggested' | 'unmapped' | 'stale' | 'cw_only'
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [syncingCw, setSyncingCw] = useState(false);
  const [syncingNinja, setSyncingNinja] = useState(false);
  const [savingOrgId, setSavingOrgId] = useState(null);

  async function loadMapping() {
    setLoading(true);
    try {
      const res = await apiFetch('/api/integrations/companies');
      setData(res);
      const nextEdits = {};
      (res?.ninjaone_rows || []).forEach((row) => {
        nextEdits[row.org_id] = {
          cw_company_id: row.cw_company_id != null ? String(row.cw_company_id) : '',
          cw_company_identifier: row.cw_company_identifier || '',
          is_internal: Boolean(row.is_internal),
        };
      });
      setEdits(nextEdits);
    } catch (err) {
      onToast?.(err.message || 'Failed to load company mapping.', 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadMapping();
  }, []);

  async function handleSyncCw() {
    setSyncingCw(true);
    try {
      const res = await apiFetch('/api/integrations/companies/connectwise/sync', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      onToast?.(`Synced ${res.synced ?? 0} ConnectWise company(ies).`);
      await loadMapping();
      onChanged?.();
    } catch (err) {
      onToast?.(err.message || 'ConnectWise company sync failed.', 'error');
    } finally {
      setSyncingCw(false);
    }
  }

  async function handleSyncNinja() {
    setSyncingNinja(true);
    try {
      const res = await apiFetch('/api/integrations/ninjaone/sync', { method: 'POST' });
      onToast?.(`Synced ${res.orgs ?? 0} NinjaOne org(s) (${res.total_devices ?? 0} devices).`);
      await loadMapping();
      onChanged?.();
    } catch (err) {
      onToast?.(err.message || 'NinjaOne sync failed.', 'error');
    } finally {
      setSyncingNinja(false);
    }
  }

  async function saveOrg(orgId, override) {
    const rowState = override || edits[orgId];
    if (!rowState) return;
    setSavingOrgId(orgId);
    try {
      await apiFetch(`/api/integrations/companies/ninjaone/${orgId}`, {
        method: 'PUT',
        body: JSON.stringify({
          cw_company_id: rowState.cw_company_id ? Number(rowState.cw_company_id) : null,
          cw_company_identifier: rowState.cw_company_identifier || '',
          is_internal: Boolean(rowState.is_internal),
        }),
      });
      onToast?.('Company mapping saved.');
      await loadMapping();
      onChanged?.();
    } catch (err) {
      onToast?.(err.message || 'Failed to save mapping.', 'error');
    } finally {
      setSavingOrgId(null);
    }
  }

  if (loading && !data) {
    return (
      <div class="vp-card p-8 text-center text-xs text-black/50 dark:text-white/50">
        Loading shared company directory...
      </div>
    );
  }

  const cw = data?.connectwise || {};
  const summary = data?.summary || {};
  const cwCompanies = data?.cw_companies || [];
  const ninjaRows = data?.ninjaone_rows || [];
  const unmatchedCw = data?.unmatched_cw_companies || [];

  const cwById = new Map(cwCompanies.map((c) => [String(c.cw_company_id), c]));
  const cwSelectOptions = [
    { value: '', label: '(Unmapped)' },
    ...cwCompanies.map((c) => ({
      value: String(c.cw_company_id),
      label: c.name,
      sublabel: `${c.identifier}${c.status_name ? ' · ' + c.status_name : ''}`,
    })),
  ];

  const needsTypeSetup = cw.configured && !cw.sync_all_types && (!cw.types_filter || cw.types_filter.length === 0);
  const qLower = query.trim().toLowerCase();

  const visibleNinjaRows = ninjaRows.filter((row) => {
    if (filter === 'matched' && row.mapping_status !== 'matched' && row.mapping_status !== 'mapped_unverified' && row.mapping_status !== 'internal_default') {
      return false;
    }
    if (filter === 'suggested' && row.mapping_status !== 'suggested') return false;
    if (filter === 'unmapped' && row.mapping_status !== 'unmapped' && row.mapping_status !== 'suggested') return false;
    if (filter === 'stale' && row.mapping_status !== 'stale') return false;
    if (!qLower) return true;
    return (
      row.org_name.toLowerCase().includes(qLower) ||
      (row.cw_company_identifier || '').toLowerCase().includes(qLower) ||
      (row.cw_company?.name || '').toLowerCase().includes(qLower) ||
      (row.suggestion?.name || '').toLowerCase().includes(qLower)
    );
  });

  const visibleCwOnly = unmatchedCw.filter((c) => {
    if (!qLower) return true;
    return c.name.toLowerCase().includes(qLower) || c.identifier.toLowerCase().includes(qLower);
  });

  const matchedTabCount = ninjaRows.filter(
    (r) =>
      r.mapping_status === 'matched' ||
      r.mapping_status === 'mapped_unverified' ||
      r.mapping_status === 'internal_default',
  ).length;

  const filterTabs = [
    { id: 'all', label: `All (${ninjaRows.length})` },
    { id: 'matched', label: `Matched (${matchedTabCount})` },
    { id: 'suggested', label: `Suggested (${summary.suggested_count || 0})` },
    { id: 'unmapped', label: `Needs Mapping (${(summary.unmapped_count || 0) + (summary.suggested_count || 0)})` },
    ...(summary.stale_count > 0 ? [{ id: 'stale', label: `Stale (${summary.stale_count})` }] : []),
    { id: 'cw_only', label: `CW Only (${summary.unmatched_cw_count || 0})` },
  ];

  return (
    <div class="space-y-4">
      <div class="vp-card p-5 space-y-4">
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold">Shared Company Directory & Cross-Integration Mapping</h2>
            <p class="text-[11px] text-black/55 dark:text-white/55 mt-0.5">
              Sync ConnectWise companies by Company Type, correlate them against NinjaOne organizations, and accept matching recommendations explicitly. Nothing auto-links without your confirmation.
            </p>
          </div>

          <div class="flex items-center flex-wrap gap-2">
            <button
              type="button"
              disabled={syncingCw || !cw.configured}
              onClick={handleSyncCw}
              class="vp-btn-secondary py-1.5 px-3 text-xs"
            >
              <RefreshIcon className={`w-3.5 h-3.5 ${syncingCw ? 'animate-spin' : ''}`} />
              <span>{syncingCw ? 'Syncing CW...' : 'Sync CW Companies'}</span>
            </button>
            <button
              type="button"
              disabled={syncingNinja || !data?.ninjaone?.enabled}
              onClick={handleSyncNinja}
              class="vp-btn-secondary py-1.5 px-3 text-xs"
            >
              <RefreshIcon className={`w-3.5 h-3.5 ${syncingNinja ? 'animate-spin' : ''}`} />
              <span>{syncingNinja ? 'Syncing Ninja...' : 'Sync NinjaOne'}</span>
            </button>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-[11px]">
          <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/75 dark:text-white/75 font-mono">
            CW Synced: {summary.cw_company_count || 0}
          </span>
          <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/75 dark:text-white/75 font-mono">
            NinjaOne Orgs: {summary.ninjaone_org_count || 0}
          </span>
          <span class="vp-badge bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-mono">
            Matched: {summary.matched_count || 0}
          </span>
          {(summary.suggested_count || 0) > 0 && (
            <span class="vp-badge bg-[#0071E3]/15 text-[#0071E3] dark:text-[#60A5FA] font-mono">
              Suggested: {summary.suggested_count}
            </span>
          )}
          {(summary.unmapped_count || 0) > 0 && (
            <span class="vp-badge bg-amber-500/15 text-amber-800 dark:text-amber-300 font-mono">
              Unmapped: {summary.unmapped_count}
            </span>
          )}
          {(summary.stale_count || 0) > 0 && (
            <span class="vp-badge bg-red-500/15 text-red-700 dark:text-red-300 font-mono">
              Stale: {summary.stale_count}
            </span>
          )}
          {cw.sync_all_types ? (
            <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/60 dark:text-white/60">
              CW Filter: All Types
            </span>
          ) : cw.types_filter?.length > 0 ? (
            <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/60 dark:text-white/60">
              CW Types: {cw.types_filter.join(', ')}
            </span>
          ) : null}
          {cw.last_sync_at && (
            <span class="text-black/45 dark:text-white/45 ml-auto font-mono">
              CW Last Sync: {formatDate(cw.last_sync_at)}
            </span>
          )}
        </div>

        {cw.last_error && (
          <div class="p-3 rounded-xl bg-red-500/[0.08] border border-red-500/20 text-xs text-red-700 dark:text-red-300">
            Last ConnectWise company sync error: {cw.last_error}
          </div>
        )}

        {!cw.configured ? (
          <div class="p-3.5 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] flex flex-wrap items-center justify-between gap-3 text-xs">
            <span class="text-black/65 dark:text-white/65">
              ConnectWise PSA is not configured yet. Configure credentials and select Company Types to start syncing companies.
            </span>
            <button type="button" onClick={onOpenConnectWise} class="vp-btn-secondary py-1 px-3 text-xs">
              Configure ConnectWise
            </button>
          </div>
        ) : needsTypeSetup ? (
          <div class="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/20 flex flex-wrap items-center justify-between gap-3 text-xs">
            <span class="text-amber-900 dark:text-amber-200">
              Pick one or more <strong>ConnectWise Company Types</strong> (e.g., Client, Internal) in ConnectWise settings before syncing companies so unrelated accounts stay excluded.
            </span>
            <button type="button" onClick={onOpenConnectWise} class="vp-btn-primary py-1 px-3 text-xs shrink-0">
              Select Company Types
            </button>
          </div>
        ) : null}
      </div>

      <div class="vp-card p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center flex-wrap gap-1.5">
            {filterTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                class={`px-2.5 py-1 rounded-lg text-xs font-medium transition ${
                  filter === tab.id
                    ? 'bg-black/[0.1] dark:bg-white/[0.16] text-[#111318] dark:text-white'
                    : 'text-black/60 dark:text-white/60 hover:bg-black/[0.05] dark:hover:bg-white/[0.08]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div class="relative w-60">
            <SearchIcon className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-black/40 dark:text-white/40" />
            <input
              type="search"
              value={query}
              onInput={(e) => setQuery(e.currentTarget.value)}
              placeholder="Filter companies or orgs..."
              class="vp-input pl-8 py-1.5 text-xs"
            />
          </div>
        </div>

        {filter === 'cw_only' ? (
          visibleCwOnly.length === 0 ? (
            <div class="p-6 rounded-xl bg-black/[0.02] dark:bg-white/[0.03] text-center text-xs text-black/50 dark:text-white/50">
              {cwCompanies.length === 0
                ? 'No ConnectWise companies synced yet. Select Company Types in ConnectWise PSA settings and click Sync CW Companies.'
                : 'Every synced ConnectWise company is already linked to a NinjaOne organization.'}
            </div>
          ) : (
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead>
                  <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                    <th class="py-2.5 pr-3 font-medium">ConnectWise Company</th>
                    <th class="py-2.5 px-3 font-medium">Identifier</th>
                    <th class="py-2.5 px-3 font-medium">Status</th>
                    <th class="py-2.5 pl-3 font-medium">Types</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                  {visibleCwOnly.map((c) => (
                    <tr key={c.cw_company_id}>
                      <td class="py-2.5 pr-3 font-medium">{c.name}</td>
                      <td class="py-2.5 px-3 font-mono text-black/70 dark:text-white/70">{c.identifier}</td>
                      <td class="py-2.5 px-3 text-black/60 dark:text-white/60">{c.status_name || '—'}</td>
                      <td class="py-2.5 pl-3">
                        <div class="flex flex-wrap gap-1">
                          {(c.types || []).length > 0 ? (
                            c.types.map((t) => (
                              <span key={t} class="vp-badge bg-black/[0.05] dark:bg-white/[0.07] text-black/70 dark:text-white/70">
                                {t}
                              </span>
                            ))
                          ) : (
                            <span class="text-black/40 dark:text-white/40">—</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : visibleNinjaRows.length === 0 ? (
          <div class="p-6 rounded-xl bg-black/[0.02] dark:bg-white/[0.03] text-center text-xs text-black/50 dark:text-white/50">
            {ninjaRows.length === 0 ? (
              <div class="space-y-2">
                <div>No NinjaOne organizations synced yet.</div>
                <button type="button" onClick={onOpenNinjaOne} class="vp-btn-secondary py-1 px-3 text-xs">
                  Configure NinjaOne RMM
                </button>
              </div>
            ) : (
              'No organizations match the current filter.'
            )}
          </div>
        ) : (
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse text-xs">
              <thead>
                <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                  <th class="py-2.5 pr-3 font-medium">NinjaOne Organization</th>
                  <th class="py-2.5 px-3 font-medium">Status & Recommendation</th>
                  <th class="py-2.5 px-3 font-medium min-w-[240px]">ConnectWise Company</th>
                  <th class="py-2.5 px-3 font-medium text-center">Internal</th>
                  <th class="py-2.5 pl-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                {visibleNinjaRows.map((row) => {
                  const ed = edits[row.org_id] || {
                    cw_company_id: row.cw_company_id != null ? String(row.cw_company_id) : '',
                    cw_company_identifier: row.cw_company_identifier || '',
                    is_internal: Boolean(row.is_internal),
                  };
                  const origCwId = row.cw_company_id != null ? String(row.cw_company_id) : '';
                  const dirty =
                    ed.cw_company_id !== origCwId ||
                    ed.cw_company_identifier !== (row.cw_company_identifier || '') ||
                    Boolean(ed.is_internal) !== Boolean(row.is_internal);

                  const sug = row.suggestion;

                  return (
                    <tr key={row.org_id}>
                      <td class="py-2.5 pr-3 font-medium align-middle">
                        <div class="flex items-center gap-2">
                          <span>{row.org_name}</span>
                          <span class="font-mono text-[11px] text-black/45 dark:text-white/45">
                            {row.device_count}d
                          </span>
                          {ed.is_internal && (
                            <span class="vp-badge bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/20">
                              Internal
                            </span>
                          )}
                        </div>
                      </td>

                      <td class="py-2.5 px-3 align-middle">
                        {row.mapping_status === 'matched' && (
                          <span class="vp-badge bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                            Matched · {row.cw_company?.identifier || row.cw_company_identifier}
                          </span>
                        )}
                        {row.mapping_status === 'mapped_unverified' && (
                          <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.09] text-black/70 dark:text-white/70">
                            Mapped (CW sync pending)
                          </span>
                        )}
                        {row.mapping_status === 'internal_default' && (
                          <span class="vp-badge bg-amber-500/15 text-amber-800 dark:text-amber-300">
                            Internal Default
                          </span>
                        )}
                        {row.mapping_status === 'stale' && (
                          <span class="vp-badge bg-red-500/15 text-red-700 dark:text-red-300">
                            Not in CW Sync ({row.cw_company_identifier || `#${row.cw_company_id}`})
                          </span>
                        )}
                        {row.mapping_status === 'unmapped' && (
                          <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.08] text-black/55 dark:text-white/55">
                            Unmapped
                          </span>
                        )}
                        {row.mapping_status === 'suggested' && sug && (
                          <div class="flex items-center flex-wrap gap-1.5">
                            <span class="vp-badge bg-[#0071E3]/15 text-[#0071E3] dark:text-[#60A5FA] border border-[#0071E3]/20">
                              Recommended: {sug.name} ({sug.identifier}) · {CONFIDENCE_LABELS[sug.confidence] || 'Suggested'}
                            </span>
                            <button
                              type="button"
                              disabled={savingOrgId === row.org_id}
                              onClick={() =>
                                saveOrg(row.org_id, {
                                  cw_company_id: String(sug.cw_company_id),
                                  cw_company_identifier: sug.identifier,
                                  is_internal: Boolean(ed.is_internal),
                                })
                              }
                              class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-[#0071E3] text-white hover:bg-[#0062C4] transition"
                            >
                              <CheckIcon className="w-3 h-3" />
                              <span>Accept</span>
                            </button>
                          </div>
                        )}
                      </td>

                      <td class="py-2.5 px-3 align-middle">
                        {cwCompanies.length > 0 ? (
                          <Select
                            compact
                            searchable
                            searchPlaceholder="Search synced CW companies..."
                            ariaLabel={`ConnectWise company for ${row.org_name}`}
                            value={ed.cw_company_id}
                            options={cwSelectOptions}
                            onChange={(val) => {
                              const picked = cwById.get(String(val));
                              setEdits((prev) => ({
                                ...prev,
                                [row.org_id]: {
                                  ...ed,
                                  cw_company_id: val,
                                  cw_company_identifier: picked ? picked.identifier : '',
                                },
                              }));
                            }}
                          />
                        ) : (
                          <input
                            type="text"
                            class="vp-input py-1 px-2.5 text-xs font-mono max-w-[220px]"
                            placeholder={ed.is_internal ? '(CW internal default if blank)' : 'e.g., ACME'}
                            value={ed.cw_company_identifier}
                            onInput={(e) =>
                              setEdits((prev) => ({
                                ...prev,
                                [row.org_id]: {
                                  ...ed,
                                  cw_company_id: '',
                                  cw_company_identifier: e.currentTarget.value,
                                },
                              }))
                            }
                          />
                        )}
                      </td>

                      <td class="py-2.5 px-3 text-center align-middle">
                        <input
                          type="checkbox"
                          checked={Boolean(ed.is_internal)}
                          aria-label={`Mark ${row.org_name} as internal`}
                          onChange={(e) =>
                            setEdits((prev) => ({
                              ...prev,
                              [row.org_id]: { ...ed, is_internal: e.currentTarget.checked },
                            }))
                          }
                          class="rounded accent-[#0071E3] w-4 h-4"
                        />
                      </td>

                      <td class="py-2.5 pl-3 text-right align-middle">
                        <div class="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={savingOrgId === row.org_id || !dirty}
                            onClick={() => saveOrg(row.org_id)}
                            class={`py-1 px-2.5 text-[11px] rounded-md ${
                              dirty ? 'vp-btn-primary' : 'vp-btn-secondary opacity-50'
                            }`}
                          >
                            {savingOrgId === row.org_id ? 'Saving...' : 'Save'}
                          </button>
                          {(row.cw_company_id != null || row.cw_company_identifier) && (
                            <button
                              type="button"
                              disabled={savingOrgId === row.org_id}
                              onClick={() =>
                                saveOrg(row.org_id, {
                                  cw_company_id: '',
                                  cw_company_identifier: '',
                                  is_internal: Boolean(ed.is_internal),
                                })
                              }
                              class="py-1 px-2 text-[11px] rounded-md vp-btn-secondary text-black/60 dark:text-white/60"
                              title="Clear company mapping"
                            >
                              Clear
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
