import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate, safeUrl, severityClasses } from '../api';
import { ConfirmModal } from './ConfirmModal';
import { CloseIcon, ExternalIcon } from './Icons';
import { Select } from './Select';
import { VendorLogo } from './VendorBrand';

const STATUS_OPTIONS = ['catalog', 'open', 'acknowledged', 'resolved', 'ignored'];

export function VulnDetailDrawer({ cveId, authStatus = null, onClose, onStatusUpdated }) {
  const role = String(authStatus?.role || 'admin').toLowerCase();
  const canEdit = role === 'admin' || role === 'analyst';
  const [vuln, setVuln] = useState(null);
  const [loading, setLoading] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [psaBusy, setPsaBusy] = useState(false);
  const [psaMessage, setPsaMessage] = useState(null);
  const [triageReason, setTriageReason] = useState('');
  const [ninjaExposure, setNinjaExposure] = useState(null);
  const [ninjaBusy, setNinjaBusy] = useState(false);
  const [cwChannels, setCwChannels] = useState([]);
  const [showLinkForm, setShowLinkForm] = useState(false);
  const [linkTicketId, setLinkTicketId] = useState('');
  const [linkChannelId, setLinkChannelId] = useState('');
  const [pendingUnlink, setPendingUnlink] = useState(null);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [createForm, setCreateForm] = useState({
    channel_id: '',
    priority_name: '',
    type_name: '',
    subtype_name: '',
    item_name: '',
    initial_internal_note: '',
  });

  useEffect(() => {
    setPsaMessage(null);
    setTriageReason('');
    setShowLinkForm(false);
    setShowCreateForm(false);
    setLinkTicketId('');
    setNinjaExposure(null);
    if (!cveId) {
      setVuln(null);
      return;
    }
    let active = true;
    setLoading(true);
    Promise.all([
      apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}`),
      apiFetch('/api/channels').catch(() => []),
      apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/ninjaone`).catch(() => null),
    ])
      .then(([data, channels, njData]) => {
        if (!active) return;
        setVuln(data);
        setNinjaExposure(njData);
        const cwList = (Array.isArray(channels) ? channels : []).filter(
          (ch) => ch.channel_type === 'connectwise' && ch.enabled,
        );
        setCwChannels(cwList);
        if (cwList.length > 0) {
          const first = cwList[0];
          setLinkChannelId(String(first.id));
          setCreateForm({
            channel_id: String(first.id),
            priority_name: first.config?.priority_name || '',
            type_name: first.config?.type_name || '',
            subtype_name: first.config?.subtype_name || '',
            item_name: first.config?.item_name || '',
            initial_internal_note: first.config?.initial_internal_note_template || '',
          });
        }
      })
      .catch(() => {
        if (active) setVuln(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [cveId]);

  useEffect(() => {
    if (!cveId) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape') {
        onClose?.();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [cveId, onClose]);

  if (!cveId) return null;

  async function handleStatusChange(newStatus) {
    setUpdating(true);
    setPsaMessage(null);
    try {
      const updated = await apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status: newStatus, reason: triageReason.trim() }),
      });
      setVuln((prev) =>
        prev
          ? {
              ...prev,
              status: updated.status,
              psa_tickets: updated.psa_tickets || prev.psa_tickets,
            }
          : updated,
      );
      setTriageReason('');
      onStatusUpdated?.(cveId, updated.status);
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'Failed to update status.' });
    } finally {
      setUpdating(false);
    }
  }

  async function handlePsaSync() {
    setPsaBusy(true);
    setPsaMessage(null);
    try {
      const res = await apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/psa/sync`, {
        method: 'POST',
      });
      if (res.vulnerability) {
        setVuln(res.vulnerability);
        if (res.sync?.resolved_cves > 0 || res.sync?.updated_links > 0) {
          onStatusUpdated?.(cveId, res.vulnerability.status);
        }
      }
      const errs = res.sync?.errors || [];
      if (errs.length > 0) {
        setPsaMessage({ ok: false, text: errs[0] });
      } else {
        setPsaMessage({
          ok: true,
          text: `Checked ${res.sync?.checked ?? 0} linked ticket(s) from ConnectWise.`,
        });
      }
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'ConnectWise sync failed.' });
    } finally {
      setPsaBusy(false);
    }
  }

  function handleCreateChannelChange(chIdStr) {
    const ch = cwChannels.find((c) => String(c.id) === String(chIdStr));
    setCreateForm({
      channel_id: String(chIdStr),
      priority_name: ch?.config?.priority_name || '',
      type_name: ch?.config?.type_name || '',
      subtype_name: ch?.config?.subtype_name || '',
      item_name: ch?.config?.item_name || '',
      initial_internal_note: ch?.config?.initial_internal_note_template || '',
    });
  }

  async function handleCreatePsaTicket(e) {
    e?.preventDefault?.();
    setPsaBusy(true);
    setPsaMessage(null);
    try {
      const res = await apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/psa/ticket`, {
        method: 'POST',
        body: JSON.stringify({
          channel_id: createForm.channel_id ? Number(createForm.channel_id) : null,
          priority_name: createForm.priority_name,
          type_name: createForm.type_name,
          subtype_name: createForm.subtype_name,
          item_name: createForm.item_name,
          initial_internal_note: createForm.initial_internal_note,
        }),
      });
      if (res.vulnerability) {
        setVuln(res.vulnerability);
        onStatusUpdated?.(cveId, res.vulnerability.status);
      }
      setShowCreateForm(false);
      const first = res.outcomes?.[0];
      setPsaMessage({
        ok: first ? first.ok : true,
        text: first?.detail || 'ConnectWise request completed.',
      });
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'Could not create ConnectWise ticket.' });
    } finally {
      setPsaBusy(false);
    }
  }

  async function handleLinkTicket(e) {
    e.preventDefault();
    if (!linkTicketId) return;
    setPsaBusy(true);
    setPsaMessage(null);
    try {
      const res = await apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/psa/link`, {
        method: 'POST',
        body: JSON.stringify({
          ticket_id: Number(linkTicketId),
          channel_id: linkChannelId ? Number(linkChannelId) : null,
        }),
      });
      if (res.vulnerability) {
        setVuln(res.vulnerability);
        onStatusUpdated?.(cveId, res.vulnerability.status);
      }
      setShowLinkForm(false);
      setLinkTicketId('');
      setPsaMessage({
        ok: true,
        text: `Linked ConnectWise ticket #${res.link?.ticket_id} (${res.link?.remote_status || 'Open'}).`,
      });
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'Could not link ConnectWise ticket.' });
    } finally {
      setPsaBusy(false);
    }
  }

  async function handleUnlinkTicket(t) {
    if (!t) return;
    setPsaBusy(true);
    setPsaMessage(null);
    try {
      const res = await apiFetch(
        `/api/vulnerabilities/${encodeURIComponent(cveId)}/psa/link/${t.channel_id}/${t.ticket_id}`,
        { method: 'DELETE' },
      );
      if (res.vulnerability) {
        setVuln(res.vulnerability);
        onStatusUpdated?.(cveId, res.vulnerability.status);
      }
      setPendingUnlink(null);
      setPsaMessage({
        ok: true,
        text: `Unlinked ConnectWise ticket #${t.ticket_id}.`,
      });
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'Could not unlink ConnectWise ticket.' });
    } finally {
      setPsaBusy(false);
    }
  }

  async function handleCreateCompanyTickets(orgIds = null) {
    setNinjaBusy(true);
    setPsaMessage(null);
    try {
      const res = await apiFetch(`/api/vulnerabilities/${encodeURIComponent(cveId)}/psa/company-tickets`, {
        method: 'POST',
        body: JSON.stringify({ org_ids: orgIds }),
      });
      if (res.vulnerability) {
        setVuln(res.vulnerability);
        onStatusUpdated?.(cveId, res.vulnerability.status);
      }
      const outs = res.outcomes || [];
      const created = outs.filter((o) => o.status === 'sent').length;
      const skipped = outs.filter((o) => o.status === 'skipped').length;
      const failed = outs.filter((o) => o.status === 'failed').length;
      setPsaMessage({
        ok: failed === 0,
        text:
          outs.length === 1 && outs[0].detail
            ? outs[0].detail
            : `Company tickets: ${created} created/updated, ${skipped} skipped, ${failed} failed.`,
      });
    } catch (err) {
      setPsaMessage({ ok: false, text: err.message || 'Failed to create company ConnectWise tickets.' });
    } finally {
      setNinjaBusy(false);
    }
  }

  return (
    <div class="fixed inset-0 z-40 flex justify-end bg-black/25 backdrop-blur-[2px]" onClick={onClose}>
      <div
        class="w-full max-w-xl h-full bg-white/95 dark:bg-[#16181D]/95 backdrop-blur-xl border-l border-black/[0.08] dark:border-white/[0.1] shadow-drawer overflow-y-auto p-6 vp-drawer-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div class="flex items-start justify-between gap-4 pb-4 border-b border-black/[0.06] dark:border-white/[0.08]">
          <div>
            <div class="flex items-center gap-2 flex-wrap">
              <span class="font-mono text-base font-semibold">{cveId}</span>
              {vuln?.is_kev && <span class="vp-badge bg-red-600 text-white">CISA KEV</span>}
              {vuln && <span class={`vp-badge ${severityClasses(vuln.severity)}`}>{vuln.severity}</span>}
              {vuln?.blog_source_count >= 2 && (
                <span class="vp-badge bg-orange-500/15 text-orange-700 dark:text-orange-300">
                  Trending ({vuln.blog_source_count} sources)
                </span>
              )}
              {vuln?.blog_source_count === 1 && (
                <span class="vp-badge bg-violet-500/15 text-violet-700 dark:text-violet-300">
                  Blog Mention
                </span>
              )}
            </div>
            <p class="text-xs text-black/55 dark:text-white/50 mt-1">
              {vuln ? `${vuln.vendor || 'Unknown Vendor'} • ${vuln.product || 'Unknown Product'}` : 'Loading details...'}
            </p>
          </div>
          <button type="button" onClick={onClose} class="vp-btn-secondary p-1.5 rounded-lg">
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        {loading && <div class="py-12 text-center text-sm text-black/50 dark:text-white/50">Loading vulnerability details...</div>}

        {!loading && !vuln && (
          <div class="py-12 text-center space-y-3 text-sm text-black/50 dark:text-white/50">
            <div>This CVE is not currently stored in the local database.</div>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`}
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1.5 text-xs text-[#0071E3] hover:underline"
            >
              <span>View {cveId} on NVD</span>
              <ExternalIcon className="w-3.5 h-3.5" />
            </a>
          </div>
        )}

        {!loading && vuln && (
          <div class="space-y-5 mt-5">
            <div class="grid grid-cols-3 gap-3">
              <div class="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04]">
                <div class="text-[11px] text-black/50 dark:text-white/50">CVSS Score</div>
                <div class="text-lg font-semibold mt-0.5">
                  {vuln.cvss_score !== null ? vuln.cvss_score.toFixed(1) : 'N/A'}
                </div>
              </div>
              <div class="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04]">
                <div class="text-[11px] text-black/50 dark:text-white/50">EPSS Probability</div>
                <div class="text-lg font-semibold mt-0.5">
                  {vuln.epss_score !== null ? `${(vuln.epss_score * 100).toFixed(1)}%` : 'N/A'}
                </div>
              </div>
              <div class="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04]">
                <div class="text-[11px] text-black/50 dark:text-white/50">EPSS Percentile</div>
                <div class="text-lg font-semibold mt-0.5">
                  {vuln.epss_percentile !== null ? `${(vuln.epss_percentile * 100).toFixed(0)}th` : 'N/A'}
                </div>
              </div>
            </div>

            {vuln.status === 'catalog' && canEdit && (
              <div class="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] border border-black/[0.06] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5">
                <div class="text-xs text-black/65 dark:text-white/65">
                  This CVE is currently in the <strong>Catalog</strong> (did not match a Watchlist Rule). Promote it if you want to track or bill time against it.
                </div>
                <button
                  type="button"
                  disabled={updating}
                  onClick={() => handleStatusChange('open')}
                  class="vp-btn-primary py-1 px-3 text-xs shrink-0"
                >
                  Track in Open Queue
                </button>
              </div>
            )}

            <div>
              <div class="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                <label class="block text-xs font-medium text-black/60 dark:text-white/60">Triage Status</label>
                {vuln.triaged_by && (
                  <span class="text-[11px] text-black/50 dark:text-white/50 font-mono">
                    Last triaged by <strong>{vuln.triaged_by}</strong>
                    {vuln.triaged_at ? ` · ${formatDate(vuln.triaged_at)}` : ''}
                  </span>
                )}
              </div>
              <div class="flex flex-wrap gap-1.5">
                {STATUS_OPTIONS.map((st) => (
                  <button
                    key={st}
                    type="button"
                    disabled={updating || !canEdit}
                    onClick={() => canEdit && handleStatusChange(st)}
                    class={`px-3 py-1.5 rounded-xl text-xs font-medium capitalize transition disabled:opacity-60 ${
                      vuln.status === st
                        ? 'bg-[#0071E3] text-white'
                        : 'bg-black/[0.05] dark:bg-white/[0.07] hover:bg-black/[0.09] dark:hover:bg-white/[0.12]'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
              {canEdit && vuln.psa_tickets?.some((t) => !t.remote_closed) && (
                <input
                  type="text"
                  maxLength={500}
                  class="vp-input mt-2 py-1.5 text-xs"
                  placeholder="Optional ConnectWise note (e.g., Mitigated via WAF / Not applicable)"
                  value={triageReason}
                  onInput={(e) => setTriageReason(e.currentTarget.value)}
                />
              )}
            </div>

            {ninjaExposure?.enabled && (
              <div class="p-3.5 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] border border-black/[0.06] dark:border-white/[0.08] space-y-2.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-black/55 dark:text-white/50">
                      NinjaOne Exposure
                    </h3>
                    <div class="text-[11px] text-black/50 dark:text-white/50">
                      {ninjaExposure.affected_orgs?.length > 0
                        ? `${ninjaExposure.total_affected_devices} device(s) across ${ninjaExposure.affected_orgs.length} company(s)`
                        : '0 managed devices matched in NinjaOne'}
                    </div>
                  </div>
                  {canEdit && ninjaExposure.affected_orgs?.length > 0 && cwChannels.length > 0 && (
                    <button
                      type="button"
                      disabled={ninjaBusy || psaBusy}
                      onClick={() => handleCreateCompanyTickets(null)}
                      class="vp-btn-secondary px-2.5 py-1 text-[11px] rounded-lg"
                    >
                      {ninjaBusy ? 'Creating...' : 'Create Company Tickets'}
                    </button>
                  )}
                </div>

                {ninjaExposure.affected_orgs?.length > 0 && (
                  <div class="space-y-1.5">
                    {ninjaExposure.affected_orgs.map((org) => (
                      <div
                        key={org.org_id}
                        class="flex items-center justify-between gap-2 text-xs bg-white/70 dark:bg-black/20 px-2.5 py-2 rounded-lg"
                      >
                        <div class="min-w-0">
                          <div class="flex items-center gap-1.5 flex-wrap">
                            <span class="font-medium truncate">{org.org_name}</span>
                            {org.is_internal && (
                              <span class="vp-badge bg-amber-500/12 text-amber-700 dark:text-amber-300">
                                Internal
                              </span>
                            )}
                            <span class="font-mono text-[11px] text-black/60 dark:text-white/60">
                              ~{org.affected_device_count}/{org.total_devices} devices
                            </span>
                          </div>
                          {org.matched_software?.length > 0 && (
                            <div class="text-[10px] font-mono text-black/45 dark:text-white/45 truncate mt-0.5">
                              {org.matched_software.join(' · ')}
                            </div>
                          )}
                        </div>

                        {org.cw_company_identifier || org.is_internal ? (
                          cwChannels.length > 0 && canEdit ? (
                            <button
                              type="button"
                              disabled={ninjaBusy || psaBusy}
                              onClick={() => handleCreateCompanyTickets([org.org_id])}
                              class="vp-btn-secondary py-1 px-2 text-[11px] shrink-0"
                            >
                              Open Ticket
                            </button>
                          ) : (
                            <span class="vp-badge bg-black/[0.05] dark:bg-white/[0.08] text-black/65 dark:text-white/70 font-mono shrink-0">
                              {org.cw_company_identifier ? `CW: ${org.cw_company_identifier}` : 'Internal'}
                            </span>
                          )
                        ) : (
                          <span class="text-[10px] text-black/45 dark:text-white/45 shrink-0">
                            Unmapped
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div class="p-3.5 rounded-2xl bg-black/[0.03] dark:bg-white/[0.04] border border-black/[0.06] dark:border-white/[0.08] space-y-2.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-black/55 dark:text-white/50">
                  ConnectWise PSA
                </h3>
                {canEdit && (
                  <div class="flex items-center flex-wrap gap-1.5">
                    <button
                      type="button"
                      disabled={psaBusy}
                      onClick={() => {
                        setShowLinkForm((v) => !v);
                        setShowCreateForm(false);
                      }}
                      class="vp-btn-secondary px-2.5 py-1 text-[11px] rounded-lg"
                    >
                      {showLinkForm ? 'Cancel Link' : 'Link Ticket #'}
                    </button>
                    {vuln.psa_tickets?.length > 0 ? (
                      <button
                        type="button"
                        disabled={psaBusy}
                        onClick={handlePsaSync}
                        class="vp-btn-secondary px-2.5 py-1 text-[11px] rounded-lg"
                      >
                        {psaBusy ? 'Syncing...' : 'Sync from ConnectWise'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={psaBusy}
                        onClick={() => {
                          setShowCreateForm((v) => !v);
                          setShowLinkForm(false);
                        }}
                        class="vp-btn-secondary px-2.5 py-1 text-[11px] rounded-lg"
                      >
                        {showCreateForm ? 'Cancel' : 'Create ConnectWise Ticket'}
                      </button>
                    )}
                  </div>
                )}
              </div>

              {showLinkForm && (
                <form
                  onSubmit={handleLinkTicket}
                  class="p-2.5 rounded-xl bg-white/80 dark:bg-black/25 border border-black/[0.06] dark:border-white/[0.08] space-y-2"
                >
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <input
                      type="number"
                      min="1"
                      required
                      class="vp-input py-1.5 text-xs"
                      placeholder="ConnectWise Ticket #"
                      value={linkTicketId}
                      onInput={(e) => setLinkTicketId(e.currentTarget.value)}
                    />
                    {cwChannels.length > 1 && (
                      <Select
                        compact
                        value={linkChannelId}
                        ariaLabel="ConnectWise Channel"
                        onChange={setLinkChannelId}
                        options={cwChannels.map((ch) => ({ value: String(ch.id), label: ch.name }))}
                      />
                    )}
                  </div>
                  <div class="flex justify-end">
                    <button type="submit" disabled={psaBusy || !linkTicketId} class="vp-btn-primary py-1 px-3 text-xs">
                      {psaBusy ? 'Linking...' : 'Link Existing Ticket'}
                    </button>
                  </div>
                </form>
              )}

              {showCreateForm && (
                <form
                  onSubmit={handleCreatePsaTicket}
                  class="p-2.5 rounded-xl bg-white/80 dark:bg-black/25 border border-black/[0.06] dark:border-white/[0.08] space-y-2"
                >
                  {cwChannels.length > 1 && (
                    <div>
                      <label class="block text-[11px] font-medium mb-1">ConnectWise Channel</label>
                      <Select
                        compact
                        value={createForm.channel_id}
                        ariaLabel="ConnectWise Channel"
                        onChange={handleCreateChannelChange}
                        options={cwChannels.map((ch) => ({ value: String(ch.id), label: ch.name }))}
                      />
                    </div>
                  )}
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                      <label class="block text-[11px] text-black/55 dark:text-white/55 mb-0.5">Priority Override</label>
                      <input
                        type="text"
                        class="vp-input py-1 text-xs"
                        placeholder="Default priority"
                        value={createForm.priority_name}
                        onInput={(e) => setCreateForm({ ...createForm, priority_name: e.currentTarget.value })}
                      />
                    </div>
                    <div>
                      <label class="block text-[11px] text-black/55 dark:text-white/55 mb-0.5">Type Override</label>
                      <input
                        type="text"
                        class="vp-input py-1 text-xs"
                        placeholder="Ticket Type"
                        value={createForm.type_name}
                        onInput={(e) => setCreateForm({ ...createForm, type_name: e.currentTarget.value })}
                      />
                    </div>
                    <div>
                      <label class="block text-[11px] text-black/55 dark:text-white/55 mb-0.5">Subtype Override</label>
                      <input
                        type="text"
                        class="vp-input py-1 text-xs"
                        placeholder="Ticket Subtype"
                        value={createForm.subtype_name}
                        onInput={(e) => setCreateForm({ ...createForm, subtype_name: e.currentTarget.value })}
                      />
                    </div>
                    <div>
                      <label class="block text-[11px] text-black/55 dark:text-white/55 mb-0.5">Item Override</label>
                      <input
                        type="text"
                        class="vp-input py-1 text-xs"
                        placeholder="Ticket Item"
                        value={createForm.item_name}
                        onInput={(e) => setCreateForm({ ...createForm, item_name: e.currentTarget.value })}
                      />
                    </div>
                  </div>
                  <div>
                    <label class="block text-[11px] text-black/55 dark:text-white/55 mb-0.5">
                      Initial Internal Note (Technicians Only — Optional)
                    </label>
                    <textarea
                      rows={2}
                      class="vp-input py-1 text-xs"
                      placeholder="Optional internal analysis note added right after ticket creation..."
                      value={createForm.initial_internal_note}
                      onInput={(e) => setCreateForm({ ...createForm, initial_internal_note: e.currentTarget.value })}
                    />
                  </div>
                  <div class="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setShowCreateForm(false)}
                      class="vp-btn-secondary py-1 px-2.5 text-xs"
                    >
                      Cancel
                    </button>
                    <button type="submit" disabled={psaBusy} class="vp-btn-primary py-1 px-3 text-xs">
                      {psaBusy ? 'Creating...' : 'Create Ticket'}
                    </button>
                  </div>
                </form>
              )}

              {vuln.psa_tickets?.length > 0 ? (
                <div class="space-y-1.5">
                  {vuln.psa_tickets.map((t) => {
                    const href = safeUrl(t.ticket_url);
                    return (
                      <div
                        key={`${t.channel_id}-${t.ticket_id}-${t.company_identifier || ''}`}
                        class="flex items-center justify-between gap-2 text-xs bg-white/70 dark:bg-black/20 px-2.5 py-2 rounded-xl"
                      >
                        <div class="flex items-center gap-2 min-w-0">
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              class="inline-flex items-center gap-1 font-mono font-semibold text-[#0071E3] hover:underline shrink-0"
                            >
                              <span>CW #{t.ticket_id}</span>
                              <ExternalIcon className="w-3 h-3" />
                            </a>
                          ) : (
                            <span class="font-mono font-semibold">CW #{t.ticket_id}</span>
                          )}
                          {(t.company_name || t.company_identifier) && (
                            <span class="vp-badge bg-black/[0.06] dark:bg-white/[0.1] text-black/70 dark:text-white/75 truncate">
                              {t.company_name || t.company_identifier}
                            </span>
                          )}
                          <span class="text-black/55 dark:text-white/55 truncate">{t.channel_name}</span>
                        </div>
                        <div class="flex items-center gap-2 shrink-0">
                          <span
                            class={`vp-badge ${
                              t.remote_closed
                                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                : 'bg-sky-500/15 text-sky-700 dark:text-sky-300'
                            }`}
                          >
                            {t.remote_status || (t.remote_closed ? 'Closed' : 'Open')}
                          </span>
                          {canEdit && (
                            <button
                              type="button"
                              disabled={psaBusy}
                              onClick={() => setPendingUnlink(t)}
                              title="Remove link in VulnPulse without touching ConnectWise"
                              class="text-[11px] text-black/45 dark:text-white/45 hover:text-red-600 dark:hover:text-red-400"
                            >
                              Unlink
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                !showCreateForm &&
                !showLinkForm && (
                  <p class="text-[11px] text-black/50 dark:text-white/45">
                    No linked ConnectWise ticket yet. Creating, linking, or alerting enables two-way status sync.
                  </p>
                )
              )}

              {psaMessage && (
                <div
                  class={`text-[11px] px-2.5 py-1.5 rounded-lg ${
                    psaMessage.ok
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-red-500/10 text-red-700 dark:text-red-300'
                  }`}
                >
                  {psaMessage.text}
                </div>
              )}
            </div>

            <div>
              <h3 class="text-xs font-semibold uppercase tracking-wider text-black/50 dark:text-white/45 mb-1.5">Summary</h3>
              <p class="text-sm font-medium mb-1">{vuln.title}</p>
              <p class="text-xs leading-relaxed text-black/75 dark:text-white/75">{vuln.description || 'No description available.'}</p>
              {vuln.cvss_vector && (
                <div class="mt-2 font-mono text-[11px] px-2.5 py-1.5 rounded-lg bg-black/[0.04] dark:bg-white/[0.05] break-all">
                  {vuln.cvss_vector}
                </div>
              )}
            </div>

            {vuln.is_kev && (
              <div class="p-4 rounded-2xl bg-red-500/[0.07] border border-red-500/20 space-y-1.5">
                <div class="text-xs font-semibold text-red-700 dark:text-red-300">CISA Known Exploited Vulnerability</div>
                <div class="text-xs text-black/75 dark:text-white/75">
                  <strong>Added:</strong> {vuln.kev_date_added || '—'} &nbsp;•&nbsp; <strong>Due:</strong> {vuln.kev_due_date || '—'}
                </div>
                {vuln.kev_known_ransomware && (
                  <div class="text-xs text-black/75 dark:text-white/75">
                    <strong>Ransomware Use:</strong> {vuln.kev_known_ransomware}
                  </div>
                )}
                {vuln.kev_required_action && (
                  <div class="text-xs text-black/80 dark:text-white/80 pt-1">
                    <strong>Required Action:</strong> {vuln.kev_required_action}
                  </div>
                )}
              </div>
            )}

            {vuln.blog_mentions?.length > 0 && (
              <div class="p-3.5 rounded-2xl bg-orange-500/[0.06] border border-orange-500/20 space-y-2">
                <div class="flex items-center justify-between gap-2">
                  <h3 class="text-xs font-semibold text-orange-800 dark:text-orange-300">
                    Vendor Blog &amp; Advisory Coverage ({vuln.blog_source_count} source{vuln.blog_source_count === 1 ? '' : 's'})
                  </h3>
                </div>
                <div class="space-y-1.5">
                  {vuln.blog_mentions.map((m) => {
                    const href = safeUrl(m.link);
                    return (
                      <div
                        key={m.id}
                        class="flex items-center justify-between gap-2 text-xs bg-white/75 dark:bg-black/20 px-2.5 py-2 rounded-xl"
                      >
                        <div class="flex items-center gap-2 min-w-0">
                          <VendorLogo feedId={m.feed_id} name={m.feed_name} url={m.link} size="xs" />
                          <div class="min-w-0">
                            {href ? (
                              <a
                                href={href}
                                target="_blank"
                                rel="noopener noreferrer"
                                class="font-medium text-[#0071E3] hover:underline truncate block"
                              >
                                {m.title}
                              </a>
                            ) : (
                              <span class="font-medium truncate block">{m.title}</span>
                            )}
                            <span class="text-[11px] text-black/50 dark:text-white/50">{m.feed_name}</span>
                          </div>
                        </div>
                        <span class="text-[11px] text-black/45 dark:text-white/45 shrink-0">
                          {formatDate(m.published_at)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div>
              <h3 class="text-xs font-semibold uppercase tracking-wider text-black/50 dark:text-white/45 mb-1.5">Matched Watchlist Rules</h3>
              {vuln.matched_rules?.length ? (
                <div class="flex flex-wrap gap-1.5">
                  {vuln.matched_rules.map((r) => (
                    <span key={r.id} class="vp-badge bg-[#0071E3]/10 text-[#0071E3] dark:text-[#4DA3FF]">
                      {r.name}
                    </span>
                  ))}
                </div>
              ) : (
                <p class="text-xs text-black/50 dark:text-white/45">No watchlist rules matched.</p>
              )}
            </div>

            <div>
              <h3 class="text-xs font-semibold uppercase tracking-wider text-black/50 dark:text-white/45 mb-1.5">External References</h3>
              <div class="space-y-1">
                <a
                  href={`https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`}
                  target="_blank"
                  rel="noreferrer"
                  class="flex items-center gap-1.5 text-xs text-[#0071E3] hover:underline"
                >
                  <span>NVD Detail Page ({vuln.cve_id})</span>
                  <ExternalIcon className="w-3 h-3" />
                </a>
                {(vuln.references || []).slice(0, 6).map((url) => {
                  const href = safeUrl(url);
                  if (!href) return null;
                  return (
                    <a
                      key={href}
                      href={href}
                      target="_blank"
                      rel="noopener noreferrer"
                      class="flex items-center gap-1.5 text-xs text-[#0071E3] hover:underline truncate"
                    >
                      <span class="truncate">{href}</span>
                      <ExternalIcon className="w-3 h-3 shrink-0" />
                    </a>
                  );
                })}
              </div>
            </div>

            {vuln.alert_history?.length > 0 && (
              <div>
                <h3 class="text-xs font-semibold uppercase tracking-wider text-black/50 dark:text-white/45 mb-1.5">Alert Delivery History</h3>
                <div class="space-y-1.5">
                  {vuln.alert_history.map((h) => (
                    <div key={h.id} class="p-2.5 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] text-xs flex items-center justify-between gap-2">
                      <div>
                        <span class="font-medium">{h.channel_name}</span>{' '}
                        <span class="text-black/50 dark:text-white/50">({h.stage})</span>
                        <div class="text-[11px] text-black/55 dark:text-white/55">{h.detail}</div>
                      </div>
                      <span class="text-[11px] text-black/45 dark:text-white/45 shrink-0">{formatDate(h.created_at)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <ConfirmModal
        open={Boolean(pendingUnlink)}
        title="Unlink ConnectWise Ticket"
        message={`Unlink ConnectWise ticket #${pendingUnlink?.ticket_id || ''}? The ticket will remain untouched in ConnectWise, and two-way sync for this link will stop.`}
        confirmLabel="Unlink Ticket"
        danger
        busy={psaBusy}
        onCancel={() => setPendingUnlink(null)}
        onConfirm={() => handleUnlinkTicket(pendingUnlink)}
      />
    </div>
  );
}
