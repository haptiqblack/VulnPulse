import { useEffect, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ConfirmModal } from './ConfirmModal';
import { CloseIcon, EditIcon, PlusIcon, RefreshIcon, TrashIcon } from './Icons';
import { Select } from './Select';
import { roleBadgeClass, UserAvatar } from './UserAvatar';

const ROLE_OPTIONS = [
  { value: 'viewer', label: 'Viewer (Read-Only)' },
  { value: 'analyst', label: 'Analyst (Triage & Feeds)' },
  { value: 'admin', label: 'Admin (Full Access)' },
];

function generateStrongPassword(len = 16) {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*';
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += charset[buf[i] % charset.length];
  }
  return out;
}

export function UsersPanel({ authStatus, onToast, onSelfUpdated }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState({
    username: '',
    display_name: '',
    role: 'analyst',
    password: '',
    must_change_password: true,
  });
  const [savingCreate, setSavingCreate] = useState(false);

  const [editingUser, setEditingUser] = useState(null);
  const [editForm, setEditForm] = useState({ display_name: '', role: 'analyst', enabled: true });
  const [savingEdit, setSavingEdit] = useState(false);

  const [resetUser, setResetUser] = useState(null);
  const [resetForm, setResetForm] = useState({ new_password: '', must_change_password: true });
  const [savingReset, setSavingReset] = useState(false);

  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState(null);
  const [revoking, setRevoking] = useState(false);

  async function loadUsers() {
    setLoading(true);
    try {
      const res = await apiFetch('/api/users');
      setUsers(res.items || []);
    } catch (err) {
      onToast(err.message || 'Could not load users.', 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadUsers();
  }, []);

  function openCreateModal() {
    setCreateForm({
      username: '',
      display_name: '',
      role: 'analyst',
      password: generateStrongPassword(),
      must_change_password: true,
    });
    setCreateOpen(true);
  }

  function openEditModal(u) {
    setEditingUser(u);
    setEditForm({
      display_name: u.display_name || u.username,
      role: u.role,
      enabled: Boolean(u.enabled),
    });
  }

  function openResetModal(u) {
    setResetUser(u);
    setResetForm({
      new_password: generateStrongPassword(),
      must_change_password: true,
    });
  }

  async function handleCreateUser(e) {
    e.preventDefault();
    setSavingCreate(true);
    try {
      await apiFetch('/api/users', {
        method: 'POST',
        body: JSON.stringify(createForm),
      });
      onToast(`Created user "${createForm.username.trim()}".`);
      setCreateOpen(false);
      await loadUsers();
    } catch (err) {
      onToast(err.message || 'Could not create user.', 'error');
    } finally {
      setSavingCreate(false);
    }
  }

  async function handleEditUser(e) {
    e.preventDefault();
    if (!editingUser) return;
    setSavingEdit(true);
    try {
      await apiFetch(`/api/users/${editingUser.id}`, {
        method: 'PATCH',
        body: JSON.stringify(editForm),
      });
      onToast(`Updated "${editingUser.username}".`);
      if (editingUser.id === authStatus?.user_id) {
        await onSelfUpdated?.();
      }
      setEditingUser(null);
      await loadUsers();
    } catch (err) {
      onToast(err.message || 'Could not update user.', 'error');
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleResetPassword(e) {
    e.preventDefault();
    if (!resetUser) return;
    setSavingReset(true);
    try {
      await apiFetch(`/api/users/${resetUser.id}/reset-password`, {
        method: 'POST',
        body: JSON.stringify(resetForm),
      });
      onToast(`Password reset for "${resetUser.username}".`);
      setResetUser(null);
      await loadUsers();
    } catch (err) {
      onToast(err.message || 'Could not reset password.', 'error');
    } finally {
      setSavingReset(false);
    }
  }

  async function confirmRevokeSessions() {
    if (!pendingRevoke) return;
    setRevoking(true);
    try {
      const res = await apiFetch(`/api/users/${pendingRevoke.id}/revoke-sessions`, { method: 'POST' });
      onToast(`Revoked ${res.revoked ?? 0} session(s) for "${pendingRevoke.username}".`);
      setPendingRevoke(null);
      await loadUsers();
    } catch (err) {
      onToast(err.message || 'Could not revoke sessions.', 'error');
    } finally {
      setRevoking(false);
    }
  }

  async function confirmDeleteUser() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/users/${pendingDelete.id}`, { method: 'DELETE' });
      onToast(`Deleted user "${pendingDelete.username}".`);
      setPendingDelete(null);
      await loadUsers();
    } catch (err) {
      onToast(err.message || 'Could not delete user.', 'error');
    } finally {
      setDeleting(false);
    }
  }

  function copyText(text) {
    if (navigator.clipboard?.writeText && text) {
      navigator.clipboard.writeText(text).then(() => onToast('Copied temporary password.')).catch(() => {});
    }
  }

  if (authStatus?.auth_mode !== 'local') {
    return (
      <div class="vp-card p-6 text-xs text-black/65 dark:text-white/65">
        Built-in user management is disabled because <code class="font-mono">AUTH_MODE=none</code>. Configure <code class="font-mono">TRUSTED_USER_HEADER</code> behind your SSO reverse proxy for per-user audit attribution.
      </div>
    );
  }

  return (
    <div class="space-y-4">
      <div class="vp-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-sm font-semibold">Team Accounts &amp; Roles ({users.length})</h2>
          <p class="text-[11px] text-black/55 dark:text-white/55 mt-0.5">
            Assign <strong>Admin</strong> (full config &amp; backups), <strong>Analyst</strong> (triage, PSA tickets, rules, feeds), or <strong>Viewer</strong> (read-only).
          </p>
        </div>
        <button type="button" onClick={openCreateModal} class="vp-btn-primary py-1.5 px-3 text-xs">
          <PlusIcon className="w-3.5 h-3.5" />
          <span>Add User</span>
        </button>
      </div>

      <div class="vp-card overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse text-xs">
            <thead>
              <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                <th class="py-3 px-4 font-medium">User</th>
                <th class="py-3 px-4 font-medium">Role</th>
                <th class="py-3 px-4 font-medium">Status</th>
                <th class="py-3 px-4 font-medium">Sessions</th>
                <th class="py-3 px-4 font-medium">Last Login</th>
                <th class="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
              {loading ? (
                <tr><td colSpan={6} class="py-6 px-4"><div class="vp-skeleton h-6 w-full" /></td></tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={6} class="py-8 text-center text-black/50 dark:text-white/50">
                    No local user accounts found.
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const isSelf = u.id === authStatus?.user_id;
                  return (
                    <tr key={u.id}>
                      <td class="py-3 px-4">
                        <div class="flex items-center gap-2.5">
                          <UserAvatar user={u} size="sm" />
                          <div class="min-w-0">
                            <div class="font-medium truncate">
                              {u.display_name}
                              {isSelf && <span class="ml-1.5 text-[10px] text-black/45 dark:text-white/45">(you)</span>}
                            </div>
                            <div class="font-mono text-[11px] text-black/50 dark:text-white/50">@{u.username}</div>
                          </div>
                        </div>
                      </td>
                      <td class="py-3 px-4">
                        <span class={`vp-badge uppercase text-[10px] font-semibold ${roleBadgeClass(u.role)}`}>
                          {u.role}
                        </span>
                      </td>
                      <td class="py-3 px-4">
                        <div class="flex flex-wrap items-center gap-1">
                          <span
                            class={`vp-badge text-[10px] ${
                              u.enabled
                                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                                : 'bg-red-500/12 text-red-700 dark:text-red-300'
                            }`}
                          >
                            {u.enabled ? 'Active' : 'Disabled'}
                          </span>
                          {u.must_change_password && (
                            <span class="vp-badge bg-amber-500/12 text-amber-700 dark:text-amber-300 text-[10px]">
                              Temp PW
                            </span>
                          )}
                        </div>
                      </td>
                      <td class="py-3 px-4 font-mono">{u.active_sessions}</td>
                      <td class="py-3 px-4 whitespace-nowrap text-black/55 dark:text-white/55">
                        {u.last_login_at ? formatDate(u.last_login_at) : 'Never'}
                      </td>
                      <td class="py-3 px-4 text-right whitespace-nowrap">
                        <div class="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => openEditModal(u)}
                            class="vp-btn-secondary py-1 px-2 text-xs"
                            title="Edit user"
                          >
                            <EditIcon className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => openResetModal(u)}
                            class="vp-btn-secondary py-1 px-2 text-[11px]"
                            title="Reset password"
                          >
                            Reset PW
                          </button>
                          <button
                            type="button"
                            disabled={u.active_sessions === 0}
                            onClick={() => setPendingRevoke(u)}
                            class="vp-btn-secondary py-1 px-2 text-[11px] disabled:opacity-40"
                            title="Revoke active sessions"
                          >
                            Revoke
                          </button>
                          <button
                            type="button"
                            disabled={isSelf}
                            onClick={() => setPendingDelete(u)}
                            class="vp-btn-secondary py-1 px-2 text-xs text-red-600 disabled:opacity-40"
                            title="Delete user"
                          >
                            <TrashIcon className="w-3.5 h-3.5" />
                          </button>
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

      {createOpen && (
        <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45 backdrop-blur-sm">
          <form onSubmit={handleCreateUser} class="vp-card w-full max-w-md p-5 space-y-4 shadow-2xl">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold">Add Team User</h3>
              <button type="button" onClick={() => setCreateOpen(false)} class="vp-btn-secondary p-1">
                <CloseIcon className="w-4 h-4" />
              </button>
            </div>
            <div class="space-y-3">
              <div>
                <label class="block text-xs font-medium mb-1">Username *</label>
                <input
                  required
                  minLength={2}
                  maxLength={64}
                  pattern="[A-Za-z0-9._-]+"
                  placeholder="jsmith"
                  class="vp-input font-mono text-xs"
                  value={createForm.username}
                  onInput={(e) => setCreateForm({ ...createForm, username: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Display Name</label>
                <input
                  maxLength={80}
                  placeholder="Jane Smith"
                  class="vp-input text-xs"
                  value={createForm.display_name}
                  onInput={(e) => setCreateForm({ ...createForm, display_name: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Role</label>
                <Select
                  value={createForm.role}
                  options={ROLE_OPTIONS}
                  onChange={(val) => setCreateForm({ ...createForm, role: val })}
                />
              </div>
              <div>
                <div class="flex items-center justify-between mb-1">
                  <label class="text-xs font-medium">Temporary Password (min 12 chars) *</label>
                  <div class="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyText(createForm.password)}
                      class="text-[11px] text-[#0071E3] hover:underline"
                    >
                      Copy
                    </button>
                    <button
                      type="button"
                      onClick={() => setCreateForm({ ...createForm, password: generateStrongPassword() })}
                      class="text-[11px] text-[#0071E3] hover:underline inline-flex items-center gap-1"
                    >
                      <RefreshIcon className="w-3 h-3" />
                      <span>Generate</span>
                    </button>
                  </div>
                </div>
                <input
                  required
                  minLength={12}
                  maxLength={256}
                  class="vp-input font-mono text-xs"
                  value={createForm.password}
                  onInput={(e) => setCreateForm({ ...createForm, password: e.currentTarget.value })}
                />
              </div>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={createForm.must_change_password}
                  onChange={(e) => setCreateForm({ ...createForm, must_change_password: e.currentTarget.checked })}
                  class="accent-[#0071E3] rounded w-4 h-4"
                />
                <span>Require password change on first login</span>
              </label>
            </div>
            <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
              <button type="button" onClick={() => setCreateOpen(false)} class="vp-btn-secondary py-1.5 px-3 text-xs">
                Cancel
              </button>
              <button type="submit" disabled={savingCreate} class="vp-btn-primary py-1.5 px-4 text-xs">
                {savingCreate ? 'Creating...' : 'Create User'}
              </button>
            </div>
          </form>
        </div>
      )}

      {editingUser && (
        <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45 backdrop-blur-sm">
          <form onSubmit={handleEditUser} class="vp-card w-full max-w-md p-5 space-y-4 shadow-2xl">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold">Edit @{editingUser.username}</h3>
              <button type="button" onClick={() => setEditingUser(null)} class="vp-btn-secondary p-1">
                <CloseIcon className="w-4 h-4" />
              </button>
            </div>
            <div class="space-y-3">
              <div>
                <label class="block text-xs font-medium mb-1">Display Name</label>
                <input
                  required
                  maxLength={80}
                  class="vp-input text-xs"
                  value={editForm.display_name}
                  onInput={(e) => setEditForm({ ...editForm, display_name: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Role</label>
                <Select
                  value={editForm.role}
                  options={ROLE_OPTIONS}
                  onChange={(val) => setEditForm({ ...editForm, role: val })}
                />
              </div>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={editForm.enabled}
                  disabled={editingUser.id === authStatus?.user_id}
                  onChange={(e) => setEditForm({ ...editForm, enabled: e.currentTarget.checked })}
                  class="accent-[#0071E3] rounded w-4 h-4"
                />
                <span>Account enabled (disabling immediately revokes sessions)</span>
              </label>
            </div>
            <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
              <button type="button" onClick={() => setEditingUser(null)} class="vp-btn-secondary py-1.5 px-3 text-xs">
                Cancel
              </button>
              <button type="submit" disabled={savingEdit} class="vp-btn-primary py-1.5 px-4 text-xs">
                {savingEdit ? 'Saving...' : 'Save User'}
              </button>
            </div>
          </form>
        </div>
      )}

      {resetUser && (
        <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45 backdrop-blur-sm">
          <form onSubmit={handleResetPassword} class="vp-card w-full max-w-md p-5 space-y-4 shadow-2xl">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold">Reset Password for @{resetUser.username}</h3>
              <button type="button" onClick={() => setResetUser(null)} class="vp-btn-secondary p-1">
                <CloseIcon className="w-4 h-4" />
              </button>
            </div>
            <div class="space-y-3">
              <div>
                <div class="flex items-center justify-between mb-1">
                  <label class="text-xs font-medium">New Temporary Password *</label>
                  <div class="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyText(resetForm.new_password)}
                      class="text-[11px] text-[#0071E3] hover:underline"
                    >
                      Copy
                    </button>
                    <button
                      type="button"
                      onClick={() => setResetForm({ ...resetForm, new_password: generateStrongPassword() })}
                      class="text-[11px] text-[#0071E3] hover:underline"
                    >
                      Generate
                    </button>
                  </div>
                </div>
                <input
                  required
                  minLength={12}
                  maxLength={256}
                  class="vp-input font-mono text-xs"
                  value={resetForm.new_password}
                  onInput={(e) => setResetForm({ ...resetForm, new_password: e.currentTarget.value })}
                />
              </div>
              <label class="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={resetForm.must_change_password}
                  onChange={(e) => setResetForm({ ...resetForm, must_change_password: e.currentTarget.checked })}
                  class="accent-[#0071E3] rounded w-4 h-4"
                />
                <span>Require user to change password on next sign-in</span>
              </label>
            </div>
            <div class="flex justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
              <button type="button" onClick={() => setResetUser(null)} class="vp-btn-secondary py-1.5 px-3 text-xs">
                Cancel
              </button>
              <button type="submit" disabled={savingReset} class="vp-btn-primary py-1.5 px-4 text-xs">
                {savingReset ? 'Resetting...' : 'Reset Password'}
              </button>
            </div>
          </form>
        </div>
      )}

      <ConfirmModal
        open={Boolean(pendingRevoke)}
        title="Revoke User Sessions"
        message={`Sign out all active sessions for "${pendingRevoke?.username || ''}"?`}
        confirmLabel="Revoke Sessions"
        danger
        busy={revoking}
        onCancel={() => setPendingRevoke(null)}
        onConfirm={confirmRevokeSessions}
      />

      <ConfirmModal
        open={Boolean(pendingDelete)}
        title="Delete User Account"
        message={`Delete user "${pendingDelete?.username || ''}"? Existing audit log entries will keep their username for attribution.`}
        confirmLabel="Delete User"
        danger
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDeleteUser}
      />
    </div>
  );
}
