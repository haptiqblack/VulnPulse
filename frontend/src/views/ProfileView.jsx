import { useEffect, useRef, useState } from 'preact/hooks';
import { apiFetch, formatDate } from '../api';
import { ConfirmModal } from '../components/ConfirmModal';
import { TrashIcon, UploadIcon } from '../components/Icons';
import { roleBadgeClass, UserAvatar } from '../components/UserAvatar';

export function ProfileView({ authStatus, onProfileUpdated, onToast }) {
  const [displayName, setDisplayName] = useState(authStatus?.display_name || authStatus?.username || '');
  const [savingProfile, setSavingProfile] = useState(false);
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const [removingAvatar, setRemovingAvatar] = useState(false);
  const fileRef = useRef(null);

  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '', confirm_password: '' });
  const [changingPw, setChangingPw] = useState(false);

  const [sessions, setSessions] = useState([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [confirmRevokeOpen, setConfirmRevokeOpen] = useState(false);
  const [revoking, setRevoking] = useState(false);

  useEffect(() => {
    setDisplayName(authStatus?.display_name || authStatus?.username || '');
  }, [authStatus?.display_name, authStatus?.username]);

  async function loadSessions() {
    if (authStatus?.auth_mode !== 'local') {
      setSessions([]);
      return;
    }
    setSessionsLoading(true);
    try {
      const res = await apiFetch('/api/auth/sessions');
      setSessions(res.items || []);
    } catch {
      setSessions([]);
    } finally {
      setSessionsLoading(false);
    }
  }

  useEffect(() => {
    loadSessions();
  }, [authStatus?.auth_mode]);

  const isLocal = authStatus?.auth_mode === 'local';
  const roleLabel = String(authStatus?.role || 'viewer').toUpperCase();

  async function handleSaveDisplayName(e) {
    e.preventDefault();
    const cleaned = displayName.trim();
    if (!cleaned) {
      onToast('Display name cannot be empty.', 'error');
      return;
    }
    setSavingProfile(true);
    try {
      await apiFetch('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ display_name: cleaned }),
      });
      onToast('Profile updated.');
      await onProfileUpdated?.();
    } catch (err) {
      onToast(err.message || 'Could not update profile.', 'error');
    } finally {
      setSavingProfile(false);
    }
  }

  function handleAvatarFile(e) {
    const file = e.currentTarget.files?.[0];
    e.currentTarget.value = '';
    if (!file) return;
    if (file.size > 1_048_576) {
      onToast('Profile picture must be under 1 MB.', 'error');
      return;
    }
    const reader = new FileReader();
    reader.onload = async () => {
      setUploadingAvatar(true);
      try {
        await apiFetch('/api/auth/profile/avatar', {
          method: 'POST',
          body: JSON.stringify({ image_base64: String(reader.result || '') }),
        });
        onToast('Profile picture updated.');
        await onProfileUpdated?.();
      } catch (err) {
        onToast(err.message || 'Could not upload photo.', 'error');
      } finally {
        setUploadingAvatar(false);
      }
    };
    reader.readAsDataURL(file);
  }

  async function handleRemoveAvatar() {
    setRemovingAvatar(true);
    try {
      await apiFetch('/api/auth/profile/avatar', { method: 'DELETE' });
      onToast('Profile picture removed.');
      await onProfileUpdated?.();
    } catch (err) {
      onToast(err.message || 'Could not remove photo.', 'error');
    } finally {
      setRemovingAvatar(false);
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    if (pwForm.new_password.length < 12) {
      onToast('New password must be at least 12 characters.', 'error');
      return;
    }
    if (pwForm.new_password !== pwForm.confirm_password) {
      onToast('New passwords do not match.', 'error');
      return;
    }
    setChangingPw(true);
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: pwForm.current_password,
          new_password: pwForm.new_password,
        }),
      });
      setPwForm({ current_password: '', new_password: '', confirm_password: '' });
      onToast('Password updated and other sessions revoked.');
      await loadSessions();
    } catch (err) {
      onToast(err.message || 'Could not update password.', 'error');
    } finally {
      setChangingPw(false);
    }
  }

  async function confirmRevokeOtherSessions() {
    setRevoking(true);
    try {
      const res = await apiFetch('/api/auth/sessions/revoke-others', { method: 'POST' });
      onToast(`Revoked ${res.revoked ?? 0} other active session(s).`);
      setConfirmRevokeOpen(false);
      await loadSessions();
    } catch (err) {
      onToast(err.message || 'Could not revoke sessions.', 'error');
    } finally {
      setRevoking(false);
    }
  }

  return (
    <div class="space-y-6 max-w-4xl">
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div class="vp-card p-6 lg:col-span-2 space-y-5">
          <div class="flex flex-wrap items-center gap-4">
            <UserAvatar user={authStatus} size="lg" />
            <div class="min-w-0 flex-1 space-y-1">
              <div class="flex items-center flex-wrap gap-2">
                <h2 class="text-base font-semibold truncate">
                  {authStatus?.display_name || authStatus?.username || 'User'}
                </h2>
                <span class={`vp-badge text-[10px] font-semibold uppercase ${roleBadgeClass(authStatus?.role)}`}>
                  {roleLabel}
                </span>
              </div>
              <div class="text-xs font-mono text-black/55 dark:text-white/55">
                @{authStatus?.username || 'admin'}
              </div>
              {isLocal && (
                <div class="flex flex-wrap items-center gap-2 pt-1.5">
                  <input
                    ref={fileRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    class="hidden"
                    onChange={handleAvatarFile}
                  />
                  <button
                    type="button"
                    disabled={uploadingAvatar}
                    onClick={() => fileRef.current?.click()}
                    class="vp-btn-secondary py-1.5 px-3 text-xs"
                  >
                    <UploadIcon className="w-3.5 h-3.5" />
                    <span>{uploadingAvatar ? 'Uploading...' : 'Upload Photo'}</span>
                  </button>
                  {authStatus?.has_avatar && (
                    <button
                      type="button"
                      disabled={removingAvatar}
                      onClick={handleRemoveAvatar}
                      class="vp-btn-secondary py-1.5 px-2.5 text-xs text-red-600"
                    >
                      <TrashIcon className="w-3.5 h-3.5" />
                      <span>{removingAvatar ? 'Removing...' : 'Remove'}</span>
                    </button>
                  )}
                  <span class="text-[11px] text-black/45 dark:text-white/45">PNG, JPEG, or WebP (max 1 MB)</span>
                </div>
              )}
            </div>
          </div>

          {isLocal ? (
            <form onSubmit={handleSaveDisplayName} class="space-y-3 pt-4 border-t border-black/[0.06] dark:border-white/[0.08]">
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label class="block text-xs font-medium mb-1">Display Name</label>
                  <input
                    required
                    maxLength={80}
                    class="vp-input"
                    value={displayName}
                    onInput={(e) => setDisplayName(e.currentTarget.value)}
                  />
                </div>
                <div>
                  <label class="block text-xs font-medium mb-1">Username</label>
                  <input disabled class="vp-input opacity-65 font-mono" value={authStatus?.username || ''} />
                </div>
              </div>
              <div class="flex justify-end">
                <button type="submit" disabled={savingProfile} class="vp-btn-primary text-xs">
                  {savingProfile ? 'Saving...' : 'Save Profile'}
                </button>
              </div>
            </form>
          ) : (
            <p class="text-xs text-black/60 dark:text-white/60 pt-3 border-t border-black/[0.06] dark:border-white/[0.08]">
              Authentication is managed externally (<code class="font-mono">AUTH_MODE=none</code>). Audit attribution uses your proxy user identity.
            </p>
          )}
        </div>

        {isLocal && (
          <form onSubmit={handleChangePassword} class="vp-card p-6 space-y-3">
            <h2 class="text-sm font-semibold">Change Password</h2>
            <p class="text-[11px] text-black/55 dark:text-white/55">
              Updating your password automatically signs out all other active sessions for your account.
            </p>
            <input
              required
              type="password"
              autocomplete="current-password"
              placeholder="Current password"
              class="vp-input py-1.5 text-xs"
              value={pwForm.current_password}
              onInput={(e) => setPwForm({ ...pwForm, current_password: e.currentTarget.value })}
            />
            <input
              required
              type="password"
              autocomplete="new-password"
              placeholder="New password (min 12 chars)"
              class="vp-input py-1.5 text-xs"
              value={pwForm.new_password}
              onInput={(e) => setPwForm({ ...pwForm, new_password: e.currentTarget.value })}
            />
            <input
              required
              type="password"
              autocomplete="new-password"
              placeholder="Confirm new password"
              class="vp-input py-1.5 text-xs"
              value={pwForm.confirm_password}
              onInput={(e) => setPwForm({ ...pwForm, confirm_password: e.currentTarget.value })}
            />
            <button type="submit" disabled={changingPw} class="vp-btn-secondary w-full py-1.5 text-xs">
              {changingPw ? 'Updating...' : 'Update Password'}
            </button>
          </form>
        )}
      </div>

      {isLocal && (
        <div class="vp-card overflow-hidden">
          <div class="px-5 py-3.5 border-b border-black/[0.06] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 class="text-sm font-semibold">My Active Sessions ({sessions.length})</h3>
              <p class="text-[11px] text-black/50 dark:text-white/50">
                Active browsers signed in as <code class="font-mono">{authStatus?.username}</code>.
              </p>
            </div>
            <button
              type="button"
              disabled={sessions.length <= 1 || revoking}
              onClick={() => setConfirmRevokeOpen(true)}
              class="vp-btn-secondary py-1.5 px-3 text-xs disabled:opacity-50"
            >
              Revoke Other Sessions
            </button>
          </div>
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse text-xs">
              <thead>
                <tr class="border-b border-black/[0.06] dark:border-white/[0.08] text-black/50 dark:text-white/50">
                  <th class="py-3 px-4 font-medium">Session</th>
                  <th class="py-3 px-4 font-medium">Client</th>
                  <th class="py-3 px-4 font-medium">Last Active</th>
                  <th class="py-3 px-4 font-medium">Expires</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-black/[0.05] dark:divide-white/[0.06]">
                {sessionsLoading ? (
                  <tr><td colSpan={4} class="py-6 px-4"><div class="vp-skeleton h-5 w-full" /></td></tr>
                ) : sessions.length === 0 ? (
                  <tr>
                    <td colSpan={4} class="py-6 text-center text-black/50 dark:text-white/50">
                      No active sessions found.
                    </td>
                  </tr>
                ) : (
                  sessions.map((s) => (
                    <tr key={`${s.id_prefix}-${s.created_at}`}>
                      <td class="py-2.5 px-4 font-mono text-[11px]">
                        {s.id_prefix}
                        {s.is_current && (
                          <span class="ml-2 vp-badge bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 text-[10px]">
                            Current
                          </span>
                        )}
                      </td>
                      <td class="py-2.5 px-4 max-w-sm truncate text-black/70 dark:text-white/70">
                        {s.user_agent || 'Browser'}
                      </td>
                      <td class="py-2.5 px-4 whitespace-nowrap text-black/55 dark:text-white/55">
                        {formatDate(s.last_seen_at)}
                      </td>
                      <td class="py-2.5 px-4 whitespace-nowrap text-black/55 dark:text-white/55">
                        {formatDate(s.expires_at)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmRevokeOpen}
        title="Revoke Other Sessions"
        message={`Sign out ${Math.max(0, sessions.length - 1)} other active session(s) for your account? This browser will remain signed in.`}
        confirmLabel="Revoke Sessions"
        danger
        busy={revoking}
        onCancel={() => setConfirmRevokeOpen(false)}
        onConfirm={confirmRevokeOtherSessions}
      />
    </div>
  );
}
