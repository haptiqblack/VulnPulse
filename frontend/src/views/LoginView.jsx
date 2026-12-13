import { useState } from 'preact/hooks';
import { apiFetch } from '../api';
import { BrandLogo } from '../components/BrandLogo';

export function LoginView({ setupRequired, onAuthenticated }) {
  const [setupToken, setSetupToken] = useState('');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (setupRequired) {
      if (password.length < 12) {
        setError('Password must be at least 12 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      if (setupRequired) {
        await apiFetch('/api/auth/setup', {
          method: 'POST',
          body: JSON.stringify({
            setup_token: setupToken.trim(),
            username: username.trim() || 'admin',
            password,
          }),
        });
      } else {
        await apiFetch('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            username: username.trim(),
            password,
          }),
        });
      }
      await onAuthenticated?.();
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div class="min-h-screen flex items-center justify-center p-4">
      <div class="vp-card w-full max-w-md p-7 space-y-6">
        <div class="flex items-center gap-3">
          <BrandLogo size="lg" />
          <div>
            <h1 class="text-lg font-semibold tracking-tight">VulnPulse</h1>
            <p class="text-xs text-black/55 dark:text-white/50">
              {setupRequired ? 'First-Run Admin Account Setup' : 'Sign in to continue'}
            </p>
          </div>
        </div>

        {setupRequired && (
          <div class="p-3.5 rounded-xl bg-[#0071E3]/[0.08] border border-[#0071E3]/20 text-xs text-black/75 dark:text-white/80 space-y-1">
            <div class="font-semibold text-[#0071E3] dark:text-[#4DA3FF]">Setup Token Required</div>
            <p>
              Retrieve your one-time setup token from the container logs:
            </p>
            <code class="block font-mono text-[11px] bg-black/[0.06] dark:bg-white/[0.08] px-2 py-1 rounded">
              docker logs vulnpulse
            </code>
          </div>
        )}

        {error && (
          <div class="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-xs text-red-700 dark:text-red-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} class="space-y-4">
          {setupRequired && (
            <div>
              <label class="block text-xs font-medium mb-1">Setup Token *</label>
              <input
                required
                class="vp-input font-mono"
                placeholder="Paste setup token from docker logs"
                value={setupToken}
                onInput={(e) => setSetupToken(e.currentTarget.value)}
              />
            </div>
          )}

          <div>
            <label class="block text-xs font-medium mb-1">Username *</label>
            <input
              required
              autocomplete="username"
              class="vp-input"
              value={username}
              onInput={(e) => setUsername(e.currentTarget.value)}
            />
          </div>

          <div>
            <label class="block text-xs font-medium mb-1">
              Password * {setupRequired ? '(min 12 characters)' : ''}
            </label>
            <input
              required
              type="password"
              autocomplete={setupRequired ? 'new-password' : 'current-password'}
              class="vp-input"
              value={password}
              onInput={(e) => setPassword(e.currentTarget.value)}
            />
          </div>

          {setupRequired && (
            <div>
              <label class="block text-xs font-medium mb-1">Confirm Password *</label>
              <input
                required
                type="password"
                autocomplete="new-password"
                class="vp-input"
                value={confirmPassword}
                onInput={(e) => setConfirmPassword(e.currentTarget.value)}
              />
            </div>
          )}

          <button type="submit" disabled={submitting} class="vp-btn-primary w-full py-2.5">
            {submitting
              ? setupRequired
                ? 'Creating Admin Account...'
                : 'Signing In...'
              : setupRequired
              ? 'Create Admin Account'
              : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
}
