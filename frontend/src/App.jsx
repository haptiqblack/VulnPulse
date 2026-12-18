import { useEffect, useState } from 'preact/hooks';
import { apiFetch } from './api';
import { CommandPalette } from './components/CommandPalette';
import { FluidBackground } from './components/FluidBackground';
import { Sidebar } from './components/Sidebar';
import { Toast } from './components/Toast';
import { Topbar } from './components/Topbar';
import { VulnDetailDrawer } from './components/VulnDetailDrawer';
import { BlogsView } from './views/BlogsView';
import { DashboardView } from './views/DashboardView';
import { FeedsView } from './views/FeedsView';
import { LoginView } from './views/LoginView';
import { ProfileView } from './views/ProfileView';
import { SettingsView } from './views/SettingsView';
import { VulnerabilitiesView } from './views/VulnerabilitiesView';
import { WatchlistView } from './views/WatchlistView';

const TAB_PATHS = {
  dashboard: '/',
  vulnerabilities: '/vulnerabilities',
  watchlist: '/watchlist',
  blogs: '/blogs',
  feeds: '/feeds',
  settings: '/settings',
  profile: '/profile',
};

const SETTINGS_TABS = new Set(['general', 'notifications', 'integrations', 'users', 'backups', 'audit']);

function parseRoute(pathname = '/') {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/channels') {
    return { tab: 'settings', settingsTab: 'notifications' };
  }
  if (clean === '/integrations') {
    return { tab: 'settings', settingsTab: 'integrations' };
  }
  if (clean === '/settings') {
    return { tab: 'settings', settingsTab: '' };
  }
  if (clean.startsWith('/settings/')) {
    const sub = clean.slice('/settings/'.length);
    return { tab: 'settings', settingsTab: SETTINGS_TABS.has(sub) ? sub : '' };
  }
  const match = Object.entries(TAB_PATHS).find(([, path]) => path === clean);
  return { tab: match ? match[0] : 'dashboard', settingsTab: '' };
}

export function App() {
  const [authStatus, setAuthStatus] = useState(null);
  const [activeTab, setActiveTab] = useState(() => parseRoute(window.location.pathname).tab);
  const [darkMode, setDarkMode] = useState(() => document.documentElement.classList.contains('dark'));
  const [animatedBg, setAnimatedBg] = useState(() => {
    try {
      return localStorage.getItem('vp_animated_bg') !== 'false';
    } catch {
      return true;
    }
  });
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState(null);
  const [selectedCve, setSelectedCve] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('cve') || '';
  });
  const [globalSearch, setGlobalSearch] = useState('');
  const [vulnFilters, setVulnFilters] = useState(null);
  const [channelsRouteState, setChannelsRouteState] = useState(null);
  const [settingsSubTab, setSettingsSubTab] = useState(() => parseRoute(window.location.pathname).settingsTab);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [toast, setToast] = useState(null);
  const [forcePw, setForcePw] = useState({ current_password: '', new_password: '', confirm_password: '' });
  const [forcePwBusy, setForcePwBusy] = useState(false);
  const [forcePwError, setForcePwError] = useState('');

  function showToast(message, type = 'success') {
    setToast({ message, type });
  }

  function closeDrawer() {
    setSelectedCve('');
    try {
      const params = new URLSearchParams(window.location.search);
      if (params.has('cve')) {
        params.delete('cve');
        const qs = params.toString();
        const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ''}`;
        window.history.replaceState({}, '', nextUrl);
      }
    } catch {
      // ignore URL error
    }
  }

  function navigateTo(tabId, filterPreset = null) {
    let targetTab = tabId;
    let mergedPreset = filterPreset ? { ...filterPreset } : null;
    if (tabId === 'channels') {
      targetTab = 'settings';
      mergedPreset = { ...(mergedPreset || {}), settingsTab: 'notifications' };
    } else if (tabId === 'integrations') {
      targetTab = 'settings';
      mergedPreset = { ...(mergedPreset || {}), settingsTab: 'integrations' };
    }

    const validTab = TAB_PATHS[targetTab] ? targetTab : 'dashboard';
    setActiveTab(validTab);

    let targetPath = TAB_PATHS[validTab];
    if (mergedPreset) {
      if (mergedPreset.reset) {
        setGlobalSearch(mergedPreset.query !== undefined ? mergedPreset.query : '');
      } else if (mergedPreset.query !== undefined) {
        setGlobalSearch(mergedPreset.query);
      }
      if (validTab === 'vulnerabilities') {
        setVulnFilters({ ...mergedPreset, nonce: Date.now() });
      }
    } else if (validTab === 'vulnerabilities') {
      setVulnFilters(null);
    }

    if (validTab === 'settings') {
      const role = String(authStatus?.role || 'admin').toLowerCase();
      const adminUser = role === 'admin';
      const requestedSub =
        mergedPreset?.settingsTab && SETTINGS_TABS.has(mergedPreset.settingsTab) ? mergedPreset.settingsTab : '';
      const nextSub = !adminUser ? 'notifications' : requestedSub || 'general';
      setSettingsSubTab(nextSub);
      if (
        mergedPreset &&
        (mergedPreset.channelsTab !== undefined || mergedPreset.channelsStatus !== undefined)
      ) {
        setChannelsRouteState({
          tab: mergedPreset.channelsTab || 'history',
          status: mergedPreset.channelsStatus || '',
          nonce: Date.now(),
        });
      } else if (nextSub === 'notifications') {
        setChannelsRouteState(null);
      }
      targetPath = `/settings/${nextSub}`;
    }

    const nextUrl = `${targetPath}${window.location.search || ''}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', nextUrl);
    }
  }

  function handleSettingsTabChange(nextSub) {
    const validSub = SETTINGS_TABS.has(nextSub) ? nextSub : 'general';
    setSettingsSubTab(validSub);
    const targetPath = `/settings/${validSub}`;
    const nextUrl = `${targetPath}${window.location.search || ''}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', nextUrl);
    }
  }

  useEffect(() => {
    function onPopState() {
      const parsed = parseRoute(window.location.pathname);
      setActiveTab(parsed.tab);
      setSettingsSubTab(parsed.settingsTab);
      const params = new URLSearchParams(window.location.search);
      setSelectedCve(params.get('cve') || '');
    }
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  async function checkAuthStatus() {
    try {
      const status = await apiFetch('/api/auth/status');
      setAuthStatus(status);
      return status;
    } catch {
      return null;
    }
  }

  async function refreshOverview() {
    try {
      const [s, h] = await Promise.all([apiFetch('/api/stats'), apiFetch('/api/health')]);
      setStats(s);
      setHealth(h);
    } catch {
      // keep existing state on transient error
    }
  }

  useEffect(() => {
    checkAuthStatus();
    function onUnauthorized() {
      setAuthStatus((prev) => (prev ? { ...prev, authenticated: false } : prev));
    }
    window.addEventListener('vp:unauthorized', onUnauthorized);
    return () => window.removeEventListener('vp:unauthorized', onUnauthorized);
  }, []);

  const isAuthed = authStatus && (authStatus.auth_mode === 'none' || authStatus.authenticated);
  const mustChangePassword = Boolean(isAuthed && authStatus?.must_change_password);
  const userRole = String(authStatus?.role || 'admin').toLowerCase();
  const isAdmin = userRole === 'admin';
  const effectiveTab = activeTab;
  const effectiveSettingsTab = !isAdmin
    ? 'notifications'
    : SETTINGS_TABS.has(settingsSubTab)
    ? settingsSubTab
    : 'general';

  useEffect(() => {
    if (!isAuthed || mustChangePassword) return undefined;
    function onKeyDown(e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isAuthed, mustChangePassword]);

  useEffect(() => {
    if (!isAuthed || mustChangePassword) return undefined;
    refreshOverview();
    const id = setInterval(refreshOverview, 30000);
    return () => clearInterval(id);
  }, [isAuthed, mustChangePassword]);

  async function handleForcedPasswordSubmit(e) {
    e.preventDefault();
    setForcePwError('');
    if (forcePw.new_password.length < 12) {
      setForcePwError('New password must be at least 12 characters.');
      return;
    }
    if (forcePw.new_password !== forcePw.confirm_password) {
      setForcePwError('New passwords do not match.');
      return;
    }
    setForcePwBusy(true);
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: forcePw.current_password,
          new_password: forcePw.new_password,
        }),
      });
      setForcePw({ current_password: '', new_password: '', confirm_password: '' });
      showToast('Password updated.');
      await checkAuthStatus();
    } catch (err) {
      setForcePwError(err.message || 'Could not update password.');
    } finally {
      setForcePwBusy(false);
    }
  }

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setStats(null);
    setHealth(null);
    await checkAuthStatus();
  }

  function toggleTheme() {
    const next = !darkMode;
    setDarkMode(next);
    document.documentElement.classList.toggle('dark', next);
    try {
      localStorage.setItem('vulnpulse-theme', next ? 'dark' : 'light');
    } catch {
      // ignore storage failure
    }
  }

  function toggleAnimatedBg() {
    const next = !animatedBg;
    setAnimatedBg(next);
    try {
      localStorage.setItem('vp_animated_bg', next ? 'true' : 'false');
    } catch {
      // ignore storage failure
    }
  }

  useEffect(() => {
    document.documentElement.classList.toggle('vp-no-glass', !animatedBg);
  }, [animatedBg]);

  async function handleSyncAll() {
    setSyncing(true);
    try {
      await apiFetch('/api/scheduler/trigger/all', { method: 'POST' });
      showToast('All feeds synchronized.');
      await refreshOverview();
      setRefreshKey((k) => k + 1);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setSyncing(false);
    }
  }

  async function handleSeedKev() {
    setSeeding(true);
    try {
      const res = await apiFetch('/api/vulnerabilities/seed-kev', { method: 'POST' });
      showToast(`Seeded ${res.total ?? 0} CISA KEV entries silently.`);
      await refreshOverview();
      setRefreshKey((k) => k + 1);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setSeeding(false);
    }
  }

  function handleGlobalSearch(val) {
    setGlobalSearch(val);
    if (val.trim() && activeTab !== 'vulnerabilities') {
      navigateTo('vulnerabilities');
    }
  }

  if (!authStatus) {
    return (
      <div class="min-h-screen flex items-center justify-center bg-[#F5F5F7] dark:bg-[#0B0C0F] text-xs text-black/50 dark:text-white/50">
        Loading VulnPulse...
      </div>
    );
  }

  if (authStatus.auth_mode === 'local' && !authStatus.authenticated) {
    return (
      <div class="relative min-h-screen">
        <FluidBackground enabled={animatedBg} darkMode={darkMode} />
        <div class="relative z-10">
          <LoginView
            setupRequired={authStatus.setup_required}
            onAuthenticated={async () => {
              await checkAuthStatus();
            }}
          />
        </div>
      </div>
    );
  }

  if (mustChangePassword) {
    return (
      <div class="relative min-h-screen">
        <FluidBackground enabled={animatedBg} darkMode={darkMode} />
        <div class="relative z-10 min-h-screen flex items-center justify-center p-4">
          <div class="vp-card w-full max-w-md p-7 space-y-5 shadow-2xl">
            <div class="space-y-1">
              <h1 class="text-base font-semibold tracking-tight">Set Your New Password</h1>
              <p class="text-xs text-black/60 dark:text-white/60">
                Signed in as <code class="font-mono">{authStatus.username}</code>. Replace your temporary password before continuing.
              </p>
            </div>
            {forcePwError && (
              <div class="p-2.5 rounded-xl bg-red-500/10 border border-red-500/20 text-xs text-red-700 dark:text-red-300">
                {forcePwError}
              </div>
            )}
            <form onSubmit={handleForcedPasswordSubmit} class="space-y-3">
              <div>
                <label class="block text-xs font-medium mb-1">Temporary Password</label>
                <input
                  required
                  type="password"
                  autocomplete="current-password"
                  class="vp-input text-xs"
                  value={forcePw.current_password}
                  onInput={(e) => setForcePw({ ...forcePw, current_password: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">New Password (min 12 chars)</label>
                <input
                  required
                  minLength={12}
                  type="password"
                  autocomplete="new-password"
                  class="vp-input text-xs"
                  value={forcePw.new_password}
                  onInput={(e) => setForcePw({ ...forcePw, new_password: e.currentTarget.value })}
                />
              </div>
              <div>
                <label class="block text-xs font-medium mb-1">Confirm New Password</label>
                <input
                  required
                  minLength={12}
                  type="password"
                  autocomplete="new-password"
                  class="vp-input text-xs"
                  value={forcePw.confirm_password}
                  onInput={(e) => setForcePw({ ...forcePw, confirm_password: e.currentTarget.value })}
                />
              </div>
              <div class="flex items-center justify-between gap-2 pt-2">
                <button type="button" onClick={handleLogout} class="vp-btn-secondary text-xs">
                  Sign Out
                </button>
                <button type="submit" disabled={forcePwBusy} class="vp-btn-primary text-xs">
                  {forcePwBusy ? 'Updating...' : 'Save Password & Continue'}
                </button>
              </div>
            </form>
          </div>
        </div>
        <Toast toast={toast} onDismiss={() => setToast(null)} />
      </div>
    );
  }

  return (
    <div class="relative min-h-screen">
      <FluidBackground enabled={animatedBg} darkMode={darkMode} />

      <div class="relative z-10 min-h-screen flex flex-col md:flex-row">
        <Sidebar
          activeTab={effectiveTab}
          onSelect={navigateTo}
          onQuickFilter={(preset) => navigateTo('vulnerabilities', preset)}
          stats={stats}
          health={health}
          authStatus={authStatus}
          onLogout={handleLogout}
        />

        <div class="flex-1 min-w-0 flex flex-col">
          <Topbar
            activeTab={effectiveTab}
            settingsSubTab={effectiveSettingsTab}
            darkMode={darkMode}
            onToggleTheme={toggleTheme}
            onSyncAll={handleSyncAll}
            syncing={syncing}
            globalSearch={globalSearch}
            onGlobalSearch={handleGlobalSearch}
            onOpenCommandPalette={() => setPaletteOpen(true)}
            stats={stats}
            authStatus={authStatus}
            onNavigate={navigateTo}
            onQuickFilter={(preset) => navigateTo('vulnerabilities', preset)}
          />

          <main class="flex-1 p-5 md:px-7 md:py-7 xl:px-8 max-w-[1680px] w-full mx-auto">
            <div key={effectiveTab} class="vp-page-enter">
              {effectiveTab === 'dashboard' && (
                <DashboardView
                  stats={stats}
                  authStatus={authStatus}
                  onSeedKev={handleSeedKev}
                  seeding={seeding}
                  onSelectCve={setSelectedCve}
                  onNavigate={navigateTo}
                  onToast={showToast}
                  onRefreshStats={refreshOverview}
                  refreshKey={refreshKey}
                />
              )}

              {effectiveTab === 'vulnerabilities' && (
                <VulnerabilitiesView
                  authStatus={authStatus}
                  initialQuery={globalSearch}
                  initialFilters={vulnFilters}
                  onSelectCve={setSelectedCve}
                  refreshKey={refreshKey}
                  onToast={showToast}
                  onRefreshStats={refreshOverview}
                />
              )}

          {effectiveTab === 'watchlist' && (
            <WatchlistView
              authStatus={authStatus}
              onToast={showToast}
              onChanged={() => {
                refreshOverview();
                setRefreshKey((k) => k + 1);
              }}
            />
          )}

          {effectiveTab === 'blogs' && (
            <BlogsView authStatus={authStatus} onToast={showToast} onSelectCve={setSelectedCve} refreshKey={refreshKey} />
          )}

          {effectiveTab === 'feeds' && (
            <FeedsView authStatus={authStatus} onToast={showToast} onSelectCve={setSelectedCve} refreshKey={refreshKey} />
          )}

          {effectiveTab === 'settings' && (
            <SettingsView
              health={health}
              stats={stats}
              authStatus={authStatus}
              initialTab={effectiveSettingsTab}
              onTabChange={handleSettingsTabChange}
              channelsRouteState={channelsRouteState}
              animatedBg={animatedBg}
              onToggleAnimatedBg={toggleAnimatedBg}
              onToast={showToast}
              onSeedKev={handleSeedKev}
              seeding={seeding}
              onRefreshHealth={refreshOverview}
              onChanged={refreshOverview}
              onAuthUpdated={checkAuthStatus}
              onOpenProfile={() => navigateTo('profile')}
            />
          )}

          {effectiveTab === 'profile' && (
            <ProfileView
              authStatus={authStatus}
              onProfileUpdated={checkAuthStatus}
              onToast={showToast}
            />
          )}
            </div>
          </main>
        </div>
      </div>

      <VulnDetailDrawer
        cveId={selectedCve}
        authStatus={authStatus}
        onClose={closeDrawer}
        onStatusUpdated={() => {
          refreshOverview();
          setRefreshKey((k) => k + 1);
        }}
      />

      <CommandPalette
        open={paletteOpen}
        authStatus={authStatus}
        onClose={() => setPaletteOpen(false)}
        onNavigate={navigateTo}
        onSelectCve={setSelectedCve}
        onToggleTheme={toggleTheme}
        onToggleAnimatedBg={toggleAnimatedBg}
        onSyncAll={handleSyncAll}
        darkMode={darkMode}
        animatedBg={animatedBg}
      />

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
