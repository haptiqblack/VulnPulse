import { useEffect, useState } from 'preact/hooks';

const SIZE_CLASSES = {
  xs: 'w-5 h-5 text-[9px]',
  sm: 'w-8 h-8 text-xs',
  md: 'w-10 h-10 text-sm',
  lg: 'w-16 h-16 text-xl',
};

const ROLE_COLORS = {
  admin: 'bg-blue-500/15 text-blue-700 dark:text-blue-300 ring-1 ring-blue-500/25',
  analyst: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 ring-1 ring-emerald-500/25',
  viewer: 'bg-black/[0.08] text-black/75 dark:bg-white/[0.12] dark:text-white/80 ring-1 ring-black/10 dark:ring-white/15',
};

export function roleBadgeClass(role) {
  const r = String(role || 'viewer').toLowerCase();
  if (r === 'admin') return 'bg-blue-500/15 text-blue-700 dark:text-blue-300';
  if (r === 'analyst') return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';
  return 'bg-black/[0.07] dark:bg-white/[0.1] text-black/70 dark:text-white/75';
}

function getInitials(displayName, username) {
  const src = String(displayName || username || 'U').trim();
  const parts = src.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

export function UserAvatar({ user, size = 'sm', className = '' }) {
  const avatarUrl = user?.avatar_url || '';
  const [imgError, setImgError] = useState(false);

  useEffect(() => {
    setImgError(false);
  }, [avatarUrl]);

  const sizeCls = SIZE_CLASSES[size] || SIZE_CLASSES.sm;
  const roleKey = String(user?.role || 'viewer').toLowerCase();
  const colorCls = ROLE_COLORS[roleKey] || ROLE_COLORS.viewer;
  const initials = getInitials(user?.display_name, user?.username);

  if (avatarUrl && !imgError) {
    return (
      <img
        src={avatarUrl}
        alt={user?.display_name || user?.username || 'User avatar'}
        onError={() => setImgError(true)}
        class={`rounded-full object-cover shrink-0 ring-1 ring-black/10 dark:ring-white/15 ${sizeCls} ${className}`}
      />
    );
  }

  return (
    <div
      class={`rounded-full flex items-center justify-center font-semibold tracking-tight shrink-0 select-none ${sizeCls} ${colorCls} ${className}`}
      aria-label={user?.display_name || user?.username || 'User'}
    >
      {initials}
    </div>
  );
}
