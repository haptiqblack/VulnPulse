import { useEffect } from 'preact/hooks';
import { CloseIcon } from './Icons';

export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}) {
  useEffect(() => {
    if (!open) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape' && !busy) {
        onCancel?.();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  return (
    <div
      class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45 backdrop-blur-sm"
      onClick={() => {
        if (!busy) onCancel?.();
      }}
    >
      <div
        class="vp-card w-full max-w-md p-5 space-y-4 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-labelledby="vp-confirm-title"
      >
        <div class="flex items-start justify-between gap-3">
          <h3 id="vp-confirm-title" class="text-sm font-semibold">
            {title}
          </h3>
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            class="vp-btn-secondary p-1 text-black/50 dark:text-white/50 disabled:opacity-50"
            aria-label="Close confirmation dialog"
          >
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        <p class="text-xs leading-relaxed text-black/70 dark:text-white/70">{message}</p>

        <div class="flex items-center justify-end gap-2 pt-2 border-t border-black/[0.06] dark:border-white/[0.08]">
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            class="vp-btn-secondary py-1.5 px-3 text-xs disabled:opacity-50"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            class={`${
              danger
                ? 'px-3.5 py-1.5 rounded-xl text-xs font-medium bg-red-600 hover:bg-red-700 text-white shadow-sm transition disabled:opacity-50'
                : 'vp-btn-primary py-1.5 px-3.5 text-xs disabled:opacity-50'
            }`}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
