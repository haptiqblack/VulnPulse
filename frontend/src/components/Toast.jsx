import { CheckIcon, CloseIcon } from './Icons';

export function Toast({ toast, onDismiss }) {
  if (!toast) return null;
  const isError = toast.type === 'error';

  return (
    <div class="fixed bottom-5 right-5 z-50 max-w-sm">
      <div
        class={`flex items-center gap-3 px-4 py-3 rounded-2xl shadow-lg border backdrop-blur-xl text-sm ${
          isError
            ? 'bg-red-50/95 dark:bg-red-950/90 border-red-200 dark:border-red-800 text-red-800 dark:text-red-200'
            : 'bg-white/95 dark:bg-[#1C1E24]/95 border-black/10 dark:border-white/10 text-[#1D1D1F] dark:text-[#F5F5F7]'
        }`}
      >
        <span
          class={`w-6 h-6 rounded-full flex items-center justify-center shrink-0 ${
            isError ? 'bg-red-500/15 text-red-600' : 'bg-emerald-500/15 text-emerald-600'
          }`}
        >
          {isError ? <CloseIcon className="w-3.5 h-3.5" /> : <CheckIcon className="w-3.5 h-3.5" />}
        </span>
        <span class="flex-1 text-xs font-medium">{toast.message}</span>
        <button type="button" onClick={onDismiss} class="text-black/40 dark:text-white/40 hover:text-black dark:hover:text-white">
          <CloseIcon className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
