import { useRef, useState } from 'preact/hooks';

function parseTags(raw) {
  const seen = new Set();
  const list = [];
  String(raw || '')
    .split(/[,;\r\n]+/)
    .forEach((part) => {
      const cleaned = part.trim();
      if (!cleaned) return;
      const key = cleaned.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        list.push(cleaned);
      }
    });
  return list;
}

export function TagInput({
  value = '',
  onChange,
  placeholder = 'Type keyword and press Enter...',
  ariaLabel = '',
}) {
  const [draft, setDraft] = useState('');
  const [copied, setCopied] = useState(false);
  const inputRef = useRef(null);

  const tags = parseTags(value);

  function commitTokens(rawText, baseTags = tags) {
    const incoming = parseTags(rawText);
    if (incoming.length === 0) return;
    const seen = new Set(baseTags.map((t) => t.toLowerCase()));
    const next = [...baseTags];
    incoming.forEach((tok) => {
      const key = tok.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        next.push(tok);
      }
    });
    onChange?.(next.join(', '));
  }

  function removeTag(index) {
    const next = tags.filter((_, i) => i !== index);
    onChange?.(next.join(', '));
    inputRef.current?.focus();
  }

  function handleKeyDown(e) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      if (draft.trim()) {
        commitTokens(draft);
        setDraft('');
      }
    } else if (e.key === 'Tab') {
      if (draft.trim()) {
        e.preventDefault();
        commitTokens(draft);
        setDraft('');
      }
    } else if (e.key === 'Backspace' && !draft && tags.length > 0) {
      e.preventDefault();
      removeTag(tags.length - 1);
    }
  }

  function handlePaste(e) {
    const text = e.clipboardData?.getData('text') || '';
    if (!text) return;
    if (/[,;\r\n]/.test(text) || text.trim().includes(',')) {
      e.preventDefault();
      const combined = draft.trim() ? `${draft},${text}` : text;
      commitTokens(combined);
      setDraft('');
    }
  }

  function handleCopy() {
    if (!tags.length || !navigator.clipboard?.writeText) return;
    navigator.clipboard
      .writeText(tags.join(', '))
      .then(() => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      })
      .catch(() => {});
  }

  return (
    <div>
      <div
        onClick={() => inputRef.current?.focus()}
        class="min-h-[42px] w-full px-2.5 py-2 rounded-lg bg-black/[0.03] dark:bg-white/[0.05] border border-black/[0.1] dark:border-white/[0.12] focus-within:outline-none focus-within:ring-2 focus-within:ring-black/15 dark:focus-within:ring-white/20 focus-within:border-black/30 dark:focus-within:border-white/30 flex flex-wrap items-center gap-1.5 cursor-text transition"
      >
        {tags.map((tag, idx) => (
          <span
            key={tag.toLowerCase()}
            class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md font-mono text-xs bg-black/[0.06] dark:bg-white/[0.10] border border-black/[0.08] dark:border-white/[0.12] text-[#1D1D1F] dark:text-[#F5F5F7]"
          >
            <span>{tag}</span>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                removeTag(idx);
              }}
              aria-label={`Remove ${tag}`}
              class="text-black/45 hover:text-red-600 dark:text-white/45 dark:hover:text-red-400 leading-none px-0.5"
            >
              ×
            </button>
          </span>
        ))}
        <input
          ref={inputRef}
          type="text"
          aria-label={ariaLabel}
          value={draft}
          placeholder={tags.length ? 'Add more or paste list...' : placeholder}
          onInput={(e) => setDraft(e.currentTarget.value)}
          onKeyDown={handleKeyDown}
          onPaste={handlePaste}
          onBlur={() => {
            if (draft.trim()) {
              commitTokens(draft);
              setDraft('');
            }
          }}
          class="flex-1 min-w-[140px] bg-transparent text-xs font-mono text-[#1D1D1F] dark:text-[#F5F5F7] placeholder-black/40 dark:placeholder-white/35 focus:outline-none py-0.5"
        />
      </div>

      {tags.length > 0 && (
        <div class="flex items-center justify-between gap-2 mt-1 text-[11px] text-black/45 dark:text-white/45">
          <span class="font-mono">
            {tags.length} {tags.length === 1 ? 'keyword' : 'keywords'}
          </span>
          <div class="flex items-center gap-2.5">
            <button
              type="button"
              onClick={handleCopy}
              class="hover:text-black dark:hover:text-white transition"
            >
              {copied ? 'Copied' : 'Copy list'}
            </button>
            <button
              type="button"
              onClick={() => {
                onChange?.('');
                setDraft('');
                inputRef.current?.focus();
              }}
              class="hover:text-red-600 dark:hover:text-red-400 transition"
            >
              Clear
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
