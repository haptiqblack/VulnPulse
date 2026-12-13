import { createPortal } from 'preact/compat';
import { useEffect, useRef, useState } from 'preact/hooks';
import { CheckIcon, ChevronDownIcon } from './Icons';

export function Select({
  value,
  onChange,
  options = [],
  placeholder = 'Select...',
  disabled = false,
  className = '',
  compact = false,
  searchable = false,
  searchPlaceholder = 'Search...',
  ariaLabel,
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const [menuStyle, setMenuStyle] = useState({});
  const triggerRef = useRef(null);
  const menuRef = useRef(null);
  const searchInputRef = useRef(null);

  const normalized = options.map((opt) =>
    typeof opt === 'object' && opt !== null
      ? { value: String(opt.value), label: String(opt.label ?? opt.value), sublabel: opt.sublabel || '' }
      : { value: String(opt), label: String(opt), sublabel: '' },
  );

  const qLower = searchable ? query.trim().toLowerCase() : '';
  const visibleOptions = qLower
    ? normalized.filter(
        (opt) =>
          opt.label.toLowerCase().includes(qLower) ||
          opt.sublabel.toLowerCase().includes(qLower) ||
          opt.value.toLowerCase().includes(qLower),
      )
    : normalized;

  const currentVal = value === undefined || value === null ? '' : String(value);
  const selectedIndex = normalized.findIndex((o) => o.value === currentVal);
  const selected = selectedIndex >= 0 ? normalized[selectedIndex] : null;

  function getPositionStyle() {
    if (!triggerRef.current) return {};
    const rect = triggerRef.current.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const estimatedHeight = Math.min(searchable ? 290 : 240, visibleOptions.length * 36 + (searchable ? 56 : 12));
    const openUpward = spaceBelow < estimatedHeight && rect.top > spaceBelow;
    const maxAllowedWidth = Math.max(rect.width, Math.min(480, window.innerWidth - 16));

    const style = {
      position: 'fixed',
      left: `${Math.max(8, Math.min(rect.left, window.innerWidth - Math.max(rect.width, 180) - 8))}px`,
      minWidth: `${rect.width}px`,
      maxWidth: `${maxAllowedWidth}px`,
      zIndex: 70,
    };

    if (openUpward) {
      style.bottom = `${window.innerHeight - rect.top + 6}px`;
    } else {
      style.top = `${rect.bottom + 6}px`;
    }
    return style;
  }

  function toggleOpen() {
    if (disabled) return;
    setOpen((prev) => {
      const next = !prev;
      if (next) {
        setQuery('');
        setMenuStyle(getPositionStyle());
      }
      return next;
    });
  }

  useEffect(() => {
    if (!open) return undefined;
    setMenuStyle(getPositionStyle());
    setActiveIndex(selectedIndex >= 0 ? selectedIndex : 0);
    if (searchable) {
      requestAnimationFrame(() => searchInputRef.current?.focus({ preventScroll: true }));
    }

    function handleOutside(e) {
      if (
        triggerRef.current?.contains(e.target) ||
        menuRef.current?.contains(e.target)
      ) {
        return;
      }
      setOpen(false);
    }
    function handleResize() {
      setOpen(false);
    }
    function handleScroll(e) {
      if (menuRef.current && e?.target && menuRef.current.contains(e.target)) {
        return;
      }
      setOpen(false);
    }

    document.addEventListener('mousedown', handleOutside);
    window.addEventListener('resize', handleResize);
    window.addEventListener('scroll', handleScroll, true);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [open, selectedIndex]);

  function selectOption(opt) {
    setOpen(false);
    if (opt && opt.value !== currentVal) {
      onChange?.(opt.value);
    }
    triggerRef.current?.focus();
  }

  function handleKeyDown(e) {
    if (disabled) return;
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        setMenuStyle(getPositionStyle());
        setOpen(true);
      }
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((idx) => (visibleOptions.length ? (idx + 1) % visibleOptions.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((idx) => (visibleOptions.length ? (idx - 1 + visibleOptions.length) % visibleOptions.length : 0));
    } else if (e.key === 'Enter' || (e.key === ' ' && !searchable)) {
      e.preventDefault();
      const target = visibleOptions[activeIndex] || visibleOptions[0];
      if (target) selectOption(target);
    }
  }

  const menuNode = open ? (
    <div
      ref={menuRef}
      role="listbox"
      style={menuStyle}
      onKeyDown={handleKeyDown}
      class="rounded-xl bg-white dark:bg-[#1C1E26] border border-black/[0.08] dark:border-white/[0.12] shadow-xl p-1 max-h-72 overflow-y-auto"
    >
      {searchable && (
        <div class="sticky top-0 z-10 bg-white dark:bg-[#1C1E26] pb-1 mb-1 border-b border-black/[0.06] dark:border-white/[0.08]">
          <input
            ref={searchInputRef}
            type="search"
            value={query}
            placeholder={searchPlaceholder}
            onInput={(e) => {
              setQuery(e.currentTarget.value);
              setActiveIndex(0);
            }}
            onClick={(e) => e.stopPropagation()}
            class="w-full px-2.5 py-1.5 text-xs rounded-lg bg-black/[0.04] dark:bg-white/[0.06] border border-black/[0.08] dark:border-white/[0.1] text-[#1D1D1F] dark:text-[#F5F5F7] focus:outline-none focus:ring-1 focus:ring-[#0071E3]"
          />
        </div>
      )}
      {visibleOptions.length === 0 ? (
        <div class="px-2.5 py-2 text-xs text-black/45 dark:text-white/45">No matching options</div>
      ) : (
        visibleOptions.map((opt, idx) => {
          const isSelected = opt.value === currentVal;
          const isActive = idx === activeIndex;
          return (
            <button
              key={opt.value}
              type="button"
              role="option"
              aria-selected={isSelected}
              onMouseEnter={() => setActiveIndex(idx)}
              onClick={() => selectOption(opt)}
              class={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-left text-xs transition ${
                isSelected
                  ? 'bg-black/[0.08] text-[#111318] dark:bg-white/[0.14] dark:text-white font-semibold'
                  : isActive
                  ? 'bg-black/[0.05] dark:bg-white/[0.08] text-[#1D1D1F] dark:text-[#F5F5F7]'
                  : 'text-[#1D1D1F] dark:text-[#F5F5F7] hover:bg-black/[0.05] dark:hover:bg-white/[0.08]'
              }`}
            >
              <span class="truncate">
                {opt.label}
                {opt.sublabel && (
                  <span class="ml-1.5 text-[11px] text-black/45 dark:text-white/45">{opt.sublabel}</span>
                )}
              </span>
              {isSelected && <CheckIcon className="w-3.5 h-3.5 shrink-0" />}
            </button>
          );
        })
      )}
    </div>
  ) : null;

  return (
    <div class={`relative inline-block ${className || 'w-full'}`}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={toggleOpen}
        onKeyDown={handleKeyDown}
        class={`w-full flex items-center justify-between gap-2 text-left rounded-lg border transition focus:outline-none focus:ring-2 focus:ring-black/15 dark:focus:ring-white/20 focus:border-black/30 dark:focus:border-white/30 ${
          compact ? 'px-3 py-1.5 text-xs' : 'px-3 py-2 text-sm'
        } ${
          disabled
            ? 'opacity-60 cursor-not-allowed bg-black/[0.03] dark:bg-white/[0.04] border-black/[0.08] dark:border-white/[0.1] text-black/60 dark:text-white/55'
            : 'bg-white dark:bg-[#1E2028] border-black/[0.12] dark:border-white/[0.14] hover:border-black/25 dark:hover:border-white/25 text-[#1D1D1F] dark:text-[#F5F5F7] cursor-pointer shadow-sm'
        }`}
      >
        <span class="truncate">{selected ? selected.label : placeholder}</span>
        <ChevronDownIcon
          className={`w-3.5 h-3.5 shrink-0 text-black/45 dark:text-white/45 transition-transform duration-150 ${
            open ? 'rotate-180' : ''
          }`}
        />
      </button>

      {menuNode && typeof document !== 'undefined' ? createPortal(menuNode, document.body) : menuNode}
    </div>
  );
}
