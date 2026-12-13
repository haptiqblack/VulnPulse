import { useState } from 'preact/hooks';

const failedVersions = new Map();
const iconVersions = new Map();

export function bustVendorIconCache(feedId) {
  if (!feedId) return;
  failedVersions.delete(feedId);
  iconVersions.set(feedId, (iconVersions.get(feedId) || 0) + 1);
}

function SophosSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path
        d="M17.5 6.5H10.5C8.57 6.5 7 7.84 7 9.5C7 11.16 8.57 12.2 10.8 12.45L13.5 12.75C15.5 13 17 14.05 17 15.75C17 17.55 15.35 18.8 13.2 18.8H6.5"
        stroke="currentColor"
        stroke-width="2.4"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <path d="M16.5 4.2L19 6.5L16.5 8.8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  );
}

function HuntressSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path
        d="M4.5 6.5L9 10L12 6L15 10L19.5 6.5V12.8C19.5 16.9 16.2 20.1 12 21.2C7.8 20.1 4.5 16.9 4.5 12.8V6.5Z"
        stroke="currentColor"
        stroke-width="2"
        stroke-linejoin="round"
      />
      <circle cx="9.4" cy="12.5" r="1.2" fill="currentColor" />
      <circle cx="14.6" cy="12.5" r="1.2" fill="currentColor" />
    </svg>
  );
}

function CrowdStrikeSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path
        d="M3 10.5L11.5 6.2L21 4.5L15.6 11.2L19.5 13.5L12.5 15.2L9.2 20L8.8 14.2L3 10.5Z"
        fill="currentColor"
      />
    </svg>
  );
}

function SentinelOneSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path d="M12 3.5L19.5 7.8V16.2L12 20.5L4.5 16.2V7.8L12 3.5Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round" />
      <path d="M12 7.5V16.5" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" />
    </svg>
  );
}

function PaloAltoSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path d="M5 12L10 7L12.5 9.5L7.5 14.5L5 12Z" fill="currentColor" />
      <path d="M9.5 16.5L14.5 11.5L17 14L12 19L9.5 16.5Z" fill="currentColor" />
      <path d="M11.5 5.5L16.5 10.5L19 8L14 3L11.5 5.5Z" fill="currentColor" opacity="0.7" />
    </svg>
  );
}

function FortinetSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <rect x="4" y="5" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="9.75" y="5" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="15.5" y="5" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="4" y="10.1" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="15.5" y="10.1" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="4" y="15.2" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="9.75" y="15.2" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
      <rect x="15.5" y="15.2" width="4.5" height="3.8" rx="0.8" fill="currentColor" />
    </svg>
  );
}

function CiscoSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <path d="M4 13V10M8 15V8M12 17V6M16 15V8M20 13V10" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" />
    </svg>
  );
}

function MicrosoftSvg({ className = 'w-4 h-4' }) {
  return (
    <svg class={className} viewBox="0 0 24 24" fill="none">
      <rect x="4" y="4" width="7.2" height="7.2" rx="1" fill="currentColor" />
      <rect x="12.8" y="4" width="7.2" height="7.2" rx="1" fill="currentColor" opacity="0.85" />
      <rect x="4" y="12.8" width="7.2" height="7.2" rx="1" fill="currentColor" opacity="0.85" />
      <rect x="12.8" y="12.8" width="7.2" height="7.2" rx="1" fill="currentColor" opacity="0.7" />
    </svg>
  );
}

const BRAND_PRESETS = [
  {
    key: 'sophos',
    match: /sophos/i,
    colorHex: '#005BC8',
    textClass: 'text-[#005BC8] dark:text-[#5CA7FF]',
    pillClass: 'bg-[#005BC8]/10 text-[#005BC8] dark:bg-[#005BC8]/20 dark:text-[#6EB2FF] border border-[#005BC8]/20',
    activePillClass: 'bg-[#005BC8] text-white shadow-sm',
    barClass: 'bg-[#005BC8]',
    iconBgClass: 'bg-[#005BC8]/12 text-[#005BC8] dark:bg-[#005BC8]/25 dark:text-[#6EB2FF]',
    Icon: SophosSvg,
  },
  {
    key: 'huntress',
    match: /huntress/i,
    colorHex: '#00837B',
    textClass: 'text-[#00837B] dark:text-[#2DD4BF]',
    pillClass: 'bg-[#00837B]/10 text-[#00756D] dark:bg-[#00B4A6]/20 dark:text-[#2DD4BF] border border-[#00837B]/20',
    activePillClass: 'bg-[#00837B] text-white shadow-sm',
    barClass: 'bg-[#00837B]',
    iconBgClass: 'bg-[#00837B]/12 text-[#00837B] dark:bg-[#00B4A6]/20 dark:text-[#2DD4BF]',
    Icon: HuntressSvg,
  },
  {
    key: 'crowdstrike',
    match: /crowdstrike/i,
    colorHex: '#E01E24',
    textClass: 'text-[#C8191F] dark:text-[#FF5A5F]',
    pillClass: 'bg-[#E01E24]/10 text-[#C8191F] dark:bg-[#E01E24]/20 dark:text-[#FF6B6F] border border-[#E01E24]/20',
    activePillClass: 'bg-[#E01E24] text-white shadow-sm',
    barClass: 'bg-[#E01E24]',
    iconBgClass: 'bg-[#E01E24]/12 text-[#E01E24] dark:bg-[#E01E24]/25 dark:text-[#FF6B6F]',
    Icon: CrowdStrikeSvg,
  },
  {
    key: 'sentinelone',
    match: /sentinelone/i,
    colorHex: '#6B0AEA',
    textClass: 'text-[#6B0AEA] dark:text-[#B47BFF]',
    pillClass: 'bg-[#6B0AEA]/10 text-[#6B0AEA] dark:bg-[#6B0AEA]/25 dark:text-[#C192FF] border border-[#6B0AEA]/20',
    activePillClass: 'bg-[#6B0AEA] text-white shadow-sm',
    barClass: 'bg-[#6B0AEA]',
    iconBgClass: 'bg-[#6B0AEA]/12 text-[#6B0AEA] dark:bg-[#6B0AEA]/25 dark:text-[#C192FF]',
    Icon: SentinelOneSvg,
  },
  {
    key: 'paloalto',
    match: /palo\s*alto|unit\s*42/i,
    colorHex: '#FA582D',
    textClass: 'text-[#D8431B] dark:text-[#FF8361]',
    pillClass: 'bg-[#FA582D]/10 text-[#D8431B] dark:bg-[#FA582D]/20 dark:text-[#FF8C6B] border border-[#FA582D]/20',
    activePillClass: 'bg-[#FA582D] text-white shadow-sm',
    barClass: 'bg-[#FA582D]',
    iconBgClass: 'bg-[#FA582D]/12 text-[#FA582D] dark:bg-[#FA582D]/20 dark:text-[#FF8C6B]',
    Icon: PaloAltoSvg,
  },
  {
    key: 'fortinet',
    match: /fortinet|fortiguard/i,
    colorHex: '#EE3124',
    textClass: 'text-[#CC2419] dark:text-[#FF6B60]',
    pillClass: 'bg-[#EE3124]/10 text-[#CC2419] dark:bg-[#EE3124]/20 dark:text-[#FF786E] border border-[#EE3124]/20',
    activePillClass: 'bg-[#EE3124] text-white shadow-sm',
    barClass: 'bg-[#EE3124]',
    iconBgClass: 'bg-[#EE3124]/12 text-[#EE3124] dark:bg-[#EE3124]/20 dark:text-[#FF786E]',
    Icon: FortinetSvg,
  },
  {
    key: 'cisco',
    match: /cisco|talos/i,
    colorHex: '#049FD9',
    textClass: 'text-[#0284B5] dark:text-[#4CC9F5]',
    pillClass: 'bg-[#049FD9]/10 text-[#0284B5] dark:bg-[#049FD9]/20 dark:text-[#4CC9F5] border border-[#049FD9]/20',
    activePillClass: 'bg-[#049FD9] text-white shadow-sm',
    barClass: 'bg-[#049FD9]',
    iconBgClass: 'bg-[#049FD9]/12 text-[#049FD9] dark:bg-[#049FD9]/20 dark:text-[#4CC9F5]',
    Icon: CiscoSvg,
  },
  {
    key: 'microsoft',
    match: /microsoft|msrc/i,
    colorHex: '#0078D4',
    textClass: 'text-[#0078D4] dark:text-[#57B2FF]',
    pillClass: 'bg-[#0078D4]/10 text-[#0078D4] dark:bg-[#0078D4]/20 dark:text-[#57B2FF] border border-[#0078D4]/20',
    activePillClass: 'bg-[#0078D4] text-white shadow-sm',
    barClass: 'bg-[#0078D4]',
    iconBgClass: 'bg-[#0078D4]/12 text-[#0078D4] dark:bg-[#0078D4]/20 dark:text-[#57B2FF]',
    Icon: MicrosoftSvg,
  },
  {
    key: 'cisa',
    match: /\bcisa\b/i,
    colorHex: '#005288',
    textClass: 'text-[#005288] dark:text-[#66AEE6]',
    pillClass: 'bg-[#005288]/10 text-[#005288] dark:bg-[#005288]/25 dark:text-[#78B9EB] border border-[#005288]/20',
    activePillClass: 'bg-[#005288] text-white shadow-sm',
    barClass: 'bg-[#005288]',
    iconBgClass: 'bg-[#005288]/12 text-[#005288] dark:bg-[#005288]/25 dark:text-[#78B9EB]',
    Icon: null,
  },
  {
    key: 'bleepingcomputer',
    match: /bleeping/i,
    colorHex: '#2563EB',
    textClass: 'text-[#2563EB] dark:text-[#60A5FA]',
    pillClass: 'bg-[#2563EB]/10 text-[#2563EB] dark:bg-[#2563EB]/20 dark:text-[#60A5FA] border border-[#2563EB]/20',
    activePillClass: 'bg-[#2563EB] text-white shadow-sm',
    barClass: 'bg-[#2563EB]',
    iconBgClass: 'bg-[#2563EB]/12 text-[#2563EB] dark:bg-[#2563EB]/20 dark:text-[#60A5FA]',
    Icon: null,
  },
  {
    key: 'arcticwolf',
    match: /arctic\s*wolf/i,
    colorHex: '#0EA5E9',
    textClass: 'text-[#0284C7] dark:text-[#38BDF8]',
    pillClass: 'bg-[#0EA5E9]/10 text-[#0284C7] dark:bg-[#0EA5E9]/20 dark:text-[#38BDF8] border border-[#0EA5E9]/20',
    activePillClass: 'bg-[#0EA5E9] text-white shadow-sm',
    barClass: 'bg-[#0EA5E9]',
    iconBgClass: 'bg-[#0EA5E9]/12 text-[#0284C7] dark:bg-[#0EA5E9]/20 dark:text-[#38BDF8]',
    Icon: null,
  },
  {
    key: 'rapid7',
    match: /rapid\s*7/i,
    colorHex: '#EA580C',
    textClass: 'text-[#EA580C] dark:text-[#FB923C]',
    pillClass: 'bg-[#EA580C]/10 text-[#C2410C] dark:bg-[#EA580C]/20 dark:text-[#FB923C] border border-[#EA580C]/20',
    activePillClass: 'bg-[#EA580C] text-white shadow-sm',
    barClass: 'bg-[#EA580C]',
    iconBgClass: 'bg-[#EA580C]/12 text-[#EA580C] dark:bg-[#EA580C]/20 dark:text-[#FB923C]',
    Icon: null,
  },
  {
    key: 'watchtowr',
    match: /watchtowr/i,
    colorHex: '#10B981',
    textClass: 'text-[#059669] dark:text-[#34D399]',
    pillClass: 'bg-[#10B981]/10 text-[#047857] dark:bg-[#10B981]/20 dark:text-[#34D399] border border-[#10B981]/20',
    activePillClass: 'bg-[#10B981] text-white shadow-sm',
    barClass: 'bg-[#10B981]',
    iconBgClass: 'bg-[#10B981]/12 text-[#059669] dark:bg-[#10B981]/20 dark:text-[#34D399]',
    Icon: null,
  },
  {
    key: 'sans',
    match: /\bsans\b|isc\.sans/i,
    colorHex: '#D97706',
    textClass: 'text-[#B45309] dark:text-[#FBBF24]',
    pillClass: 'bg-[#D97706]/10 text-[#B45309] dark:bg-[#D97706]/20 dark:text-[#FBBF24] border border-[#D97706]/20',
    activePillClass: 'bg-[#D97706] text-white shadow-sm',
    barClass: 'bg-[#D97706]',
    iconBgClass: 'bg-[#D97706]/12 text-[#B45309] dark:bg-[#D97706]/20 dark:text-[#FBBF24]',
    Icon: null,
  },
  {
    key: 'hackernews',
    match: /hacker\s*news/i,
    colorHex: '#6366F1',
    textClass: 'text-[#4F46E5] dark:text-[#818CF8]',
    pillClass: 'bg-[#6366F1]/10 text-[#4F46E5] dark:bg-[#6366F1]/20 dark:text-[#818CF8] border border-[#6366F1]/20',
    activePillClass: 'bg-[#6366F1] text-white shadow-sm',
    barClass: 'bg-[#6366F1]',
    iconBgClass: 'bg-[#6366F1]/12 text-[#4F46E5] dark:bg-[#6366F1]/20 dark:text-[#818CF8]',
    Icon: null,
  },
];

const FALLBACK_BRAND = {
  key: 'custom',
  colorHex: '#0071E3',
  textClass: 'text-[#0071E3] dark:text-[#4DA3FF]',
  pillClass: 'bg-[#0071E3]/10 text-[#0071E3] dark:bg-[#0A84FF]/15 dark:text-[#4DA3FF] border border-[#0071E3]/20',
  activePillClass: 'bg-[#0071E3] text-white shadow-sm',
  barClass: 'bg-[#0071E3]',
  iconBgClass: 'bg-[#0071E3]/12 text-[#0071E3] dark:bg-[#0A84FF]/20 dark:text-[#4DA3FF]',
  Icon: null,
};

export function getVendorBrand(name = '', url = '') {
  const haystack = `${name} ${url}`;
  const found = BRAND_PRESETS.find((b) => b.match.test(haystack));
  return found || FALLBACK_BRAND;
}

function getInitials(name = '') {
  const parts = String(name).trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'VB';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
}

export function VendorLogo({ feedId = null, name = '', url = '', size = 'md', inverted = false, version = '' }) {
  const brand = getVendorBrand(name, url);
  const Icon = brand.Icon;
  const runtimeVer = feedId ? (iconVersions.get(feedId) || '') : '';
  const verTag = [version, runtimeVer].filter(Boolean).join('-');
  const [, setTick] = useState(0);
  const failed = Boolean(feedId && failedVersions.has(feedId) && failedVersions.get(feedId) === verTag);

  const boxSizes = {
    xs: 'w-4 h-4 rounded-md text-[9px]',
    sm: 'w-6 h-6 rounded-lg text-[10px]',
    md: 'w-9 h-9 rounded-xl text-xs',
  };
  const svgSizes = {
    xs: 'w-3 h-3',
    sm: 'w-3.5 h-3.5',
    md: 'w-5 h-5',
  };

  if (feedId && !failed) {
    const src = verTag ? `/api/feeds/${feedId}/icon?v=${encodeURIComponent(verTag)}` : `/api/feeds/${feedId}/icon`;
    const imgSurface = inverted
      ? 'bg-black/20 ring-1 ring-white/20'
      : 'bg-white dark:bg-[#1E222B] ring-1 ring-black/[0.06] dark:ring-white/[0.12]';
    return (
      <span
        class={`inline-flex items-center justify-center shrink-0 overflow-hidden ${imgSurface} ${boxSizes[size] || boxSizes.md}`}
        aria-hidden="true"
      >
        <img
          src={src}
          alt=""
          loading="lazy"
          class="w-full h-full object-contain p-[2px]"
          onError={() => {
            failedVersions.set(feedId, verTag);
            setTick((n) => n + 1);
          }}
        />
      </span>
    );
  }

  const colorStyle = inverted ? 'bg-white/20 text-white' : brand.iconBgClass;

  return (
    <span
      class={`inline-flex items-center justify-center shrink-0 font-bold tracking-tight ${boxSizes[size] || boxSizes.md} ${colorStyle}`}
      aria-hidden="true"
    >
      {Icon ? <Icon className={svgSizes[size] || svgSizes.md} /> : getInitials(name)}
    </span>
  );
}
