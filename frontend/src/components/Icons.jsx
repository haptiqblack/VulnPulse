const iconProps = (cls = 'w-4 h-4') => ({
  class: cls,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  'stroke-width': '1.8',
  'stroke-linecap': 'round',
  'stroke-linejoin': 'round',
});

export function ShieldIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M12 3l8 3.5v5.5c0 5.1-3.4 9.5-8 11-4.6-1.5-8-5.9-8-11V6.5L12 3z" />
      <path d="M8.5 12.2h2l1.2-2.8 1.5 5.4 1.3-2.6h1.8" />
    </svg>
  );
}

export function ActivityIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M3 12h4l3-7 4 14 3-7h4" />
    </svg>
  );
}

export function AlertIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </svg>
  );
}

export function FilterIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M3 6h18" />
      <path d="M7 12h10" />
      <path d="M10 18h4" />
    </svg>
  );
}

export function RssIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M4 11a9 9 0 019 9" />
      <path d="M4 4a16 16 0 0116 16" />
      <circle cx="5" cy="19" r="1" />
    </svg>
  );
}

export function BellIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.7 21a2 2 0 01-3.4 0" />
    </svg>
  );
}

export function SlidersIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M4 21v-7" />
      <path d="M4 10V3" />
      <path d="M12 21v-9" />
      <path d="M12 8V3" />
      <path d="M20 21v-5" />
      <path d="M20 12V3" />
      <path d="M2 14h4" />
      <path d="M10 8h4" />
      <path d="M18 16h4" />
    </svg>
  );
}

export function SunIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </svg>
  );
}

export function MoonIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z" />
    </svg>
  );
}

export function SearchIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <circle cx="11" cy="11" r="7" />
      <path d="M21 21l-4.3-4.3" />
    </svg>
  );
}

export function RefreshIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M21 12a9 9 0 11-2.6-6.4" />
      <path d="M21 3v6h-6" />
    </svg>
  );
}

export function PlusIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

export function DownloadIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
      <path d="M7 10l5 5 5-5" />
      <path d="M12 15V3" />
    </svg>
  );
}

export function UploadIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
      <path d="M17 8l-5-5-5 5" />
      <path d="M12 3v12" />
    </svg>
  );
}

export function CloseIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M18 6L6 18M6 6l12 12" />
    </svg>
  );
}

export function ExternalIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M18 13v6a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2h6" />
      <path d="M15 3h6v6" />
      <path d="M10 14L21 3" />
    </svg>
  );
}

export function TrashIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M3 6h18" />
      <path d="M8 6V4h8v2" />
      <path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6" />
    </svg>
  );
}

export function EditIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4L16.5 3.5z" />
    </svg>
  );
}

export function SendIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M22 2L11 13" />
      <path d="M22 2l-7 20-4-9-9-4 20-7z" />
    </svg>
  );
}

export function CheckIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M20 6L9 17l-5-5" />
    </svg>
  );
}

export function BookOpenIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M2 4h6a4 4 0 014 4v12a3 3 0 00-3-3H2z" />
      <path d="M22 4h-6a4 4 0 00-4 4v12a3 3 0 013-3h7z" />
    </svg>
  );
}

export function ChevronDownIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M6 9l6 6 6-6" />
    </svg>
  );
}

export function PlugIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M12 22v-5" />
      <path d="M9 8V2" />
      <path d="M15 8V2" />
      <path d="M18 8v5a6 6 0 01-12 0V8h12z" />
    </svg>
  );
}

export function ArrowLeftIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M19 12H5" />
      <path d="M12 19l-7-7 7-7" />
    </svg>
  );
}

export function UserIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2" />
      <circle cx="12" cy="7" r="4" />
    </svg>
  );
}

export function UsersIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2" />
      <circle cx="9" cy="7" r="4" />
      <path d="M23 21v-2a4 4 0 00-3-3.87" />
      <path d="M16 3.13a4 4 0 010 7.75" />
    </svg>
  );
}

export function LogOutIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4" />
      <path d="M16 17l5-5-5-5" />
      <path d="M21 12H9" />
    </svg>
  );
}

export function DatabaseIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <ellipse cx="12" cy="5" rx="8" ry="3" />
      <path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5" />
      <path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3" />
    </svg>
  );
}

export function FileTextIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" />
      <path d="M14 2v6h6" />
      <path d="M8 13h8" />
      <path d="M8 17h5" />
    </svg>
  );
}

export function ChevronUpIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <path d="M18 15l-6-6-6 6" />
    </svg>
  );
}

export function CopyIcon({ className }) {
  return (
    <svg {...iconProps(className)}>
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
      <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" />
    </svg>
  );
}
