export function BrandLogo({ size = 'md', className = '' }) {
  const sizes = {
    sm: 'w-7 h-7',
    md: 'w-9 h-9',
    lg: 'w-11 h-11',
  };

  return (
    <svg
      class={`${sizes[size] || sizes.md} shrink-0 drop-shadow-sm ${className}`}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="vp-brand-wave" x1="26.5" y1="45" x2="51" y2="26" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#0071E3" />
          <stop offset="100%" stop-color="#0A84FF" />
        </linearGradient>
      </defs>
      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="15"
        fill="#121418"
        stroke="#FFFFFF"
        stroke-opacity="0.14"
        stroke-width="1.5"
      />
      <path d="M12.5 21H19.5L29 46.5H23.5L12.5 21Z" fill="#FFFFFF" />
      <path
        d="M26.5 44L36.5 26L42 39.5L45.5 32.5H51"
        stroke="url(#vp-brand-wave)"
        stroke-width="5.2"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <circle cx="36.5" cy="17" r="3.8" fill="#FF4D4F" />
    </svg>
  );
}
