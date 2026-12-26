import { useState } from 'react';
import { Newspaper } from 'lucide-react';

export function NovaApertureLogo({ className = 'w-4 h-4' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9.5" stroke="#10b981" strokeWidth="1.5" strokeOpacity="0.45" />
      <path
        d="M12 3.2C15.2 3.2 18 5.1 19.3 7.9L13.6 10.6L12 3.2Z"
        fill="#34d399"
        fillOpacity="0.88"
      />
      <path
        d="M20.2 9.4C21.1 12.5 20.1 15.9 17.8 18.1L13.5 13.5L20.2 9.4Z"
        fill="#10b981"
        fillOpacity="0.85"
      />
      <path
        d="M16.4 19.4C13.6 21.1 10.1 21.1 7.3 19.3L10.9 14.1L16.4 19.4Z"
        fill="#059669"
        fillOpacity="0.9"
      />
      <path
        d="M5.9 18C3.7 15.6 2.9 12.2 3.9 9.1L9.9 11.4L5.9 18Z"
        fill="#14b8a6"
        fillOpacity="0.8"
      />
      <path
        d="M4.8 7.6C6.2 4.9 8.9 3.2 12 3.2L10.8 9.6L4.8 7.6Z"
        fill="#6ee7b7"
        fillOpacity="0.75"
      />
      <circle cx="12" cy="12" r="2.6" fill="#0b0e10" stroke="#34d399" strokeWidth="1.2" />
    </svg>
  );
}

export function Sparkline({
  path,
  color,
}: {
  path: string;
  color: 'emerald' | 'sky' | 'indigo';
}) {
  const strokeMap = {
    emerald: '#22c55e',
    sky: '#38bdf8',
    indigo: '#818cf8',
  };
  const stroke = strokeMap[color];
  const gradientId = `spark-${color}-${path.length}`;

  return (
    <svg viewBox="0 0 44 18" className="w-11 h-4 shrink-0 overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.28" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${path} L42 18 L2 18 Z`} fill={`url(#${gradientId})`} />
      <path
        d={path}
        fill="none"
        stroke={stroke}
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SafeThumbnail({
  src,
  alt,
  className = '',
}: {
  src: string;
  alt: string;
  className?: string;
}) {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#141a1e] via-[#0f1417] to-[#0a0d0f] text-slate-500 ${className}`}
        role="img"
        aria-label={alt}
      >
        <Newspaper className="w-6 h-6 text-emerald-500/50 mb-1" />
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className={className}
      loading="eager"
    />
  );
}
