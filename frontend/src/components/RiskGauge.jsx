import { riskColorForScore } from '../utils/formatters';

export default function RiskGauge({ score, riskLevel, size = 168 }) {
  const validScore = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : null;
  const strokeWidth = 13;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 0.75; // 270 degree gauge
  const arcLength = circumference * arcFraction;
  const offset = validScore !== null ? arcLength * (1 - validScore / 100) : arcLength;
  const color = riskColorForScore(validScore);

  const label =
    riskLevel === 'HIGH'
      ? 'High Risk'
      : riskLevel === 'MEDIUM'
      ? 'Medium Risk'
      : riskLevel === 'LOW'
      ? 'Low Risk'
      : 'N/A';

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="rotate-[135deg]"
          aria-label={`Risk score ${validScore ?? 'N/A'} out of 100`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#1b3158"
            strokeWidth={strokeWidth}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />
          {validScore !== null && (
            <circle
              cx={size / 2}
              cy={size / 2}
              r={radius}
              fill="none"
              stroke={color}
              strokeWidth={strokeWidth}
              strokeDasharray={`${arcLength} ${circumference}`}
              strokeDashoffset={offset}
              strokeLinecap="round"
              style={{
                filter: `drop-shadow(0 0 8px ${color}66)`,
                transition: 'stroke-dashoffset 0.8s cubic-bezier(0.22, 1, 0.36, 1)',
              }}
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
          <span className="text-4xl font-extrabold tracking-tight" style={{ color }}>
            {validScore !== null ? validScore : '—'}
          </span>
          <span className="text-xs font-medium text-slate-400">/ 100</span>
          <span
            className="mt-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider"
            style={{ backgroundColor: `${color}22`, color }}
          >
            {label}
          </span>
        </div>
      </div>
      <p className="mt-1 max-w-[200px] text-center text-[11px] leading-snug text-slate-500">
        Model-generated risk indicator, not a guaranteed probability of maliciousness.
      </p>
    </div>
  );
}
