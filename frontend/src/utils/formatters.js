export const CLASSIFICATION_META = {
  SAFE: {
    label: 'Safe',
    text: 'text-emerald-400',
    bg: 'bg-emerald-500/15',
    border: 'border-emerald-500/40',
    color: '#10b981',
  },
  SUSPICIOUS: {
    label: 'Suspicious',
    text: 'text-amber-400',
    bg: 'bg-amber-500/15',
    border: 'border-amber-500/40',
    color: '#f59e0b',
  },
  PHISHING: {
    label: 'Phishing',
    text: 'text-red-400',
    bg: 'bg-red-500/15',
    border: 'border-red-500/40',
    color: '#ef4444',
  },
  NOT_APPLICABLE: {
    label: 'Non-URL Text',
    text: 'text-cyan-300',
    bg: 'bg-cyan-500/15',
    border: 'border-cyan-500/40',
    color: '#06b6d4',
  },
};

export const SEVERITY_META = {
  high: {
    label: 'High',
    badge: 'bg-red-500/15 text-red-300 border-red-500/40',
    dot: 'bg-red-400',
  },
  medium: {
    label: 'Medium',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    dot: 'bg-amber-400',
  },
  low: {
    label: 'Low',
    badge: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
    dot: 'bg-blue-400',
  },
  info: {
    label: 'Info',
    badge: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
    dot: 'bg-cyan-400',
  },
};

export function riskColorForScore(score) {
  if (score === null || score === undefined) return '#06b6d4';
  if (score >= 61) return '#ef4444';
  if (score >= 31) return '#f59e0b';
  return '#10b981';
}

export function formatDateTime(isoString) {
  if (!isoString) return '—';
  const dt = new Date(isoString);
  return dt.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatShortDate(isoDate) {
  if (!isoDate) return '';
  const dt = new Date(isoDate.length === 10 ? `${isoDate}T00:00:00` : isoDate);
  return dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function truncateMiddle(text, maxLen = 58) {
  if (!text || text.length <= maxLen) return text || '';
  const head = Math.ceil(maxLen * 0.62);
  const tail = Math.floor(maxLen * 0.3);
  return `${text.slice(0, head)}…${text.slice(-tail)}`;
}

export function formatFeatureName(key) {
  return key
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}
