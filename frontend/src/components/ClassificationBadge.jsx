import { ShieldAlert, ShieldCheck, ShieldQuestion, FileText } from 'lucide-react';
import { CLASSIFICATION_META } from '../utils/formatters';

const ICONS = {
  SAFE: ShieldCheck,
  SUSPICIOUS: ShieldQuestion,
  PHISHING: ShieldAlert,
  NOT_APPLICABLE: FileText,
};

export default function ClassificationBadge({ classification, size = 'sm' }) {
  const meta = CLASSIFICATION_META[classification] || CLASSIFICATION_META.NOT_APPLICABLE;
  const Icon = ICONS[classification] || FileText;
  const sizeClass =
    size === 'lg'
      ? 'px-4 py-1.5 text-sm font-bold tracking-wide uppercase'
      : 'px-2.5 py-1 text-xs font-semibold';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border ${meta.bg} ${meta.border} ${meta.text} ${sizeClass}`}
    >
      <Icon className={size === 'lg' ? 'h-4 w-4' : 'h-3.5 w-3.5'} />
      {meta.label}
    </span>
  );
}
