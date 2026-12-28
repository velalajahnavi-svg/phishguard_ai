import { AlertTriangle, ExternalLink, X } from 'lucide-react';

export default function ExternalLinkWarningModal({ url, classification, riskScore, onClose }) {
  if (!url) return null;

  const isDangerous = classification === 'PHISHING' || (typeof riskScore === 'number' && riskScore >= 61);
  const isSuspicious = classification === 'SUSPICIOUS' || (typeof riskScore === 'number' && riskScore >= 31);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="warning-modal-title"
    >
      <div className="w-full max-w-lg rounded-2xl border border-amber-500/40 bg-navy-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${
                isDangerous
                  ? 'border-red-500/50 bg-red-500/15 text-red-400'
                  : 'border-amber-500/50 bg-amber-500/15 text-amber-400'
              }`}
            >
              <AlertTriangle className="h-6 w-6" />
            </div>
            <div>
              <h2 id="warning-modal-title" className="text-lg font-bold text-white">
                {isDangerous ? 'High-Risk Website Warning' : 'External Navigation Warning'}
              </h2>
              <p className="text-xs text-slate-400">
                PhishGuard AI never opens analyzed links automatically.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white"
            aria-label="Close warning dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-4 rounded-xl border border-navy-700 bg-navy-950 p-3.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Destination URL
          </p>
          <p className="mt-1 break-all font-mono text-xs text-cyan-300">{url}</p>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-slate-300">
          {isDangerous
            ? `This URL was classified as PHISHING (risk indicator: ${riskScore}/100). Visiting it may expose you to credential theft or malware. We strongly recommend NOT proceeding.`
            : isSuspicious
            ? `This URL showed suspicious indicators (risk indicator: ${riskScore}/100). Verify the domain carefully and avoid entering passwords or payment information.`
            : 'Even low-risk URLs can change content after analysis. Do not share sensitive credentials unless you trust the destination.'}
        </p>

        <div className="mt-6 flex flex-wrap items-center justify-end gap-3">
          <button type="button" onClick={onClose} className="btn-secondary">
            Stay Safe (Cancel)
          </button>
          <a
            href={url}
            target="_blank"
            rel="noopener noreferrer nofollow"
            onClick={onClose}
            className={`inline-flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold text-white transition ${
              isDangerous
                ? 'bg-red-600 hover:bg-red-500'
                : 'bg-amber-600 hover:bg-amber-500'
            }`}
          >
            Proceed at My Own Risk
            <ExternalLink className="h-4 w-4" />
          </a>
        </div>
      </div>
    </div>
  );
}
