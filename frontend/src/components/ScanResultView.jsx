import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FileText,
  Globe,
  Info,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  XCircle,
} from 'lucide-react';
import ClassificationBadge from './ClassificationBadge';
import ExternalLinkWarningModal from './ExternalLinkWarningModal';
import RiskGauge from './RiskGauge';
import ShapChart from './ShapChart';
import { SEVERITY_META, formatDateTime, formatFeatureName } from '../utils/formatters';

function ThreatIntelBadge({ status, isFlagged }) {
  if (isFlagged || status === 'queried_flagged') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-red-500/40 bg-red-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-red-300">
        <XCircle className="h-3 w-3" /> Flagged
      </span>
    );
  }
  if (status === 'queried_clean' || status === 'cached') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
        <CheckCircle2 className="h-3 w-3" /> {status === 'cached' ? 'Cached' : 'Checked — Clean'}
      </span>
    );
  }
  if (status === 'not_configured') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-slate-600 bg-slate-700/30 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
        <Info className="h-3 w-3" /> Not Configured
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
      <AlertTriangle className="h-3 w-3" /> {status === 'rate_limited' ? 'Rate Limited' : 'Unavailable'}
    </span>
  );
}

export default function ScanResultView({ scan }) {
  const [warningUrl, setWarningUrl] = useState(null);
  const [showAllFeatures, setShowAllFeatures] = useState(false);

  if (!scan) return null;

  const isNonUrl = scan.classification === 'NOT_APPLICABLE' || scan.content_type === 'text';
  const typoMatches = scan.typosquatting_result?.matches || [];
  const breakdown = scan.risk_breakdown || {};
  const numericFeatures = scan.extracted_features?.numeric || {};
  const featureEntries = Object.entries(numericFeatures);
  const visibleFeatures = showAllFeatures ? featureEntries : featureEntries.slice(0, 12);

  const BannerIcon =
    scan.classification === 'PHISHING'
      ? ShieldAlert
      : scan.classification === 'SUSPICIOUS'
      ? ShieldQuestion
      : scan.classification === 'SAFE'
      ? ShieldCheck
      : FileText;

  const bannerColors =
    scan.classification === 'PHISHING'
      ? 'border-red-500/40 bg-red-500/10'
      : scan.classification === 'SUSPICIOUS'
      ? 'border-amber-500/40 bg-amber-500/10'
      : scan.classification === 'SAFE'
      ? 'border-emerald-500/40 bg-emerald-500/10'
      : 'border-cyan-500/40 bg-cyan-500/10';

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Top Verdict Card */}
      <div className={`glass-card overflow-hidden border ${bannerColors}`}>
        <div className="grid gap-6 p-6 md:grid-cols-[1fr_auto] md:items-center">
          <div className="min-w-0 space-y-4">
            <div className="flex flex-wrap items-center gap-2.5">
              <ClassificationBadge classification={scan.classification} size="lg" />
              <span className="inline-flex items-center gap-1.5 rounded-full border border-navy-600 bg-navy-800/80 px-3 py-1 text-xs font-medium text-slate-300">
                {scan.scan_type === 'QR' ? (
                  <QrCode className="h-3.5 w-3.5 text-cyan-400" />
                ) : (
                  <Globe className="h-3.5 w-3.5 text-cyan-400" />
                )}
                {scan.scan_type === 'QR' ? 'QR Code Scan' : 'URL Scan'}
              </span>
              {!scan.model_available && !isNonUrl && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/10 px-3 py-1 text-[11px] font-medium text-amber-300">
                  <Cpu className="h-3 w-3" /> Heuristic Mode (ML Model Not Loaded)
                </span>
              )}
            </div>

            <div>
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                {scan.scan_type === 'QR' ? 'Decoded QR Payload' : 'Submitted URL'}
              </p>
              <p className="mt-1 break-all rounded-xl border border-navy-700 bg-navy-950/90 px-3.5 py-2.5 font-mono text-xs sm:text-sm text-cyan-200">
                {scan.extracted_url || scan.submitted_content}
              </p>
              {scan.domain && (
                <p className="mt-1.5 text-xs text-slate-400">
                  Registrable domain:{' '}
                  <span className="font-mono font-medium text-slate-200">{scan.domain}</span>
                  {' · '}Analyzed {formatDateTime(scan.created_at)}
                </p>
              )}
            </div>

            <div className="flex items-start gap-2.5 rounded-xl border border-navy-700/80 bg-navy-950/60 p-3.5">
              <BannerIcon
                className={`mt-0.5 h-5 w-5 shrink-0 ${
                  scan.classification === 'PHISHING'
                    ? 'text-red-400'
                    : scan.classification === 'SUSPICIOUS'
                    ? 'text-amber-400'
                    : scan.classification === 'SAFE'
                    ? 'text-emerald-400'
                    : 'text-cyan-400'
                }`}
              />
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Recommended Action
                </p>
                <p className="mt-1 text-sm leading-relaxed text-slate-200">
                  {scan.recommendation}
                </p>
              </div>
            </div>

            {!isNonUrl && scan.extracted_url && (
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => setWarningUrl(scan.extracted_url)}
                  className="btn-secondary text-xs"
                >
                  <ExternalLink className="h-3.5 w-3.5 text-amber-400" />
                  Visit Analyzed URL (Warning Shown)
                </button>
                {scan.model_version && scan.model_version !== 'unavailable' && (
                  <span className="font-mono text-[11px] text-slate-500">
                    Model: {scan.model_version}
                  </span>
                )}
              </div>
            )}
          </div>

          {!isNonUrl && (
            <div className="flex justify-center md:border-l md:border-navy-700/70 md:pl-6">
              <RiskGauge score={scan.risk_score} riskLevel={scan.risk_level} />
            </div>
          )}
        </div>
      </div>

      {/* Risk Calculation Breakdown + QR Thumbnail */}
      {!isNonUrl && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="glass-card p-6">
            <h3 className="text-base font-semibold text-white">Risk Score Breakdown</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {breakdown.formula_explanation ||
                'Score maps model output and verified indicators onto 0–30 Low, 31–60 Medium, 61–100 High.'}
            </p>
            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-navy-700 bg-navy-950/70 p-3">
                <p className="text-[11px] text-slate-400">ML Score</p>
                <p className="mt-1 text-lg font-bold text-cyan-300">
                  {breakdown.ml_probability_score !== null && breakdown.ml_probability_score !== undefined
                    ? `${breakdown.ml_probability_score}/100`
                    : 'N/A'}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-950/70 p-3">
                <p className="text-[11px] text-slate-400">Indicator Score</p>
                <p className="mt-1 text-lg font-bold text-amber-300">
                  {breakdown.indicator_score ?? 0}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-950/70 p-3">
                <p className="text-[11px] text-slate-400">Typosquat Bonus</p>
                <p className="mt-1 text-lg font-bold text-blue-300">
                  +{breakdown.typosquatting_bonus ?? 0}
                </p>
              </div>
            </div>
            <div className="mt-4 grid grid-cols-3 gap-2 text-center text-[11px]">
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 py-1.5 text-emerald-300">
                0–30: Low Risk
              </div>
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 py-1.5 text-amber-300">
                31–60: Medium
              </div>
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 py-1.5 text-red-300">
                61–100: High Risk
              </div>
            </div>
          </div>

          {/* Threat Intelligence Status Card */}
          <div className="glass-card p-6">
            <h3 className="text-base font-semibold text-white">Threat Intelligence Verification</h3>
            <p className="mt-1 text-xs text-slate-400">
              External feeds run strictly on the backend and are only reported as checked when queried successfully.
            </p>
            <div className="mt-4 space-y-3">
              {scan.threat_intel_results?.length > 0 ? (
                scan.threat_intel_results.map((ti) => (
                  <div
                    key={ti.id || ti.provider}
                    className="rounded-xl border border-navy-700 bg-navy-950/70 p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-slate-100">
                        {ti.provider_display || ti.provider}
                      </span>
                      <ThreatIntelBadge status={ti.status} isFlagged={ti.is_flagged} />
                    </div>
                    <p className="mt-1.5 text-xs text-slate-400">{ti.summary}</p>
                  </div>
                ))
              ) : (
                <div className="rounded-xl border border-navy-700 bg-navy-950/70 p-4 text-xs text-slate-400">
                  External threat intelligence lookups were disabled for this scan. Local URL analysis ran completely offline without exposing the URL externally.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Security Indicators + Typosquatting */}
      {!isNonUrl && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="glass-card p-6">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">Detected Security Indicators</h3>
              <span className="rounded-full bg-navy-800 px-2.5 py-0.5 text-xs font-medium text-slate-300">
                {scan.indicators?.length || 0} found
              </span>
            </div>
            {scan.indicators?.length > 0 ? (
              <div className="mt-4 space-y-2.5">
                {scan.indicators.map((ind, idx) => {
                  const sev = SEVERITY_META[ind.severity] || SEVERITY_META.info;
                  return (
                    <div
                      key={ind.id || idx}
                      className="rounded-xl border border-navy-700/80 bg-navy-950/60 p-3.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-slate-100">{ind.title}</span>
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${sev.badge}`}>
                          {sev.label}
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">
                        {ind.description}
                      </p>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-300">
                <CheckCircle2 className="h-4.5 w-4.5 shrink-0" />
                No high-risk structural or lexical indicators were flagged for this URL.
              </div>
            )}
          </div>

          {/* Typosquatting Check */}
          <div className="glass-card p-6">
            <h3 className="text-base font-semibold text-white">
              Typosquatting &amp; Impersonation Check
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Compares the domain against well-known brands using homoglyph normalization and edit distance. Similarity is an indicator, not proof of phishing.
            </p>
            {typoMatches.length > 0 ? (
              <div className="mt-4 space-y-3">
                {typoMatches.map((m, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-amber-200">
                        Resembles: {m.official_domain}
                      </span>
                      <span className="rounded-full bg-amber-500/20 px-2.5 py-0.5 font-mono text-[11px] font-bold text-amber-300">
                        {Math.round(m.similarity * 100)}% match
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">{m.reason}</p>
                  </div>
                ))}
              </div>
            ) : (
              <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-navy-700 bg-navy-950/60 p-4 text-sm text-slate-300">
                <ShieldCheck className="h-4.5 w-4.5 shrink-0 text-emerald-400" />
                No close lookalike or brand impersonation pattern matched our monitored brand list.
              </div>
            )}
          </div>
        </div>
      )}

      {/* SHAP Explainable AI Chart */}
      {!isNonUrl && <ShapChart shap={scan.shap_explanation} />}

      {/* Extracted Features Table */}
      {!isNonUrl && featureEntries.length > 0 && (
        <div className="glass-card p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold text-white">
                Extracted URL Features ({featureEntries.length})
              </h3>
              <p className="text-xs text-slate-400">
                Purely lexical and structural signals extracted safely without fetching the remote website.
              </p>
            </div>
            {featureEntries.length > 12 && (
              <button
                type="button"
                onClick={() => setShowAllFeatures((v) => !v)}
                className="btn-secondary px-3 py-1.5 text-xs"
              >
                {showAllFeatures ? 'Show Less' : `Show All ${featureEntries.length}`}
              </button>
            )}
          </div>

          <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {visibleFeatures.map(([key, val]) => (
              <div
                key={key}
                className="flex items-center justify-between rounded-xl border border-navy-700/70 bg-navy-950/70 px-3.5 py-2.5"
              >
                <span className="text-xs text-slate-400">{formatFeatureName(key)}</span>
                <span className="font-mono text-xs font-semibold text-cyan-300">
                  {Number.isInteger(val) ? val : Number(val).toFixed(3)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* External Navigation Warning Modal */}
      <ExternalLinkWarningModal
        url={warningUrl}
        classification={scan.classification}
        riskScore={scan.risk_score}
        onClose={() => setWarningUrl(null)}
      />
    </div>
  );
}
