import { useState } from 'react';
import { AlertCircle, Link2, Loader2, Search, ShieldCheck } from 'lucide-react';
import api, { extractApiError } from '../api/client';
import ScanResultView from '../components/ScanResultView';
import { useAuth } from '../context/AuthContext';

export default function URLScannerPage() {
  const { user } = useAuth();
  const [urlInput, setUrlInput] = useState('');
  const [checkThreatIntel, setCheckThreatIntel] = useState(
    user?.enable_threat_intel ?? true
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setError('');
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError('Please enter a website URL to analyze.');
      return;
    }

    setLoading(true);
    setResult(null);
    try {
      const res = await api.post('/scanner/url/', {
        url: trimmed,
        check_threat_intel: checkThreatIntel,
      });
      setResult(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to analyze URL. Please verify the input and try again.'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white sm:text-3xl">URL Phishing Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Inspect any website URL using Machine Learning, 36 lexical security features, typosquatting analysis, and SHAP explanations.
        </p>
      </div>

      <div className="glass-card p-6 sm:p-8">
        <form onSubmit={handleAnalyze} className="space-y-4">
          <label htmlFor="url-scanner-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-300">
            Enter Website URL
          </label>
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Link2 className="pointer-events-none absolute left-4 top-3.5 h-4.5 w-4.5 text-cyan-400" />
              <input
                id="url-scanner-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/login or suspicious-link.xyz"
                className="input-cyber py-3 pl-11 font-mono text-sm"
                autoComplete="off"
                spellCheck="false"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="btn-primary shrink-0 px-7 py-3 text-sm"
            >
              {loading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search className="h-4 w-4" />
                  Analyze URL
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={checkThreatIntel}
                onChange={(e) => setCheckThreatIntel(e.target.checked)}
                className="h-4 w-4 rounded border-navy-600 bg-navy-950 text-cyan-500 focus:ring-cyan-500/30"
              />
              Check configured external Threat Intelligence APIs (Google Safe Browsing / VirusTotal)
            </label>
            <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              URL is never opened or fetched automatically
            </span>
          </div>
        </form>

        {error && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertCircle className="mt-0.5 h-4.5 w-4.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {loading && (
        <div className="glass-card flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
          <p className="text-sm font-semibold text-white">Extracting URL features &amp; running ML inference...</p>
          <p className="text-xs text-slate-400">
            Computing typosquatting checks, SHAP attribution, and risk breakdown.
          </p>
        </div>
      )}

      {!loading && result && <ScanResultView scan={result} />}
    </div>
  );
}
