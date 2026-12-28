import { useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  QrCode,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import api, { extractApiError } from '../api/client';
import ScanResultView from '../components/ScanResultView';
import { useAuth } from '../context/AuthContext';

const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/jpg'];
const MAX_SIZE_BYTES = 5 * 1024 * 1024;

export default function QRScannerPage() {
  const { user } = useAuth();
  const fileInputRef = useRef(null);

  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [checkThreatIntel, setCheckThreatIntel] = useState(
    user?.enable_threat_intel ?? true
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [responseData, setResponseData] = useState(null);
  const [activeIndex, setActiveIndex] = useState(0);

  const handleSelectFile = (selected) => {
    setError('');
    setResponseData(null);
    setActiveIndex(0);

    if (!selected) return;
    if (!ALLOWED_TYPES.includes(selected.type) && !/\.(png|jpe?g)$/i.test(selected.name)) {
      setError('Unsupported file format. Please upload a PNG, JPG, or JPEG image.');
      return;
    }
    if (selected.size > MAX_SIZE_BYTES) {
      setError('Image exceeds the 5 MB upload limit.');
      return;
    }
    setFile(selected);
    const objectUrl = URL.createObjectURL(selected);
    setPreviewUrl((old) => {
      if (old) URL.revokeObjectURL(old);
      return objectUrl;
    });
  };

  const clearSelection = () => {
    setFile(null);
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl(null);
    setResponseData(null);
    setError('');
    setActiveIndex(0);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragActive(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) handleSelectFile(dropped);
  };

  const handleScan = async () => {
    if (!file) {
      setError('Please select a QR code image first.');
      return;
    }
    setError('');
    setLoading(true);
    setResponseData(null);

    const formData = new FormData();
    formData.append('image', file);
    formData.append('check_threat_intel', String(checkThreatIntel));

    try {
      const res = await api.post('/scanner/qr/', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setResponseData(res.data);
      setActiveIndex(0);
    } catch (err) {
      setError(
        extractApiError(
          err,
          'Could not decode QR code from this image. Ensure it is clear and try again.'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  const results = responseData?.results || [];
  const activeScan = results[activeIndex] || null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white sm:text-3xl">QR Code Phishing Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Upload PNG, JPG, or JPEG images containing one or multiple QR codes. Extracted URLs are analyzed automatically — never opened or redirected.
        </p>
      </div>

      <div className="glass-card p-6 sm:p-8">
        <div className="grid gap-6 lg:grid-cols-12 lg:items-center">
          {/* Upload Dropzone */}
          <div className="lg:col-span-7">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`group flex min-h-[220px] cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed p-8 text-center transition-all ${
                dragActive
                  ? 'border-cyan-400 bg-cyan-500/10'
                  : 'border-navy-600 bg-navy-950/60 hover:border-cyan-500/60 hover:bg-navy-900/80'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".png,.jpg,.jpeg,image/png,image/jpeg"
                className="hidden"
                onChange={(e) => handleSelectFile(e.target.files?.[0])}
              />
              <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-500/30 bg-cyan-500/10 transition group-hover:scale-105">
                <Upload className="h-6 w-6 text-cyan-400" />
              </div>
              <p className="text-sm font-semibold text-white">
                {file ? file.name : 'Click to upload or drag & drop a QR code image'}
              </p>
              <p className="mt-1.5 text-xs text-slate-400">
                Supports PNG, JPG, JPEG · Max 5 MB · Multiple QR codes detected automatically
              </p>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={checkThreatIntel}
                  onChange={(e) => setCheckThreatIntel(e.target.checked)}
                  className="h-4 w-4 rounded border-navy-600 bg-navy-950 text-cyan-500 focus:ring-cyan-500/30"
                />
                Check configured external Threat Intelligence APIs for extracted URLs
              </label>
              <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-400">
                <ShieldCheck className="h-3.5 w-3.5" />
                Never auto-opens decoded links
              </span>
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={handleScan}
                disabled={!file || loading}
                className="btn-primary px-6 py-2.5"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Decoding &amp; Analyzing...
                  </>
                ) : (
                  <>
                    <QrCode className="h-4 w-4" />
                    Decode &amp; Analyze QR Code
                  </>
                )}
              </button>
              {file && (
                <button type="button" onClick={clearSelection} className="btn-secondary">
                  <Trash2 className="h-4 w-4 text-slate-400" />
                  Clear Image
                </button>
              )}
            </div>
          </div>

          {/* Image Preview */}
          <div className="lg:col-span-5">
            <div className="relative flex min-h-[240px] items-center justify-center overflow-hidden rounded-2xl border border-navy-700 bg-navy-950/90 p-4">
              {previewUrl ? (
                <>
                  <img
                    src={previewUrl}
                    alt="Uploaded QR code preview"
                    className="max-h-60 w-auto rounded-lg object-contain"
                  />
                  {loading && (
                    <div className="pointer-events-none absolute inset-0 overflow-hidden bg-cyan-500/5">
                      <div className="h-1 w-full bg-gradient-to-r from-transparent via-cyan-400 to-transparent shadow-cyber-md animate-scan-line" />
                    </div>
                  )}
                </>
              ) : (
                <div className="flex flex-col items-center gap-2 text-center text-slate-500">
                  <QrCode className="h-12 w-12 opacity-40" />
                  <p className="text-xs">Image preview will appear here</p>
                </div>
              )}
            </div>
          </div>
        </div>

        {error && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertCircle className="mt-0.5 h-4.5 w-4.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Multi-QR Detection Banner & Selector */}
      {responseData && results.length > 0 && (
        <div className="space-y-4">
          <div className="glass-card flex flex-wrap items-center justify-between gap-3 border-cyan-500/35 bg-cyan-500/10 px-5 py-3.5">
            <div className="flex items-center gap-2.5 text-sm text-cyan-200">
              <CheckCircle2 className="h-4.5 w-4.5 text-emerald-400" />
              <span>
                Detected <strong>{responseData.qr_codes_found}</strong> QR code
                {responseData.qr_codes_found > 1 ? 's' : ''} using{' '}
                <span className="font-mono text-xs">{responseData.decoder_used}</span>
              </span>
            </div>
            {results.length > 1 && (
              <div className="flex flex-wrap gap-2">
                {results.map((r, idx) => (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => setActiveIndex(idx)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                      activeIndex === idx
                        ? 'bg-cyan-500 text-navy-950'
                        : 'border border-navy-600 bg-navy-900 text-slate-300 hover:border-cyan-500/50'
                    }`}
                  >
                    QR #{idx + 1}: {r.classification === 'NOT_APPLICABLE' ? 'Text' : r.classification}
                  </button>
                ))}
              </div>
            )}
          </div>

          {activeScan && <ScanResultView scan={activeScan} />}
        </div>
      )}
    </div>
  );
}
