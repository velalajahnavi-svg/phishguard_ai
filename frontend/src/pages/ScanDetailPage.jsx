import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { AlertCircle, ArrowLeft, Loader2, QrCode, Trash2 } from 'lucide-react';
import api, { extractApiError } from '../api/client';
import ScanResultView from '../components/ScanResultView';

export default function ScanDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .get(`/scanner/scans/${id}/`)
      .then((res) => {
        if (active) setScan(res.data);
      })
      .catch((err) => {
        if (active) setError(extractApiError(err, 'Scan record not found or access denied.'));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [id]);

  const handleDelete = async () => {
    if (!window.confirm('Delete this scan record permanently?')) return;
    setDeleting(true);
    try {
      await api.delete(`/scanner/scans/${id}/`);
      navigate('/history', { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete scan record.'));
      setDeleting(false);
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center gap-2 text-sm text-slate-400">
        <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
        Loading scan report...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="space-y-4">
        <Link to="/history" className="btn-secondary inline-flex text-xs">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to History
        </Link>
        <div className="glass-card flex items-center gap-3 border-red-500/40 bg-red-500/10 p-5 text-sm text-red-300">
          <AlertCircle className="h-5 w-5 shrink-0" />
          {error || 'Scan not found.'}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link to="/history" className="btn-secondary px-3 py-2 text-xs">
            <ArrowLeft className="h-4 w-4" />
            History
          </Link>
          <div>
            <h1 className="text-xl font-extrabold text-white sm:text-2xl">Scan Report Details</h1>
            <p className="font-mono text-[11px] text-slate-500">ID: {scan.id}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleDelete}
          disabled={deleting}
          className="btn-danger"
        >
          {deleting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
          Delete Record
        </button>
      </div>

      {/* Show uploaded QR image if available */}
      {scan.qr_image_url && (
        <div className="glass-card flex flex-col items-start gap-4 p-5 sm:flex-row sm:items-center">
          <img
            src={scan.qr_image_url}
            alt="Uploaded QR code"
            className="h-28 w-28 rounded-xl border border-navy-700 bg-white object-contain p-1.5"
          />
          <div>
            <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300">
              <QrCode className="h-4 w-4" /> Uploaded QR Code Image
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Decoder used:{' '}
              <span className="font-mono text-slate-200">{scan.qr_decoder_used || 'opencv'}</span>
              {' · '}QR codes found in image:{' '}
              <span className="font-semibold text-white">{scan.qr_codes_found || 1}</span>
            </p>
          </div>
        </div>
      )}

      <ScanResultView scan={scan} />
    </div>
  );
}
