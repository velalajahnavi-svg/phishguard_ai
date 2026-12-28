import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  Globe,
  History,
  Loader2,
  QrCode,
  Search,
  Trash2,
} from 'lucide-react';
import api, { extractApiError } from '../api/client';
import ClassificationBadge from '../components/ClassificationBadge';
import EmptyState from '../components/EmptyState';
import { formatDateTime, truncateMiddle } from '../utils/formatters';

export default function ScanHistoryPage() {
  const [scans, setScans] = useState([]);
  const [count, setCount] = useState(0);
  const [page, setPage] = useState(1);
  const [hasNext, setHasNext] = useState(false);
  const [hasPrev, setHasPrev] = useState(false);

  const [filters, setFilters] = useState({
    search: '',
    scan_type: '',
    classification: '',
    date_from: '',
    date_to: '',
  });
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const [deletingId, setDeletingId] = useState(null);

  const loadScans = useCallback(async (targetPage = 1, activeFilters = filters) => {
    setLoading(true);
    setError('');
    const params = { page: targetPage };
    Object.entries(activeFilters).forEach(([k, v]) => {
      if (v && v.trim()) params[k] = v.trim();
    });
    try {
      const res = await api.get('/scanner/scans/', { params });
      setScans(res.data.results || []);
      setCount(res.data.count || 0);
      setHasNext(Boolean(res.data.next));
      setHasPrev(Boolean(res.data.previous));
      setPage(targetPage);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load scan history.'));
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    loadScans(1, filters);
  }, []);

  const handleFilterChange = (field) => (e) => {
    const next = { ...filters, [field]: e.target.value };
    setFilters(next);
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    loadScans(1, filters);
  };

  const handleReset = () => {
    const cleared = { search: '', scan_type: '', classification: '', date_from: '', date_to: '' };
    setFilters(cleared);
    loadScans(1, cleared);
  };

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this scan record permanently?')) return;
    setDeletingId(id);
    try {
      await api.delete(`/scanner/scans/${id}/`);
      await loadScans(page, filters);
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete scan record.'));
    } finally {
      setDeletingId(null);
    }
  };

  const handleExportCSV = async () => {
    setExporting(true);
    setError('');
    try {
      const params = {};
      Object.entries(filters).forEach(([k, v]) => {
        if (v && v.trim()) params[k] = v.trim();
      });
      const res = await api.get('/scanner/scans/export-csv/', {
        params,
        responseType: 'blob',
      });
      const blob = new Blob([res.data], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `phishguard_scans_${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractApiError(err, 'Failed to export CSV.'));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-white sm:text-3xl">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Strictly private to your account · {count} record{count === 1 ? '' : 's'} matched.
          </p>
        </div>
        <button
          type="button"
          onClick={handleExportCSV}
          disabled={exporting || count === 0}
          className="btn-secondary"
        >
          {exporting ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Download className="h-4 w-4 text-cyan-400" />
          )}
          Export CSV
        </button>
      </div>

      {/* Filters */}
      <form onSubmit={handleApplyFilters} className="glass-card p-5">
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-6">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={filters.search}
              onChange={handleFilterChange('search')}
              placeholder="Search URL, domain, or QR content..."
              className="input-cyber pl-10"
            />
          </div>
          <select
            value={filters.scan_type}
            onChange={handleFilterChange('scan_type')}
            className="input-cyber"
          >
            <option value="">All Scan Types</option>
            <option value="URL">Website URL</option>
            <option value="QR">QR Code</option>
          </select>
          <select
            value={filters.classification}
            onChange={handleFilterChange('classification')}
            className="input-cyber"
          >
            <option value="">All Classifications</option>
            <option value="SAFE">Safe</option>
            <option value="SUSPICIOUS">Suspicious</option>
            <option value="PHISHING">Phishing</option>
            <option value="NOT_APPLICABLE">Non-URL Text</option>
          </select>
          <input
            type="date"
            value={filters.date_from}
            onChange={handleFilterChange('date_from')}
            className="input-cyber"
            aria-label="From date"
          />
          <input
            type="date"
            value={filters.date_to}
            onChange={handleFilterChange('date_to')}
            className="input-cyber"
            aria-label="To date"
          />
        </div>
        <div className="mt-4 flex flex-wrap items-center justify-end gap-2.5">
          <button type="button" onClick={handleReset} className="btn-secondary px-4 py-2 text-xs">
            Reset
          </button>
          <button type="submit" className="btn-primary px-5 py-2 text-xs">
            Apply Filters
          </button>
        </div>
      </form>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="flex min-h-[30vh] items-center justify-center gap-2 text-sm text-slate-400">
          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
          Loading scan records...
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          icon={History}
          title="No Matching Scan Records"
          description="Try adjusting your filters, or scan a URL or QR code to add records to your history."
          actionLabel="Scan URL"
          actionTo="/scanner/url"
          secondaryLabel="Scan QR Code"
          secondaryTo="/scanner/qr"
        />
      ) : (
        <div className="glass-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-navy-700 bg-navy-950/60 text-slate-400">
                  <th className="px-5 py-3.5 font-semibold">Type</th>
                  <th className="px-5 py-3.5 font-semibold">URL / Decoded Content</th>
                  <th className="px-5 py-3.5 font-semibold">Classification</th>
                  <th className="px-5 py-3.5 font-semibold">Risk Score</th>
                  <th className="px-5 py-3.5 font-semibold">Model</th>
                  <th className="px-5 py-3.5 font-semibold">Timestamp</th>
                  <th className="px-5 py-3.5 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800/80">
                {scans.map((scan) => (
                  <tr key={scan.id} className="transition hover:bg-navy-800/40">
                    <td className="px-5 py-3.5">
                      <span className="inline-flex items-center gap-1.5 rounded-lg border border-navy-700 bg-navy-950 px-2.5 py-1 font-mono text-[11px] text-slate-200">
                        {scan.scan_type === 'QR' ? (
                          <QrCode className="h-3.5 w-3.5 text-cyan-400" />
                        ) : (
                          <Globe className="h-3.5 w-3.5 text-blue-400" />
                        )}
                        {scan.scan_type}
                      </span>
                    </td>
                    <td className="max-w-xs px-5 py-3.5">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="font-mono text-cyan-300 hover:underline"
                      >
                        {truncateMiddle(scan.extracted_url || scan.submitted_content, 48)}
                      </Link>
                      {scan.domain && (
                        <p className="mt-0.5 text-[11px] text-slate-500">{scan.domain}</p>
                      )}
                    </td>
                    <td className="px-5 py-3.5">
                      <ClassificationBadge classification={scan.classification} />
                    </td>
                    <td className="px-5 py-3.5 font-mono font-bold text-white">
                      {scan.risk_score !== null ? `${scan.risk_score}/100` : '—'}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-[11px] text-slate-400">
                      {scan.model_version && scan.model_version !== 'unavailable'
                        ? scan.model_version
                        : 'heuristic'}
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5 text-slate-400">
                      {formatDateTime(scan.created_at)}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="rounded-lg border border-navy-700 bg-navy-900 p-1.5 text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
                          title="View Details"
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                        </Link>
                        <button
                          type="button"
                          onClick={() => handleDelete(scan.id)}
                          disabled={deletingId === scan.id}
                          className="rounded-lg border border-navy-700 bg-navy-900 p-1.5 text-slate-400 hover:border-red-500/50 hover:text-red-400 disabled:opacity-50"
                          title="Delete Scan"
                        >
                          {deletingId === scan.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Trash2 className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {(hasPrev || hasNext) && (
            <div className="flex items-center justify-between border-t border-navy-800 px-5 py-3.5 text-xs text-slate-400">
              <span>Page {page}</span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!hasPrev}
                  onClick={() => loadScans(page - 1, filters)}
                  className="btn-secondary px-3 py-1.5 text-xs"
                >
                  <ChevronLeft className="h-3.5 w-3.5" /> Previous
                </button>
                <button
                  type="button"
                  disabled={!hasNext}
                  onClick={() => loadScans(page + 1, filters)}
                  className="btn-secondary px-3 py-1.5 text-xs"
                >
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
