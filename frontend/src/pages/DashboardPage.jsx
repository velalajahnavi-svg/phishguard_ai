import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  Cpu,
  Globe,
  Loader2,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import api, { extractApiError } from '../api/client';
import ClassificationBadge from '../components/ClassificationBadge';
import EmptyState from '../components/EmptyState';
import { formatDateTime, formatShortDate, truncateMiddle } from '../utils/formatters';

const RISK_COLORS = {
  LOW: '#10b981',
  MEDIUM: '#f59e0b',
  HIGH: '#ef4444',
};
const TYPE_COLORS = ['#3b82f6', '#06b6d4'];

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    api
      .get('/analytics/dashboard/')
      .then((res) => {
        if (active) setData(res.data);
      })
      .catch((err) => {
        if (active) setError(extractApiError(err, 'Failed to load dashboard data.'));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center gap-2 text-sm text-slate-400">
        <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
        Loading your security dashboard...
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass-card flex items-center gap-3 border-red-500/40 bg-red-500/10 p-5 text-sm text-red-300">
        <AlertCircle className="h-5 w-5 shrink-0" />
        {error}
      </div>
    );
  }

  const s = data?.summary || {};
  const hasScans = (s.total_scans || 0) > 0;
  const mlStatus = data?.ml_status || {};

  const kpis = [
    {
      label: 'Total URLs Scanned',
      value: s.url_scans ?? 0,
      icon: Globe,
      color: 'text-blue-400',
      bg: 'bg-blue-500/15 border-blue-500/30',
    },
    {
      label: 'Total QR Codes Scanned',
      value: s.qr_scans ?? 0,
      icon: QrCode,
      color: 'text-cyan-400',
      bg: 'bg-cyan-500/15 border-cyan-500/30',
    },
    {
      label: 'Safe Detections',
      value: s.safe_count ?? 0,
      icon: ShieldCheck,
      color: 'text-emerald-400',
      bg: 'bg-emerald-500/15 border-emerald-500/30',
    },
    {
      label: 'Suspicious Detections',
      value: s.suspicious_count ?? 0,
      icon: ShieldQuestion,
      color: 'text-amber-400',
      bg: 'bg-amber-500/15 border-amber-500/30',
    },
    {
      label: 'Phishing Detections',
      value: s.phishing_count ?? 0,
      icon: ShieldAlert,
      color: 'text-red-400',
      bg: 'bg-red-500/15 border-red-500/30',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-white sm:text-3xl">Security Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time overview backed strictly by your stored URL and QR code scans.
          </p>
        </div>
        <div
          className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-medium ${
            mlStatus.available
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
          }`}
        >
          <Cpu className="h-3.5 w-3.5" />
          {mlStatus.available
            ? `ML Active: ${mlStatus.algorithm}`
            : 'ML Artifacts Not Loaded (Heuristic Mode)'}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {kpis.map(({ label, value, icon: Icon, color, bg }) => (
          <div key={label} className="glass-card p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">{label}</span>
              <div className={`flex h-9 w-9 items-center justify-center rounded-xl border ${bg}`}>
                <Icon className={`h-4.5 w-4.5 ${color}`} />
              </div>
            </div>
            <p className="mt-3 text-3xl font-extrabold text-white">{value}</p>
          </div>
        ))}
      </div>

      {!hasScans ? (
        <EmptyState
          icon={ShieldCheck}
          title="No Scans Recorded Yet"
          description="Run your first website URL or QR code scan to populate real detection statistics, risk distributions, and security trend charts."
          actionLabel="Scan a URL"
          actionTo="/scanner/url"
          secondaryLabel="Scan a QR Code"
          secondaryTo="/scanner/qr"
        />
      ) : (
        <>
          {/* Charts Grid */}
          <div className="grid gap-6 lg:grid-cols-12">
            {/* Scan Trends */}
            <div className="glass-card p-6 lg:col-span-8">
              <h2 className="text-base font-semibold text-white">
                Scan Activity Over Time (Last 14 Days)
              </h2>
              <p className="text-xs text-slate-400">Daily counts grouped from saved database records.</p>
              <div className="mt-4 h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.daily_trends}>
                    <defs>
                      <linearGradient id="safeGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="phishGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" />
                    <XAxis
                      dataKey="date"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                      tickFormatter={formatShortDate}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#091224',
                        border: '1px solid #274475',
                        borderRadius: '12px',
                        fontSize: '12px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '12px' }} />
                    <Area
                      type="monotone"
                      dataKey="safe"
                      name="Safe"
                      stroke="#10b981"
                      fill="url(#safeGrad)"
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="suspicious"
                      name="Suspicious"
                      stroke="#f59e0b"
                      fillOpacity={0.1}
                      fill="#f59e0b"
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="phishing"
                      name="Phishing"
                      stroke="#ef4444"
                      fill="url(#phishGrad)"
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* URL vs QR */}
            <div className="glass-card p-6 lg:col-span-4">
              <h2 className="text-base font-semibold text-white">URL vs. QR Scans</h2>
              <p className="text-xs text-slate-400">Distribution by scan source.</p>
              <div className="mt-4 h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data.url_vs_qr}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={82}
                      paddingAngle={4}
                    >
                      {data.url_vs_qr.map((_, idx) => (
                        <Cell key={idx} fill={TYPE_COLORS[idx % TYPE_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#091224',
                        border: '1px solid #274475',
                        borderRadius: '12px',
                        fontSize: '12px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '12px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Risk Distribution + Recent Activity */}
          <div className="grid gap-6 lg:grid-cols-12">
            <div className="glass-card p-6 lg:col-span-4">
              <h2 className="text-base font-semibold text-white">Risk Distribution</h2>
              <p className="text-xs text-slate-400">
                Average risk indicator:{' '}
                <span className="font-semibold text-cyan-300">
                  {s.avg_risk_score !== null ? `${s.avg_risk_score}/100` : 'N/A'}
                </span>
              </p>
              <div className="mt-4 h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.risk_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" vertical={false} />
                    <XAxis
                      dataKey="key"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#091224',
                        border: '1px solid #274475',
                        borderRadius: '12px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="value" name="Scans" radius={[8, 8, 0, 0]}>
                      {data.risk_distribution.map((entry) => (
                        <Cell key={entry.key} fill={RISK_COLORS[entry.key] || '#06b6d4'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="glass-card p-6 lg:col-span-8">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Recent Scan Activity</h2>
                <Link
                  to="/history"
                  className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
                >
                  View all <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-navy-700 text-slate-400">
                      <th className="pb-2.5 font-medium">Type</th>
                      <th className="pb-2.5 font-medium">Target</th>
                      <th className="pb-2.5 font-medium">Classification</th>
                      <th className="pb-2.5 font-medium">Risk</th>
                      <th className="pb-2.5 font-medium">Date</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/80">
                    {data.recent_scans.map((scan) => (
                      <tr key={scan.id} className="hover:bg-navy-800/40">
                        <td className="py-3">
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300">
                            {scan.scan_type === 'QR' ? (
                              <QrCode className="h-3.5 w-3.5 text-cyan-400" />
                            ) : (
                              <Globe className="h-3.5 w-3.5 text-blue-400" />
                            )}
                            {scan.scan_type}
                          </span>
                        </td>
                        <td className="py-3 pr-4">
                          <Link
                            to={`/scans/${scan.id}`}
                            className="font-mono text-cyan-300 hover:underline"
                          >
                            {truncateMiddle(scan.extracted_url || scan.submitted_content, 44)}
                          </Link>
                        </td>
                        <td className="py-3">
                          <ClassificationBadge classification={scan.classification} />
                        </td>
                        <td className="py-3 font-mono font-semibold text-slate-200">
                          {scan.risk_score !== null ? `${scan.risk_score}/100` : '—'}
                        </td>
                        <td className="py-3 text-slate-400">{formatDateTime(scan.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
