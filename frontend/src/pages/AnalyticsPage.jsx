import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, BarChart3, Cpu, Info, Loader2 } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import api, { extractApiError } from '../api/client';
import EmptyState from '../components/EmptyState';
import { formatDateTime, formatShortDate } from '../utils/formatters';

const CLASS_COLORS = ['#10b981', '#f59e0b', '#ef4444', '#06b6d4'];
const HIST_COLORS = ['#10b981', '#34d399', '#f59e0b', '#f97316', '#ef4444'];

export default function AnalyticsPage() {
  const [activeTab, setActiveTab] = useState('scans');
  const [days, setDays] = useState('30');
  const [trendMode, setTrendMode] = useState('daily');
  const [analytics, setAnalytics] = useState(null);
  const [modelInfo, setModelInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchAnalytics = useCallback(async (selectedDays) => {
    setLoading(true);
    setError('');
    try {
      const params = selectedDays === 'all' ? {} : { days: selectedDays };
      const [aRes, mRes] = await Promise.all([
        api.get('/analytics/overview/', { params }),
        api.get('/scanner/model-info/'),
      ]);
      setAnalytics(aRes.data);
      setModelInfo(mRes.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load analytics data.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAnalytics(days);
  }, [days, fetchAnalytics]);

  const hasScans = (analytics?.summary?.total_scans || 0) > 0;
  const trendData = trendMode === 'daily' ? analytics?.daily_trends || [] : analytics?.monthly_trends || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-white sm:text-3xl">
            Analytics &amp; ML Insights
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Interactive charts backed strictly by real database scans and measured ML evaluation metrics.
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-xl border border-navy-700 bg-navy-900 p-1">
          <button
            type="button"
            onClick={() => setActiveTab('scans')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              activeTab === 'scans'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <BarChart3 className="h-3.5 w-3.5" /> Scan Analytics
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('model')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              activeTab === 'model'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <Cpu className="h-3.5 w-3.5" /> ML Model Evaluation
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex min-h-[40vh] items-center justify-center gap-2 text-sm text-slate-400">
          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
          Loading analytics...
        </div>
      ) : activeTab === 'scans' ? (
        <div className="space-y-6">
          {/* Date Range Filter */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-2">
              {[
                { key: '7', label: 'Last 7 Days' },
                { key: '30', label: 'Last 30 Days' },
                { key: '90', label: 'Last 90 Days' },
                { key: 'all', label: 'All Time' },
              ].map((opt) => (
                <button
                  key={opt.key}
                  type="button"
                  onClick={() => setDays(opt.key)}
                  className={`rounded-xl px-3.5 py-1.5 text-xs font-semibold transition ${
                    days === opt.key
                      ? 'border border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                      : 'border border-navy-700 bg-navy-900 text-slate-400 hover:text-white'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="flex gap-1.5 rounded-xl border border-navy-700 bg-navy-900 p-1 text-xs">
              <button
                type="button"
                onClick={() => setTrendMode('daily')}
                className={`rounded-lg px-3 py-1 font-medium ${
                  trendMode === 'daily' ? 'bg-blue-600/30 text-cyan-300' : 'text-slate-400'
                }`}
              >
                Daily
              </button>
              <button
                type="button"
                onClick={() => setTrendMode('monthly')}
                className={`rounded-lg px-3 py-1 font-medium ${
                  trendMode === 'monthly' ? 'bg-blue-600/30 text-cyan-300' : 'text-slate-400'
                }`}
              >
                Monthly
              </button>
            </div>
          </div>

          {!hasScans ? (
            <EmptyState
              icon={BarChart3}
              title="No Scan Data for This Period"
              description="Run URL or QR code scans to visualize trends, risk score histograms, and commonly triggered indicators."
              actionLabel="Scan a URL"
              actionTo="/scanner/url"
              secondaryLabel="Scan a QR Code"
              secondaryTo="/scanner/qr"
            />
          ) : (
            <>
              {/* Trends */}
              <div className="glass-card p-6">
                <h2 className="text-base font-semibold text-white">
                  {trendMode === 'daily' ? 'Daily' : 'Monthly'} Scan Trends
                </h2>
                <div className="mt-4 h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trendData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" />
                      <XAxis
                        dataKey={trendMode === 'daily' ? 'date' : 'month'}
                        stroke="#64748b"
                        tick={{ fill: '#94a3b8', fontSize: 11 }}
                        tickFormatter={(v) => (trendMode === 'daily' ? formatShortDate(v) : v)}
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
                      <Area type="monotone" dataKey="safe" name="Safe" stroke="#10b981" fill="#10b981" fillOpacity={0.18} />
                      <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.15} />
                      <Area type="monotone" dataKey="phishing" name="Phishing" stroke="#ef4444" fill="#ef4444" fillOpacity={0.22} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Pie + URL vs QR + Risk Histogram */}
              <div className="grid gap-6 lg:grid-cols-3">
                <div className="glass-card p-6">
                  <h3 className="text-base font-semibold text-white">Classification Breakdown</h3>
                  <div className="mt-4 h-60">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={analytics.classification_distribution}
                          dataKey="value"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={45}
                          outerRadius={75}
                          paddingAngle={3}
                        >
                          {analytics.classification_distribution.map((_, idx) => (
                            <Cell key={idx} fill={CLASS_COLORS[idx % CLASS_COLORS.length]} />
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
                        <Legend wrapperStyle={{ fontSize: '11px' }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="glass-card p-6">
                  <h3 className="text-base font-semibold text-white">URL vs. QR Comparison</h3>
                  <div className="mt-4 h-60">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.url_vs_qr}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" vertical={false} />
                        <XAxis dataKey="name" stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <YAxis allowDecimals={false} stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#091224',
                            border: '1px solid #274475',
                            borderRadius: '12px',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="value" name="Scans" radius={[8, 8, 0, 0]}>
                          <Cell fill="#3b82f6" />
                          <Cell fill="#06b6d4" />
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="glass-card p-6">
                  <h3 className="text-base font-semibold text-white">Risk Score Distribution</h3>
                  <div className="mt-4 h-60">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.risk_histogram}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" vertical={false} />
                        <XAxis dataKey="range" stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <YAxis allowDecimals={false} stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#091224',
                            border: '1px solid #274475',
                            borderRadius: '12px',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="count" name="Scans" radius={[6, 6, 0, 0]}>
                          {analytics.risk_histogram.map((_, idx) => (
                            <Cell key={idx} fill={HIST_COLORS[idx % HIST_COLORS.length]} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Common Indicators */}
              <div className="glass-card p-6">
                <h3 className="text-base font-semibold text-white">
                  Most Frequently Detected Suspicious Indicators
                </h3>
                {analytics.top_indicators?.length > 0 ? (
                  <div className="mt-4 h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={analytics.top_indicators}
                        layout="vertical"
                        margin={{ left: 20, right: 20 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" horizontal={false} />
                        <XAxis type="number" allowDecimals={false} stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <YAxis
                          type="category"
                          dataKey="title"
                          width={210}
                          stroke="#64748b"
                          tick={{ fill: '#cbd5e1', fontSize: 11 }}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#091224',
                            border: '1px solid #274475',
                            borderRadius: '12px',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="count" name="Occurrences" fill="#06b6d4" radius={[0, 6, 6, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <p className="mt-3 text-sm text-slate-400">
                    No suspicious indicators have been triggered in this date range.
                  </p>
                )}
              </div>
            </>
          )}
        </div>
      ) : (
        /* ML Model Evaluation Tab */
        <div className="space-y-6">
          {!modelInfo?.available ? (
            <div className="glass-card flex items-start gap-3 border-amber-500/40 bg-amber-500/10 p-6 text-sm text-amber-200">
              <Info className="mt-0.5 h-5 w-5 shrink-0" />
              <div>
                <p className="font-bold">Trained ML Model Not Loaded</p>
                <p className="mt-1 text-xs leading-relaxed text-amber-100/80">
                  {modelInfo?.message ||
                    'Run `python ml/download_dataset.py` and `python ml/train.py` to generate real model artifacts and evaluation metrics.'}
                </p>
              </div>
            </div>
          ) : (
            <>
              <div className="glass-card p-6">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-bold text-white">
                      Active Model: {modelInfo.selected_model}
                    </h2>
                    <p className="font-mono text-xs text-slate-400">
                      {modelInfo.model_version} · Trained {formatDateTime(modelInfo.trained_at)}
                    </p>
                  </div>
                  <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-300">
                    SHAP: {modelInfo.shap_explainer_type}
                  </span>
                </div>

                {/* Test Metrics Cards */}
                <div className="mt-5 grid gap-3 sm:grid-cols-3 lg:grid-cols-5">
                  {[
                    { label: 'Test Accuracy', value: modelInfo.test_metrics.accuracy },
                    { label: 'Precision', value: modelInfo.test_metrics.precision },
                    { label: 'Phishing Recall', value: modelInfo.test_metrics.recall },
                    { label: 'F1 Score', value: modelInfo.test_metrics.f1_score },
                    { label: 'ROC-AUC', value: modelInfo.test_metrics.roc_auc },
                  ].map((m) => (
                    <div
                      key={m.label}
                      className="rounded-xl border border-navy-700 bg-navy-950/70 p-4 text-center"
                    >
                      <p className="text-xs text-slate-400">{m.label}</p>
                      <p className="mt-1 text-2xl font-extrabold text-cyan-300">
                        {(m.value * 100).toFixed(2)}%
                      </p>
                    </div>
                  ))}
                </div>

                <div className="mt-4 rounded-xl border border-navy-700 bg-navy-950/60 p-4 text-xs text-slate-300">
                  <p>
                    <strong>Dataset:</strong> {modelInfo.dataset?.source_name} (
                    {modelInfo.dataset?.license}) ·{' '}
                    <strong>Rows Used:</strong>{' '}
                    {modelInfo.dataset?.rows_used_for_training_eval?.toLocaleString()}
                  </p>
                  <p className="mt-1 text-slate-400">
                    <strong>Split Strategy:</strong> {modelInfo.split?.strategy}
                  </p>
                </div>
              </div>

              {/* Validation Model Comparison */}
              <div className="glass-card p-6">
                <h3 className="text-base font-semibold text-white">
                  Validation Model Comparison
                </h3>
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-navy-700 text-slate-400">
                        <th className="pb-2.5 font-semibold">Algorithm</th>
                        <th className="pb-2.5 font-semibold">Accuracy</th>
                        <th className="pb-2.5 font-semibold">Precision</th>
                        <th className="pb-2.5 font-semibold">Recall</th>
                        <th className="pb-2.5 font-semibold">F1 Score</th>
                        <th className="pb-2.5 font-semibold">ROC-AUC</th>
                        <th className="pb-2.5 font-semibold">False Neg Rate</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-navy-800/80">
                      {modelInfo.validation_comparison?.map((row) => (
                        <tr key={row.name}>
                          <td className="py-3 font-semibold text-white">
                            {row.name}
                            {row.name === modelInfo.selected_model && (
                              <span className="ml-2 rounded-full bg-cyan-500/20 px-2 py-0.5 text-[10px] text-cyan-300">
                                Selected
                              </span>
                            )}
                          </td>
                          <td className="py-3 font-mono text-slate-200">
                            {(row.validation_metrics.accuracy * 100).toFixed(2)}%
                          </td>
                          <td className="py-3 font-mono text-slate-200">
                            {(row.validation_metrics.precision * 100).toFixed(2)}%
                          </td>
                          <td className="py-3 font-mono text-slate-200">
                            {(row.validation_metrics.recall * 100).toFixed(2)}%
                          </td>
                          <td className="py-3 font-mono text-cyan-300 font-semibold">
                            {(row.validation_metrics.f1_score * 100).toFixed(2)}%
                          </td>
                          <td className="py-3 font-mono text-slate-200">
                            {(row.validation_metrics.roc_auc * 100).toFixed(2)}%
                          </td>
                          <td className="py-3 font-mono text-amber-300">
                            {(row.validation_metrics.false_negative_rate * 100).toFixed(2)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Confusion Matrix + ROC Curve */}
              <div className="grid gap-6 lg:grid-cols-2">
                <div className="glass-card p-6">
                  <h3 className="text-base font-semibold text-white">Held-Out Test Confusion Matrix</h3>
                  <div className="mt-4 grid grid-cols-2 gap-3 text-center">
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-5">
                      <p className="text-[11px] font-medium uppercase text-emerald-300">
                        True Negative (Legitimate)
                      </p>
                      <p className="mt-1 text-3xl font-extrabold text-white">
                        {modelInfo.test_metrics.confusion_matrix.true_negative.toLocaleString()}
                      </p>
                    </div>
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-5">
                      <p className="text-[11px] font-medium uppercase text-amber-300">
                        False Positive
                      </p>
                      <p className="mt-1 text-3xl font-extrabold text-white">
                        {modelInfo.test_metrics.confusion_matrix.false_positive.toLocaleString()}
                      </p>
                    </div>
                    <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-5">
                      <p className="text-[11px] font-medium uppercase text-red-300">
                        False Negative (Missed Phish)
                      </p>
                      <p className="mt-1 text-3xl font-extrabold text-white">
                        {modelInfo.test_metrics.confusion_matrix.false_negative.toLocaleString()}
                      </p>
                    </div>
                    <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-5">
                      <p className="text-[11px] font-medium uppercase text-cyan-300">
                        True Positive (Caught Phish)
                      </p>
                      <p className="mt-1 text-3xl font-extrabold text-white">
                        {modelInfo.test_metrics.confusion_matrix.true_positive.toLocaleString()}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="glass-card p-6">
                  <h3 className="text-base font-semibold text-white">
                    ROC Curve (AUC: {modelInfo.test_metrics.roc_auc.toFixed(4)})
                  </h3>
                  <div className="mt-4 h-60 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={modelInfo.test_metrics.roc_curve}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" />
                        <XAxis
                          dataKey="fpr"
                          stroke="#64748b"
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          label={{ value: 'FPR', position: 'insideBottomRight', fill: '#94a3b8', fontSize: 10 }}
                        />
                        <YAxis
                          domain={[0, 1]}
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
                        <Line type="monotone" dataKey="tpr" name="TPR" stroke="#06b6d4" strokeWidth={2.5} dot={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
