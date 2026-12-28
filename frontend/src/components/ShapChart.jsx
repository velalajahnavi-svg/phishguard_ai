import { Brain, Info } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export default function ShapChart({ shap }) {
  if (!shap || !shap.available || !shap.contributions?.length) {
    return (
      <div className="glass-card p-6">
        <div className="flex items-center gap-2.5">
          <Brain className="h-5 w-5 text-cyan-400" />
          <h3 className="text-base font-semibold text-white">Explainable AI (SHAP)</h3>
        </div>
        <div className="mt-4 flex items-start gap-3 rounded-xl border border-navy-700 bg-navy-950/70 p-4 text-sm text-slate-400">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
          <div>
            <p className="font-medium text-slate-200">SHAP explanation unavailable</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {shap?.reason ||
                shap?.summary ||
                'No trained SHAP explainer is available for this scan. PhishGuard AI never generates simulated SHAP explanations.'}
            </p>
          </div>
        </div>
      </div>
    );
  }

  const data = shap.contributions.slice(0, 10).map((item) => ({
    ...item,
    shortLabel: item.label.length > 26 ? `${item.label.slice(0, 24)}…` : item.label,
  }));

  return (
    <div className="glass-card p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <Brain className="h-5 w-5 text-cyan-400" />
          <h3 className="text-base font-semibold text-white">
            Explainable AI — SHAP Feature Impact
          </h3>
        </div>
        {shap.explainer_type && (
          <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] text-cyan-300">
            {shap.explainer_type}
          </span>
        )}
      </div>

      {shap.summary && (
        <p className="mt-3 rounded-xl border border-navy-700/80 bg-navy-950/70 px-4 py-3 text-sm leading-relaxed text-slate-200">
          {shap.summary}
        </p>
      )}

      <div className="mt-4 flex items-center gap-5 text-xs text-slate-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-red-500" />
          Pushes toward Phishing
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
          Pushes toward Safe
        </span>
      </div>

      <div className="mt-3 h-72 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={data}
            layout="vertical"
            margin={{ top: 6, right: 24, left: 10, bottom: 6 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#1b3158" horizontal={false} />
            <XAxis
              type="number"
              stroke="#64748b"
              tick={{ fill: '#94a3b8', fontSize: 11 }}
              tickFormatter={(v) => v.toFixed(2)}
            />
            <YAxis
              type="category"
              dataKey="shortLabel"
              width={165}
              stroke="#64748b"
              tick={{ fill: '#cbd5e1', fontSize: 11 }}
            />
            <Tooltip
              cursor={{ fill: 'rgba(6, 182, 212, 0.06)' }}
              contentStyle={{
                backgroundColor: '#091224',
                border: '1px solid #274475',
                borderRadius: '12px',
                fontSize: '12px',
                color: '#f1f5f9',
              }}
              formatter={(value, _name, props) => [
                `${Number(value) > 0 ? '+' : ''}${Number(value).toFixed(4)} (feature value: ${props.payload.value})`,
                'SHAP impact',
              ]}
            />
            <ReferenceLine x={0} stroke="#64748b" strokeWidth={1.5} />
            <Bar dataKey="shap_value" radius={[4, 4, 4, 4]}>
              {data.map((entry, idx) => (
                <Cell
                  key={`cell-${idx}`}
                  fill={entry.shap_value >= 0 ? '#ef4444' : '#10b981'}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
