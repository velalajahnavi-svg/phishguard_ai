import { Link } from 'react-router-dom';
import {
  ArrowRight,
  BarChart3,
  Brain,
  CheckCircle2,
  EyeOff,
  Globe,
  Link2,
  Lock,
  QrCode,
  Shield,
  ShieldCheck,
  Sparkles,
  Zap,
} from 'lucide-react';
import PublicNavbar from '../components/PublicNavbar';

const CAPABILITIES = [
  {
    icon: Link2,
    title: 'Website URL Phishing Detection',
    desc: 'Extracts 36 lexical, structural, domain entropy, punycode, redirect, and keyword signals from any URL — without ever visiting or executing remote content.',
    accent: 'from-blue-600/25 to-cyan-500/20 text-cyan-300',
  },
  {
    icon: QrCode,
    title: 'QR Code Phishing Detection',
    desc: 'Upload PNG, JPG, or JPEG images to decode single or multiple QR codes via OpenCV & Pyzbar, classify payload types, and analyze extracted links immediately.',
    accent: 'from-cyan-500/25 to-emerald-500/20 text-emerald-300',
  },
  {
    icon: Brain,
    title: 'Explainable AI (SHAP)',
    desc: 'Transparent feature attribution charts explain exactly which URL traits pushed the ML model toward Safe or Phishing — never black-box guesses.',
    accent: 'from-blue-500/25 to-indigo-500/20 text-blue-300',
  },
  {
    icon: Sparkles,
    title: 'Typosquatting & Lookalike Checks',
    desc: 'Homoglyph normalization and edit-distance matching highlight suspicious domains resembling major brands as clear, explainable indicators.',
    accent: 'from-amber-500/25 to-orange-500/20 text-amber-300',
  },
  {
    icon: Globe,
    title: 'Optional Threat Intelligence',
    desc: 'Backend-only Google Safe Browsing and VirusTotal integrations with DB caching, timeouts, and honest status reporting when unconfigured.',
    accent: 'from-cyan-600/25 to-blue-500/20 text-cyan-300',
  },
  {
    icon: BarChart3,
    title: 'Real-Time Analytics & History',
    desc: 'User-isolated PostgreSQL scan history with search, filtering, CSV export, daily/monthly trend charts, and measured ML evaluation metrics.',
    accent: 'from-emerald-500/25 to-teal-500/20 text-emerald-300',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Submit URL or Upload QR Image',
    desc: 'Enter any suspicious website link or drag-and-drop a PNG/JPG/JPEG QR code image.',
  },
  {
    step: '02',
    title: 'Decode & Extract 36 Security Features',
    desc: 'OpenCV/Pyzbar safely decodes QR payloads; our feature engine inspects structure, entropy, subdomains, punycode, and typosquatting.',
  },
  {
    step: '03',
    title: 'ML Inference & Risk Scoring',
    desc: 'Trained scikit-learn/XGBoost model evaluates features and generates a calibrated 0–100 risk indicator across Low, Medium, and High tiers.',
  },
  {
    step: '04',
    title: 'SHAP Explanation & Safe Guidance',
    desc: 'Inspect feature-level impact charts, optional threat intelligence verification, and clear safety recommendations before taking action.',
  },
];

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      <PublicNavbar />

      {/* Hero Section */}
      <section className="relative overflow-hidden cyber-grid border-b border-navy-800/80">
        <div className="pointer-events-none absolute inset-0 bg-gradient-to-b from-transparent via-navy-950/30 to-navy-950" />
        <div className="relative mx-auto max-w-7xl px-4 pb-20 pt-16 sm:px-6 lg:px-8 lg:pb-28 lg:pt-24">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-semibold text-cyan-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                URL &amp; QR Code Phishing Defense Platform
              </div>

              <h1 className="mt-6 text-4xl font-extrabold leading-tight tracking-tight text-white sm:text-5xl lg:text-6xl">
                Stop Phishing Links &amp; Malicious{' '}
                <span className="bg-gradient-to-r from-blue-400 via-cyan-300 to-emerald-400 bg-clip-text text-transparent">
                  QR Codes
                </span>{' '}
                Before You Click.
              </h1>

              <p className="mt-6 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                PhishGuard AI combines genuine Machine Learning, Explainable AI (SHAP),
                typosquatting analysis, and optional threat intelligence to inspect website URLs
                and QR-embedded links safely — without ever opening dangerous pages automatically.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <Link to="/register" className="btn-primary px-6 py-3 text-sm">
                  Start Scanning Free
                  <ArrowRight className="h-4 w-4" />
                </Link>
                <Link to="/login" className="btn-secondary px-6 py-3 text-sm">
                  Sign In to Dashboard
                </Link>
              </div>

              <div className="mt-8 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  Zero Auto-Redirects
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  SHAP Explainable AI
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  Multi-QR Code Decoding
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  Private User History
                </span>
              </div>
            </div>

            {/* Decorative Static Architecture Preview */}
            <div className="lg:col-span-5">
              <div className="glass-card border-cyan-500/30 p-6 shadow-cyber-lg">
                <div className="flex items-center justify-between border-b border-navy-700/80 pb-4">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400">
                      <Shield className="h-5 w-5" />
                    </div>
                    <div>
                      <p className="text-sm font-bold text-white">Detection Pipeline</p>
                      <p className="text-[11px] text-slate-400">Illustrative architecture preview</p>
                    </div>
                  </div>
                  <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                    Defensive
                  </span>
                </div>

                <div className="mt-5 space-y-3.5">
                  <div className="rounded-xl border border-navy-700 bg-navy-950/90 p-3.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-300">1. Input Vector</span>
                      <span className="font-mono text-cyan-400">URL / QR Image</span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-500">
                      Validated strictly with size, format, scheme &amp; SSRF guards.
                    </p>
                  </div>
                  <div className="rounded-xl border border-navy-700 bg-navy-950/90 p-3.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-300">2. Feature Extraction</span>
                      <span className="font-mono text-blue-400">36 Lexical Signals</span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-500">
                      Entropy, subdomains, shorteners, punycode &amp; typosquatting checks.
                    </p>
                  </div>
                  <div className="rounded-xl border border-navy-700 bg-navy-950/90 p-3.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-300">3. ML + SHAP Verdict</span>
                      <span className="font-mono text-emerald-400">Risk Tier 0–100</span>
                    </div>
                    <div className="mt-2.5 grid grid-cols-3 gap-1.5 text-center text-[10px] font-semibold">
                      <div className="rounded-lg bg-emerald-500/15 py-1 text-emerald-300">0–30 Safe</div>
                      <div className="rounded-lg bg-amber-500/15 py-1 text-amber-300">31–60 Suspicious</div>
                      <div className="rounded-lg bg-red-500/15 py-1 text-red-300">61–100 Phishing</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities */}
      <section id="features" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="text-center">
          <p className="text-xs font-bold uppercase tracking-widest text-cyan-400">
            Core Capabilities
          </p>
          <h2 className="mt-2 text-3xl font-extrabold text-white sm:text-4xl">
            Focused Exclusively on URL &amp; QR Security
          </h2>
          <p className="mx-auto mt-3 max-w-2xl text-sm text-slate-400 sm:text-base">
            Every component is engineered specifically to uncover deceptive website links and
            malicious payloads hidden inside QR codes.
          </p>
        </div>

        <div className="mt-12 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          {CAPABILITIES.map(({ icon: Icon, title, desc, accent }) => (
            <div key={title} className="glass-card-hover p-6">
              <div
                className={`mb-4 inline-flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-br ${accent}`}
              >
                <Icon className="h-5 w-5" />
              </div>
              <h3 className="text-base font-bold text-white">{title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Detection Workflow */}
      <section id="workflow" className="border-y border-navy-800/80 bg-navy-900/40">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
          <div className="text-center">
            <p className="text-xs font-bold uppercase tracking-widest text-cyan-400">
              Detection Process
            </p>
            <h2 className="mt-2 text-3xl font-extrabold text-white sm:text-4xl">
              From Suspicious Input to Explainable Verdict
            </h2>
          </div>

          <div className="mt-12 grid gap-6 md:grid-cols-2 lg:grid-cols-4">
            {WORKFLOW_STEPS.map(({ step, title, desc }) => (
              <div key={step} className="glass-card relative p-6">
                <span className="font-mono text-2xl font-extrabold text-cyan-500/40">
                  {step}
                </span>
                <h3 className="mt-3 text-base font-bold text-white">{title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Innovation & Security */}
      <section id="innovation" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="grid gap-8 lg:grid-cols-2">
          <div className="glass-card p-8">
            <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-3 py-1 text-xs font-semibold text-blue-300">
              <Zap className="h-3.5 w-3.5" />
              Model Integrity &amp; Honesty
            </div>
            <h3 className="mt-4 text-2xl font-bold text-white">
              Real Machine Learning, Zero Fabricated Metrics
            </h3>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              Our reproducible pipeline compares Logistic Regression (baseline), Random Forest, and
              XGBoost on domain-grouped splits to prevent data leakage. Risk scores are clearly
              labeled as model-generated indicators — never guaranteed probabilities.
            </p>
            <ul className="mt-5 space-y-2.5 text-sm text-slate-300">
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                Zero train/serve skew: identical feature extractor powers offline training and live APIs.
              </li>
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                Actual validation &amp; held-out test metrics displayed on the Analytics &amp; ML page.
              </li>
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                Explicitly discloses if external threat feeds or SHAP explainers are unavailable.
              </li>
            </ul>
          </div>

          <div id="security" className="glass-card p-8">
            <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              <Lock className="h-3.5 w-3.5" />
              Security-First Architecture
            </div>
            <h3 className="mt-4 text-2xl font-bold text-white">
              Built as a Defensive Cybersecurity System
            </h3>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              PhishGuard AI protects analysts and end users at every layer — from strict file upload
              validation to JWT authentication and SSRF defenses.
            </p>
            <ul className="mt-5 space-y-2.5 text-sm text-slate-300">
              <li className="flex items-start gap-2.5">
                <EyeOff className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                Never opens submitted URLs, runs remote JavaScript, or collects credentials.
              </li>
              <li className="flex items-start gap-2.5">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                Strict SSRF blocks for localhost, RFC1918 private IPs, and cloud metadata endpoints.
              </li>
              <li className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                JWT rotation &amp; blacklisting, rate limiting, CORS restrictions, and per-user data isolation.
              </li>
            </ul>
          </div>
        </div>
      </section>

      {/* CTA Footer */}
      <footer className="border-t border-navy-800 bg-navy-900/60">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-6 px-4 py-10 sm:flex-row sm:px-6 lg:px-8">
          <div className="flex items-center gap-2.5">
            <Shield className="h-6 w-6 text-cyan-400" />
            <span className="text-sm font-bold text-white">
              Phish<span className="text-cyan-400">Guard</span> AI
            </span>
            <span className="text-xs text-slate-500">
              · Intelligent URL &amp; QR Code Phishing Detection
            </span>
          </div>
          <p className="text-xs text-slate-500">
            Educational &amp; defensive cybersecurity platform. Risk scores are analytical indicators, not guarantees.
          </p>
        </div>
      </footer>
    </div>
  );
}
