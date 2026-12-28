import { useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  BarChart3,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  QrCode,
  Shield,
  UserCircle,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scanner/url', label: 'URL Scanner', icon: Link2 },
  { to: '/scanner/qr', label: 'QR Code Scanner', icon: QrCode },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/analytics', label: 'Analytics & ML', icon: BarChart3 },
  { to: '/profile', label: 'Profile & Settings', icon: UserCircle },
];

export default function AppLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const renderNavLinks = (onNavigate) =>
    NAV_ITEMS.map(({ to, label, icon: Icon }) => (
      <NavLink
        key={to}
        to={to}
        onClick={onNavigate}
        className={({ isActive }) =>
          `flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-all duration-150 ${
            isActive
              ? 'border border-cyan-500/35 bg-gradient-to-r from-blue-600/20 to-cyan-500/15 text-cyan-300 shadow-cyber-sm'
              : 'border border-transparent text-slate-400 hover:bg-navy-800/70 hover:text-slate-100'
          }`
        }
      >
        <Icon className="h-4.5 w-4.5 shrink-0" />
        <span>{label}</span>
      </NavLink>
    ));

  return (
    <div className="flex min-h-screen bg-navy-950">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-navy-800 bg-navy-900/70 backdrop-blur-md lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-navy-800 px-5">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 shadow-cyber-sm">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="text-base font-extrabold tracking-tight text-white">
                Phish<span className="text-cyan-400">Guard</span> AI
              </span>
              <p className="text-[10px] font-medium uppercase tracking-widest text-slate-500">
                URL & QR Defense
              </p>
            </div>
          </Link>
        </div>

        <nav className="flex-1 space-y-1.5 px-3 py-5">{renderNavLinks()}</nav>

        <div className="border-t border-navy-800 p-4">
          <div className="mb-3 flex items-center gap-3 rounded-xl border border-navy-700/60 bg-navy-950/60 p-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-blue-600/25 text-sm font-bold text-cyan-300">
              {(user?.full_name || user?.username || user?.email || 'U')[0].toUpperCase()}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-semibold text-white">
                {user?.full_name || user?.username}
              </p>
              <p className="truncate text-[11px] text-slate-500">{user?.email}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center justify-center gap-2 rounded-xl border border-navy-700 bg-navy-800/60 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setSidebarOpen(false)}
          />
          <aside className="relative flex w-72 max-w-[85vw] flex-col border-r border-navy-700 bg-navy-900">
            <div className="flex h-16 items-center justify-between border-b border-navy-800 px-5">
              <div className="flex items-center gap-2">
                <Shield className="h-6 w-6 text-cyan-400" />
                <span className="text-base font-extrabold text-white">
                  Phish<span className="text-cyan-400">Guard</span> AI
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white"
                aria-label="Close menu"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1.5 px-3 py-5">
              {renderNavLinks(() => setSidebarOpen(false))}
            </nav>
            <div className="border-t border-navy-800 p-4">
              <button
                type="button"
                onClick={handleLogout}
                className="btn-danger w-full"
              >
                <LogOut className="h-4 w-4" />
                Sign Out
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-navy-800 bg-navy-950/80 px-4 backdrop-blur-md lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-navy-700 bg-navy-900 p-2 text-slate-300 lg:hidden"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-sm font-medium text-slate-400 lg:hidden">
              PhishGuard AI
            </span>
            <div className="hidden items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300 lg:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
              URL &amp; QR Phishing Defense Active
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <Link to="/scanner/url" className="btn-secondary px-3 py-1.5 text-xs">
              <Link2 className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden sm:inline">Scan URL</span>
            </Link>
            <Link to="/scanner/qr" className="btn-primary px-3 py-1.5 text-xs">
              <QrCode className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Scan QR</span>
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
