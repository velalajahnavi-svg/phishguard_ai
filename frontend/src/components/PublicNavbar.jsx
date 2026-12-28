import { Link } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function PublicNavbar() {
  const { isAuthenticated } = useAuth();

  return (
    <header className="sticky top-0 z-40 border-b border-navy-800/80 bg-navy-950/85 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <Link to="/" className="flex items-center gap-2.5 group">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 shadow-cyber-sm transition group-hover:scale-105">
            <Shield className="h-5 w-5 text-white" />
          </div>
          <span className="text-lg font-extrabold tracking-tight text-white">
            Phish<span className="text-cyan-400">Guard</span> AI
          </span>
        </Link>

        <nav className="hidden items-center gap-7 text-sm font-medium text-slate-300 md:flex">
          <a href="#features" className="transition hover:text-cyan-400">
            Capabilities
          </a>
          <a href="#workflow" className="transition hover:text-cyan-400">
            How It Works
          </a>
          <a href="#innovation" className="transition hover:text-cyan-400">
            AI & XAI
          </a>
          <a href="#security" className="transition hover:text-cyan-400">
            Security
          </a>
        </nav>

        <div className="flex items-center gap-3">
          {isAuthenticated ? (
            <Link to="/dashboard" className="btn-primary px-4 py-2 text-xs sm:text-sm">
              Open Dashboard
            </Link>
          ) : (
            <>
              <Link
                to="/login"
                className="rounded-xl px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-navy-800 hover:text-white"
              >
                Sign In
              </Link>
              <Link to="/register" className="btn-primary px-4 py-2 text-xs sm:text-sm">
                Get Started
              </Link>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
