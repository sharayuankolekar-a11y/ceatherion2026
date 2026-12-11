import React, { useEffect, useState } from 'react';
import { Link, NavLink } from 'react-router-dom';
import {
  Building2,
  GraduationCap,
  Home,
  Menu,
  Radio,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  isLiveBackend,
  probeBackendHealth,
  subscribeBackendMode,
} from '../services/api';

const NAV_ITEMS = [
  { to: '/', label: 'Home', Icon: Home, end: true },
  { to: '/student', label: 'Student Portal', Icon: GraduationCap, end: false },
  { to: '/recruiter', label: 'Recruiter Portal', Icon: ScanSearch, end: false },
  { to: '/issuer', label: 'University / Issuer', Icon: Building2, end: false },
];

export const Navbar: React.FC = () => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [liveBackend, setLiveBackend] = useState<boolean>(isLiveBackend());
  const [checkingBackend, setCheckingBackend] = useState(false);

  useEffect(() => {
    const unsubscribe = subscribeBackendMode(setLiveBackend);
    void probeBackendHealth();
    return unsubscribe;
  }, []);

  const handleRecheckBackend = async () => {
    setCheckingBackend(true);
    await probeBackendHealth();
    setCheckingBackend(false);
  };

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/90 bg-[#060A13]/90 backdrop-blur-xl">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6 lg:px-8">
        {/* Brand */}
        <Link
          to="/"
          onClick={() => setMobileOpen(false)}
          className="flex items-center gap-3 group shrink-0"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-gradient-to-br from-cyan-500/20 via-indigo-500/15 to-emerald-500/20 shadow-lg shadow-cyan-950/30 transition-transform group-hover:scale-105">
            <ShieldCheck className="h-5 w-5 text-cyan-400" />
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-wider text-white sm:text-lg">
                CERTISHIELD
              </span>
              <span className="hidden rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 sm:inline-block">
                HST-15
              </span>
            </div>
            <span className="text-[11px] text-slate-400 hidden sm:block">
              Zero-Trust Credential Verification
            </span>
          </div>
        </Link>

        {/* Desktop Nav */}
        <nav
          aria-label="Primary Navigation"
          className="hidden items-center gap-1 lg:flex"
        >
          {NAV_ITEMS.map(({ to, label, Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 shadow-sm'
                    : 'text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        {/* Right Controls */}
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleRecheckBackend}
            title={
              liveBackend
                ? 'Connected to Express backend at localhost:5000. Click to re-check.'
                : 'Backend unreachable — running in standalone browser sandbox with real SHA-256 hashing. Click to re-check.'
            }
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
              liveBackend
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                : 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                checkingBackend
                  ? 'bg-cyan-400 animate-ping'
                  : liveBackend
                    ? 'bg-emerald-400'
                    : 'bg-cyan-400'
              }`}
            />
            <Radio className="h-3.5 w-3.5 hidden sm:inline" />
            <span>
              {liveBackend ? 'Live Server Connected' : 'Local Crypto Engine'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              localStorage.clear();
              window.location.reload();
            }}
            title="Reset demo state and clear uploaded test certificates"
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-slate-900/70 px-2.5 py-1.5 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <RotateCcw className="h-3 w-3 shrink-0" />
            <span className="hidden sm:inline">Reset Demo</span>
          </button>

          {/* Mobile/Tablet Hamburger */}
          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            className="inline-flex items-center justify-center rounded-lg border border-slate-800 bg-slate-900/80 p-2 text-slate-300 hover:bg-slate-800 hover:text-white lg:hidden cursor-pointer"
          >
            {mobileOpen ? (
              <X className="h-5 w-5" />
            ) : (
              <Menu className="h-5 w-5" />
            )}
          </button>
        </div>
      </div>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="border-t border-slate-800 bg-[#080D19] px-4 py-3 lg:hidden">
          <nav
            aria-label="Mobile Navigation"
            className="flex flex-col gap-1.5"
          >
            {NAV_ITEMS.map(({ to, label, Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : 'text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{label}</span>
              </NavLink>
            ))}
          </nav>
        </div>
      )}
    </header>
  );
};
