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
    <header className="sticky top-0 z-40 border-b border-gray-800 bg-[#090D16]">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6 lg:px-8">
        {/* Brand */}
        <Link
          to="/"
          onClick={() => setMobileOpen(false)}
          className="flex items-center gap-3 shrink-0"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-gray-700 bg-gray-900">
            <ShieldCheck className="h-5 w-5 text-blue-400" />
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-wider text-white sm:text-lg">
                CERTISHIELD
              </span>
              <span className="hidden rounded border border-gray-700 bg-gray-900 px-1.5 py-0.5 font-mono text-[10px] text-gray-300 sm:inline-block">
                HST-15
              </span>
            </div>
            <span className="hidden text-[11px] text-gray-400 sm:block">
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
                `inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-gray-800 text-white border border-gray-700'
                    : 'text-gray-300 hover:bg-gray-900 hover:text-white border border-transparent'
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
                ? 'Connected to Express backend. Click to re-check.'
                : 'Running Local Crypto Engine in browser. Click to re-check backend.'
            }
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              liveBackend
                ? 'border-emerald-800 bg-emerald-950 text-emerald-300 hover:bg-emerald-900'
                : 'border-gray-700 bg-gray-900 text-gray-200 hover:border-gray-600'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                checkingBackend
                  ? 'bg-blue-400 animate-ping'
                  : liveBackend
                    ? 'bg-emerald-400'
                    : 'bg-blue-400'
              }`}
            />
            <Radio className="hidden h-3.5 w-3.5 sm:inline" />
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
            className="inline-flex items-center gap-1.5 rounded-lg border border-gray-800 bg-gray-900 px-2.5 py-1.5 text-[11px] font-medium text-gray-300 transition-colors hover:border-gray-700 hover:bg-gray-800 hover:text-white cursor-pointer"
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
            className="inline-flex items-center justify-center rounded-lg border border-gray-800 bg-gray-900 p-2 text-gray-300 hover:bg-gray-800 hover:text-white lg:hidden cursor-pointer"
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
        <div className="border-t border-gray-800 bg-[#090D16] px-4 py-3 lg:hidden">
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
                      ? 'bg-gray-800 text-white border border-gray-700'
                      : 'text-gray-300 hover:bg-gray-900 hover:text-white border border-transparent'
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
