import React from 'react';
import { BrowserRouter, Link, Route, Routes } from 'react-router-dom';
import { Building2, KeyRound, ShieldCheck } from 'lucide-react';
import { Navbar } from './components/Navbar';
import { LandingPage } from './pages/LandingPage';
import { RecruiterDashboard } from './pages/recruiter/RecruiterDashboard';
import { StudentDashboard } from './pages/student/StudentDashboard';

const IssuerPortalPlaceholder: React.FC = () => {
  return (
    <div className="mx-auto max-w-4xl px-4 py-14 sm:px-6 lg:px-8">
      <div className="rounded-2xl border border-indigo-500/35 bg-[#0F172A]/90 p-6 shadow-xl sm:p-8">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
            <Building2 className="h-6 w-6" />
          </div>
          <div>
            <span className="font-mono text-xs uppercase tracking-widest text-indigo-300">
              University / Issuer Module • Reserved Route
            </span>
            <h1 className="text-2xl font-bold text-white">
              University &amp; Institutional Issuer Portal
            </h1>
          </div>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-slate-300">
          This route (<code className="font-mono text-cyan-300">/issuer</code>) is
          reserved for Shravya&apos;s University / Issuer Portal module under{' '}
          <code className="font-mono text-slate-200">
            frontend/src/pages/issuer/
          </code>
          . Once integrated, institutions will register public keys, sign academic
          degrees with Ed25519/RSA keys, and manage on-chain credential revocations
          here.
        </p>

        <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-indigo-300">
              <KeyRound className="h-4 w-4" />
              <span>Institutional Key Signing</span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Produces <span className="text-cyan-300">ISSUER_VERIFIED</span> and{' '}
              <span className="text-indigo-300">SIGNATURE_VERIFIED</span> records.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
              <ShieldCheck className="h-4 w-4" />
              <span>Revocation Registry</span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Publishes revocation notices tested in the Recruiter Portal.
            </p>
          </div>
        </div>

        <div className="mt-6 flex flex-wrap gap-3">
          <Link
            to="/student"
            className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Go to Student Portal
          </Link>
          <Link
            to="/recruiter"
            className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
          >
            Go to Recruiter Portal
          </Link>
        </div>
      </div>
    </div>
  );
};

export function App() {
  return (
    <BrowserRouter>
      <div className="min-h-screen bg-[#060A13] text-slate-100">
        <Navbar />
        <main>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/student" element={<StudentDashboard />} />
            <Route path="/recruiter" element={<RecruiterDashboard />} />
            <Route path="/issuer" element={<IssuerPortalPlaceholder />} />
            <Route path="*" element={<LandingPage />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
