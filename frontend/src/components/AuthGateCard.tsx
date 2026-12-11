import React, { useEffect, useState } from 'react';
import { Check, Copy, Loader2, Lock, LogIn, LogOut, ShieldAlert, UserPlus } from 'lucide-react';
import type { User } from '@supabase/supabase-js';
import {
  getSupabaseSession,
  signInUser,
  signOutUser,
  signUpUser,
  supabaseClient,
  supabaseFrontendConfigured,
  type PortalRole,
} from '../services/supabase';

interface AuthGateCardProps {
  portalRole: PortalRole;
  portalLabel: string;
  onSessionChange?: (user: User | null) => void;
}

export const AuthGateCard: React.FC<AuthGateCardProps> = ({
  portalRole,
  portalLabel,
  onSessionChange,
}) => {
  const [user, setUser] = useState<User | null>(null);
  const [mode, setMode] = useState<'LOGIN' | 'REGISTER'>('LOGIN');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  useEffect(() => {
    let active = true;
    void getSupabaseSession().then((session) => {
      if (!active) return;
      const u = session?.user ?? null;
      setUser(u);
      onSessionChange?.(u);
    });

    if (!supabaseClient) return;
    const { data: sub } = supabaseClient.auth.onAuthStateChange((_event, session) => {
      const u = session?.user ?? null;
      setUser(u);
      onSessionChange?.(u);
    });
    return () => {
      active = false;
      sub.subscription.unsubscribe();
    };
  }, [onSessionChange]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      if (mode === 'LOGIN') {
        const res = await signInUser(email.trim(), password);
        setUser(res.user);
        onSessionChange?.(res.user);
      } else {
        const res = await signUpUser(email.trim(), password, portalRole);
        if (res.confirmationRequired) {
          setInfo('Registration submitted. Check your email to confirm your account, then sign in.');
        } else if (res.user) {
          setUser(res.user);
          onSessionChange?.(res.user);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  const handleCopyId = async () => {
    if (!user?.id) return;
    await navigator.clipboard.writeText(user.id);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 1800);
  };

  if (!supabaseFrontendConfigured) {
    return (
      <div className="rounded-2xl border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-200">
        <div className="flex items-start gap-3">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" />
          <div>
            <p className="font-semibold text-amber-100">
              Supabase Authentication Not Configured
            </p>
            <p className="mt-1 text-amber-200/80">
              Set <code className="font-mono text-amber-100">VITE_SUPABASE_URL</code> and{' '}
              <code className="font-mono text-amber-100">VITE_SUPABASE_ANON_KEY</code> to enable live {portalLabel} login, private storage, and backend verification.
              {import.meta.env.DEV ? ' Development mode is using local sandbox fixtures.' : ''}
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (user) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-950/20 px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-1 font-semibold text-emerald-300 border border-emerald-500/30">
            <Lock className="h-3.5 w-3.5" />
            Authenticated ({portalRole})
          </span>
          <span className="text-slate-200 font-medium">{user.email}</span>
          <button
            type="button"
            onClick={handleCopyId}
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900/80 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200 cursor-pointer"
            title="Copy your Supabase User ID"
          >
            <span>ID: {user.id.slice(0, 8)}…</span>
            {copiedId ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          </button>
        </div>
        <button
          type="button"
          onClick={() => void signOutUser()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    );
  }

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h2 className="text-sm font-semibold text-white">
            {portalLabel} — Secure Supabase Sign In
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Authenticate with Supabase JWT to upload, verify, and share private credentials.
          </p>
        </div>
        <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-1 text-xs">
          <button
            type="button"
            onClick={() => { setMode('LOGIN'); setError(null); setInfo(null); }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              mode === 'LOGIN' ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-400 hover:text-white'
            }`}
          >
            <LogIn className="h-3.5 w-3.5" />
            Sign In
          </button>
          <button
            type="button"
            onClick={() => { setMode('REGISTER'); setError(null); setInfo(null); }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              mode === 'REGISTER' ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-400 hover:text-white'
            }`}
          >
            <UserPlus className="h-3.5 w-3.5" />
            Register
          </button>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Email address"
          className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
        />
        <input
          type="password"
          required
          minLength={8}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password (min 8 chars)"
          className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={busy}
          className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60 cursor-pointer"
        >
          {busy && <Loader2 className="h-4 w-4 animate-spin" />}
          {mode === 'LOGIN' ? 'Sign In' : `Register as ${portalRole}`}
        </button>
      </form>

      {error && (
        <p className="mt-3 text-xs text-rose-300 bg-rose-950/40 border border-rose-500/30 rounded-lg px-3 py-2">
          {error}
        </p>
      )}
      {info && (
        <p className="mt-3 text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-500/30 rounded-lg px-3 py-2">
          {info}
        </p>
      )}
    </div>
  );
};
