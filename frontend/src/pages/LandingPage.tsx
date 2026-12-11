import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  ChevronDown,
  ChevronUp,
  Cpu,
  FileCheck2,
  Fingerprint,
  GraduationCap,
  Layers,
  Lock,
  QrCode,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { StatusBadge } from '../components/StatusBadge';

const PIPELINE_STAGES = [
  {
    step: '01',
    title: 'Upload',
    desc: 'Student uploads PDF/image or issuer submits signed credential.',
    Icon: UploadCloud,
    accent: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10',
  },
  {
    step: '02',
    title: 'Cybersecurity Scanner',
    desc: 'Inspects PDF Producer, Creator, fonts, and timestamp deltas.',
    Icon: Cpu,
    accent: 'text-orange-400 border-orange-500/30 bg-orange-500/10',
  },
  {
    step: '03',
    title: 'SHA-256 & Signature',
    desc: 'Computes byte digest and validates Ed25519 / RSA issuer keys.',
    Icon: Fingerprint,
    accent: 'text-indigo-400 border-indigo-500/30 bg-indigo-500/10',
  },
  {
    step: '04',
    title: 'Blockchain Ledger',
    desc: 'Anchors immutable hash chain & revocation status on ledger.',
    Icon: Layers,
    accent: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10',
  },
  {
    step: '05',
    title: 'Security Report',
    desc: 'Generates 11-point forensic report with AI risk score indicator.',
    Icon: FileCheck2,
    accent: 'text-sky-400 border-sky-500/30 bg-sky-500/10',
  },
  {
    step: '06',
    title: 'Recruiter Review',
    desc: 'Verifies QR tokens & byte hashes with zero PII over-exposure.',
    Icon: QrCode,
    accent: 'text-violet-400 border-violet-500/30 bg-violet-500/10',
  },
];

const PORTAL_CARDS = [
  {
    route: '/student',
    title: 'Student Portal',
    subtitle: 'Wallet, Security Scan & Selective Disclosure',
    description:
      'Upload degrees, marksheets, Coursera, and Google Cloud credentials. Inspect PDF metadata anomalies and generate privacy-controlled QR share tokens.',
    cta: 'Open Student Portal',
    Icon: GraduationCap,
    borderClass:
      'border-cyan-500/30 hover:border-cyan-400/70 hover:shadow-cyan-950/40',
    iconBgClass: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    highlights: [
      'Real-time SHA-256 fingerprinting',
      'Unsigned vs. Issuer-Signed separation',
      'Selective disclosure QR generator',
    ],
  },
  {
    route: '/recruiter',
    title: 'Recruiter Portal',
    subtitle: 'Forensic Verification & Byte-Level Audit',
    description:
      'Verify candidate QR tokens or re-upload a received PDF to detect even 1-byte tampering across an 11-point cryptographic and AI risk report.',
    cta: 'Open Recruiter Portal',
    Icon: ScanSearch,
    borderClass:
      'border-emerald-500/30 hover:border-emerald-400/70 hover:shadow-emerald-950/40',
    iconBgClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    highlights: [
      'Token / Hash / QR verification',
      '1-byte PDF tampering detection',
      '11-point Security Audit Report',
    ],
  },
  {
    route: '/issuer',
    title: 'University / Issuer Portal',
    subtitle: 'Institutional Trust & Key Management',
    description:
      'Register accredited institutions, sign official academic records with Ed25519/RSA keys, anchor hashes to the ledger, and manage credential revocations.',
    cta: 'Open Issuer Portal',
    Icon: Building2,
    borderClass:
      'border-indigo-500/30 hover:border-indigo-400/70 hover:shadow-indigo-950/40',
    iconBgClass: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    highlights: [
      'Institution trust registration',
      'Ed25519 / RSA batch signing',
      'On-chain credential revocation',
    ],
  },
];

export const LandingPage: React.FC = () => {
  const navigate = useNavigate();
  const [showStatusGuide, setShowStatusGuide] = useState(false);

  return (
    <div className="min-h-[calc(100vh-65px)] bg-[#060A13] text-slate-100">
      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/80">
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(6,182,212,0.12),_transparent_55%),radial-gradient(ellipse_at_bottom_right,_rgba(99,102,241,0.1),_transparent_50%)]" />

        <div className="relative mx-auto max-w-7xl px-4 py-12 sm:px-6 sm:py-16 lg:px-8 lg:py-20">
          <div className="mx-auto max-w-4xl text-center">
            <div className="mb-5 inline-flex flex-wrap items-center justify-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-4 py-1.5 text-xs font-medium text-cyan-300">
              <Lock className="h-3.5 w-3.5" />
              <span>
                HST-15 • Privacy-Preserving Digital Identity &amp; Blockchain Verification
              </span>
            </div>

            <h1 className="text-3xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-6xl">
              Zero-Trust Academic &amp; Credential Verification with{' '}
              <span className="bg-gradient-to-r from-cyan-400 via-sky-300 to-emerald-400 bg-clip-text text-transparent">
                CERTISHIELD
              </span>
            </h1>

            <p className="mx-auto mt-5 max-w-2xl text-sm leading-relaxed text-slate-300 sm:text-base lg:text-lg">
              Cryptographic SHA-256 integrity proofs, Ed25519/RSA issuer signatures,
              PDF forensic anomaly scanning, and privacy-preserving selective disclosure
              QR tokens — built so recruiters never confuse an unsigned student PDF with
              an issuer-authenticated degree.
            </p>

            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => navigate('/student')}
                className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:bg-cyan-400 cursor-pointer"
              >
                <GraduationCap className="h-4 w-4" />
                <span>Launch Student Wallet</span>
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => navigate('/recruiter')}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/90 px-5 py-3 text-sm font-semibold text-slate-100 transition hover:border-emerald-500/50 hover:bg-slate-800 cursor-pointer"
              >
                <ScanSearch className="h-4 w-4 text-emerald-400" />
                <span>Verify a Credential</span>
              </button>
            </div>
          </div>

          {/* 3 Prominent Interactive Portal Cards */}
          <div className="mt-14 grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
            {PORTAL_CARDS.map((card) => {
              const { Icon } = card;
              return (
                <div
                  key={card.route}
                  role="button"
                  tabIndex={0}
                  onClick={() => navigate(card.route)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      navigate(card.route);
                    }
                  }}
                  className={`group flex flex-col justify-between rounded-2xl border bg-[#0F172A]/90 p-6 shadow-xl backdrop-blur transition-all duration-200 hover:-translate-y-1 hover:border-cyan-500/40 cursor-pointer focus:outline-none focus:ring-2 focus:ring-cyan-400 ${card.borderClass}`}
                >
                  <div>
                    <div className="flex items-start justify-between gap-4">
                      <div
                        className={`flex h-12 w-12 items-center justify-center rounded-xl border ${card.iconBgClass}`}
                      >
                        <Icon className="h-6 w-6" />
                      </div>
                      <span className="rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 font-mono text-[11px] text-slate-400">
                        {card.route}
                      </span>
                    </div>

                    <h2 className="mt-5 text-xl font-bold text-white">
                      {card.title}
                    </h2>
                    <p className="mt-1 text-xs font-medium uppercase tracking-wider text-slate-400">
                      {card.subtitle}
                    </p>
                    <p className="mt-3 text-sm leading-relaxed text-slate-300">
                      {card.description}
                    </p>

                    <ul className="mt-5 space-y-2 border-t border-slate-800/80 pt-4 text-xs text-slate-300">
                      {card.highlights.map((item) => (
                        <li key={item} className="flex items-center gap-2">
                          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                          <span>{item}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="mt-6 flex items-center justify-between border-t border-slate-800/80 pt-4 text-sm font-semibold text-cyan-300 group-hover:text-cyan-200">
                    <span>{card.cta}</span>
                    <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-1" />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 6-Stage Verification Pipeline */}
      <section className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="font-mono text-xs uppercase tracking-widest text-cyan-400">
              End-to-End Architecture
            </p>
            <h2 className="mt-1 text-2xl font-bold text-white sm:text-3xl">
              6-Stage Verification Pipeline
            </h2>
          </div>
          <p className="max-w-md text-xs text-slate-400 sm:text-sm">
            Every credential passes through forensic scanning, cryptographic hashing,
            and immutable ledger validation before recruiter inspection.
          </p>
        </div>

        <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          {PIPELINE_STAGES.map((stage) => {
            const { Icon } = stage;
            return (
              <div
                key={stage.step}
                className="relative flex flex-col rounded-xl border border-slate-800 bg-[#0F172A]/80 p-4 transition-all hover:border-cyan-500/40"
              >
                <div className="flex items-center justify-between">
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-lg border ${stage.accent}`}
                  >
                    <Icon className="h-4 w-4" />
                  </div>
                  <span className="font-mono text-xs font-bold text-slate-300">
                    STAGE {stage.step}
                  </span>
                </div>
                <h3 className="mt-4 text-sm font-semibold text-white">
                  {stage.title}
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  {stage.desc}
                </p>
              </div>
            );
          })}
        </div>

        {/* Compact CERTISHIELD vs. Credly Comparison + 8 Security Architecture Badges */}
        <div className="mt-12 grid grid-cols-1 gap-6">
          <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/85 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="font-mono text-xs uppercase tracking-widest text-cyan-400">
                  Competitive Differentiation
                </p>
                <h3 className="mt-1 text-lg font-bold text-white sm:text-xl">
                  CERTISHIELD vs. Credly
                </h3>
              </div>
              <span className="font-mono text-xs text-slate-300">
                Forensic PDF Verification + Selective Disclosure
              </span>
            </div>

            <div className="mt-4 overflow-x-auto rounded-xl border border-slate-800">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-950/90 font-mono text-[11px] uppercase text-slate-300">
                  <tr>
                    <th className="px-4 py-3">Capability</th>
                    <th className="px-4 py-3 text-cyan-300">CERTISHIELD</th>
                    <th className="px-4 py-3 text-slate-400">Credly</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 bg-slate-950/40 text-slate-200">
                  <tr>
                    <td className="whitespace-nowrap px-4 py-2.5 font-semibold text-white">
                      1-Byte PDF Tamper Detection
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">
                      SHA-256 constant-time check + SSIM visual diff
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      Badge URL only (no uploaded PDF byte forensics)
                    </td>
                  </tr>
                  <tr>
                    <td className="whitespace-nowrap px-4 py-2.5 font-semibold text-white">
                      Legacy Paper &amp; Self-Uploads
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">
                      Supported with strict UNSIGNED / PENDING separation
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      Paid issuer-only closed ecosystem
                    </td>
                  </tr>
                  <tr>
                    <td className="whitespace-nowrap px-4 py-2.5 font-semibold text-white">
                      QR Anti-Replay &amp; Privacy
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">
                      High-frequency rotating TOTP QR + PII masking
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      Static public profile link
                    </td>
                  </tr>
                  <tr>
                    <td className="whitespace-nowrap px-4 py-2.5 font-semibold text-white">
                      Zero-Database Partner Trust
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">
                      DNS TXT + Ed25519 keys + hash-linked ledger
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      Centralized SaaS database custody
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* 8 Security Architecture Badges */}
            <div className="mt-5 flex flex-wrap items-center gap-2">
              {[
                'JWT',
                'RBAC',
                'Upload Validation',
                'Private Storage',
                'Rate Limiting',
                'Input Validation',
                'Constant-Time Hash',
                'Hash-Linked Ledger',
              ].map((badge) => (
                <span
                  key={badge}
                  className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-medium text-cyan-200"
                >
                  <ShieldCheck className="h-3 w-3 text-emerald-400" />
                  <span>{badge}</span>
                </span>
              ))}
            </div>
          </div>
        </div>

        {/* Collapsible Security Status Taxonomy Guide */}
        <div className="mt-12 rounded-2xl border border-slate-800 bg-[#0F172A]/70 p-4 transition-all hover:border-cyan-500/40 sm:p-5">
          <button
            type="button"
            onClick={() => setShowStatusGuide((prev) => !prev)}
            aria-expanded={showStatusGuide}
            className="flex w-full items-center justify-between gap-3 text-left cursor-pointer"
          >
            <div className="flex items-center gap-2.5">
              <ShieldAlert className="h-5 w-5 text-amber-400 shrink-0" />
              <div>
                <span className="text-sm font-semibold text-white sm:text-base">
                  {showStatusGuide
                    ? 'Hide Security Status Guide'
                    : 'View Security Status Guide'}
                </span>
                <p className="text-xs text-slate-400">
                  Strict separation between SHA-256 integrity, issuer trust, and
                  unsigned student uploads
                </p>
              </div>
            </div>
            <span className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-cyan-300 shrink-0">
              {showStatusGuide ? (
                <>
                  <span>Collapse</span>
                  <ChevronUp className="h-3.5 w-3.5" />
                </>
              ) : (
                <>
                  <span>View Guide ▼</span>
                  <ChevronDown className="h-3.5 w-3.5 hidden" />
                </>
              )}
            </span>
          </button>

          {showStatusGuide && (
            <div className="mt-5 border-t border-slate-800 pt-5">
              <p className="text-xs text-slate-400 sm:text-sm">
                An unsigned student PDF can pass byte-level SHA-256 integrity
                checks while remaining an{' '}
                <span className="font-semibold text-slate-200">
                  Unsigned Student Submission
                </span>
                . Only credentials signed by a registered institution receive{' '}
                <span className="font-semibold text-cyan-300">
                  Issuer Verified
                </span>{' '}
                and{' '}
                <span className="font-semibold text-indigo-300">
                  Signature Verified
                </span>
                .
              </p>

              <div className="mt-4 flex flex-wrap gap-2.5">
                <StatusBadge status="INTEGRITY_VERIFIED" size="md" showDot />
                <StatusBadge status="ISSUER_VERIFIED" size="md" showDot />
                <StatusBadge status="SIGNATURE_VERIFIED" size="md" showDot />
                <StatusBadge
                  status="UNSIGNED_STUDENT_SUBMISSION"
                  size="md"
                  showDot
                />
                <StatusBadge status="SUSPICIOUS_DOCUMENT" size="md" showDot />
                <StatusBadge status="VERIFICATION_PENDING" size="md" showDot />
                <StatusBadge status="REVOKED_CREDENTIAL" size="md" showDot />
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
