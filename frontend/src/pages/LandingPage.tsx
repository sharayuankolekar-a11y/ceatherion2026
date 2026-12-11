import React from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  GraduationCap,
  Lock,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';

const PORTAL_CARDS = [
  {
    route: '/issuer',
    title: 'University / Issuer Portal',
    subtitle: 'Official Signing & Revocation',
    description:
      'Issue cryptographically signed academic credentials with Ed25519 keys, anchor SHA-256 fingerprints, and revoke compromised records.',
    cta: 'Open Issuer Portal',
    Icon: Building2,
    highlights: [
      'Official certificate signing',
      'SHA-256 ledger anchoring',
      'Instant credential revocation',
    ],
  },
  {
    route: '/student',
    title: 'Student Portal',
    subtitle: 'Digital Wallet & Dynamic QR',
    description:
      'Store university-issued degrees, upload external certificates or paper scans, and generate privacy-preserving rotating QR tokens.',
    cta: 'Open Student Portal',
    Icon: GraduationCap,
    highlights: [
      'External certificate uploads',
      'Selective PII masking toggles',
      'High-frequency rotating TOTP QR',
    ],
  },
  {
    route: '/recruiter',
    title: 'Recruiter Portal',
    subtitle: 'Token & Byte-Level Verification',
    description:
      'Verify candidate QR tokens or re-upload received PDFs to detect single-byte tampering, signature validity, and revocation status.',
    cta: 'Open Recruiter Portal',
    Icon: ScanSearch,
    highlights: [
      'Instant QR / token verification',
      '1-byte PDF tampering detection',
      'Zero-PII selective disclosure',
    ],
  },
];

export const LandingPage: React.FC = () => {
  const navigate = useNavigate();

  return (
    <div className="min-h-[calc(100vh-65px)] bg-[#090D16] text-gray-100">
      <section className="mx-auto max-w-7xl px-4 py-14 sm:px-6 sm:py-20 lg:px-8">
        {/* Hero Title & Subtitle */}
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-5 inline-flex items-center gap-2 rounded-lg border border-gray-800 bg-gray-900 px-3.5 py-1.5 text-xs font-medium text-gray-300">
            <Lock className="h-3.5 w-3.5 text-blue-400" />
            <span>
              HST-15 • Privacy-Preserving Academic Credential Verification
            </span>
          </div>

          <h1 className="text-3xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-6xl">
            Zero-Trust Credential Verification with CERTISHIELD
          </h1>

          <p className="mx-auto mt-5 max-w-2xl text-sm leading-relaxed text-gray-300 sm:text-base lg:text-lg">
            Cryptographic SHA-256 byte integrity, Ed25519 issuer signatures, and
            privacy-preserving rotating QR verification across universities,
            students, and recruiters.
          </p>
        </div>

        {/* 3 Portal Cards */}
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
                className="group flex flex-col justify-between rounded-xl border border-gray-800 bg-gray-900 p-6 transition-colors hover:border-gray-700 cursor-pointer focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                <div>
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-gray-700 bg-gray-950 text-blue-400">
                      <Icon className="h-5 w-5" />
                    </div>
                    <span className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1 font-mono text-[11px] text-gray-300">
                      {card.route}
                    </span>
                  </div>

                  <h2 className="mt-5 text-xl font-bold text-white">
                    {card.title}
                  </h2>
                  <p className="mt-1 text-xs font-medium uppercase tracking-wider text-gray-400">
                    {card.subtitle}
                  </p>
                  <p className="mt-3 text-sm leading-relaxed text-gray-300">
                    {card.description}
                  </p>

                  <ul className="mt-5 space-y-2 border-t border-gray-800 pt-4 text-xs text-gray-300">
                    {card.highlights.map((item) => (
                      <li key={item} className="flex items-center gap-2">
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-blue-400" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-6 flex items-center justify-between border-t border-gray-800 pt-4 text-sm font-semibold text-blue-400 group-hover:text-blue-300">
                  <span>{card.cta}</span>
                  <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-1" />
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
