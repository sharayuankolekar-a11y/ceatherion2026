import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BadgeCheck,
  Building2,
  Check,
  Clock,
  Copy,
  FileCheck2,
  FileUp,
  Fingerprint,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import {
  getIssuerAuditFeed,
  getIssuerIssuedCertificates,
  getIssuerProfile,
  issueOfficialCertificate,
  registerIssuerOrganization,
  revokeCertificate,
  rotateIssuerPublicKey,
  setIssuerApprovalStatus,
} from '../../services/api';
import type {
  CertificateRecord,
  DocumentType,
  IssuerAuditEvent,
  IssuerOrganizationProfile,
  KeyAlgorithm,
} from '../../types/certishield';

const ISSUABLE_DOC_TYPES: DocumentType[] = [
  'Degree',
  'Marksheet',
  'Internship',
  'Hackathon',
  'Professional',
];

const REVOCATION_PRESETS = [
  'Superseded by corrected official transcript',
  'Administrative / Registrar hold',
  'Academic integrity violation confirmed',
  'Duplicate issuance detected',
];

export const IssuerDashboard: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [profile, setProfile] = useState<IssuerOrganizationProfile | null>(null);
  const [issuedCerts, setIssuedCerts] = useState<CertificateRecord[]>([]);
  const [auditFeed, setAuditFeed] = useState<IssuerAuditEvent[]>([]);
  const [loading, setLoading] = useState(true);

  // Key management state
  const [selectedAlgorithm, setSelectedAlgorithm] =
    useState<KeyAlgorithm>('Ed25519');
  const [rotatingKey, setRotatingKey] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Issuance form state
  const [studentName, setStudentName] = useState('');
  const [studentUsn, setStudentUsn] = useState('');
  const [credentialTitle, setCredentialTitle] = useState('');
  const [documentType, setDocumentType] = useState<DocumentType>('Degree');
  const [cgpaOrGrade, setCgpaOrGrade] = useState('');
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [newlyIssued, setNewlyIssued] = useState<CertificateRecord | null>(
    null
  );

  // Organization registration modal
  const [orgModalOpen, setOrgModalOpen] = useState(false);
  const [orgName, setOrgName] = useState('');
  const [orgDomain, setOrgDomain] = useState('');
  const [orgRegNo, setOrgRegNo] = useState('');
  const [registeringOrg, setRegisteringOrg] = useState(false);

  // Revocation confirmation modal
  const [revokeTarget, setRevokeTarget] = useState<CertificateRecord | null>(
    null
  );
  const [revokeReason, setRevokeReason] = useState('');
  const [revoking, setRevoking] = useState(false);

  const refreshIssuerState = async () => {
    const [org, certs, feed] = await Promise.all([
      getIssuerProfile(),
      getIssuerIssuedCertificates(),
      getIssuerAuditFeed(),
    ]);
    setProfile(org);
    setSelectedAlgorithm(org.keyAlgorithm);
    setIssuedCerts(certs);
    setAuditFeed(feed);
  };

  useEffect(() => {
    let active = true;
    Promise.all([
      getIssuerProfile(),
      getIssuerIssuedCertificates(),
      getIssuerAuditFeed(),
    ])
      .then(([org, certs, feed]) => {
        if (!active) return;
        setProfile(org);
        setSelectedAlgorithm(org.keyAlgorithm);
        setIssuedCerts(certs);
        setAuditFeed(feed);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleCopyText = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(id);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleRotateKey = async () => {
    setRotatingKey(true);
    try {
      await rotateIssuerPublicKey(selectedAlgorithm);
      await refreshIssuerState();
    } finally {
      setRotatingKey(false);
    }
  };

  const handleToggleApprovalSimulation = async () => {
    if (!profile) return;
    const nextStatus =
      profile.approvalStatus === 'APPROVED_TRUSTED_ISSUER'
        ? 'PENDING_SUPER_ADMIN_APPROVAL'
        : 'APPROVED_TRUSTED_ISSUER';
    await setIssuerApprovalStatus(nextStatus);
    await refreshIssuerState();
  };

  const handleRegisterOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgName.trim() || !orgDomain.trim() || !orgRegNo.trim()) return;
    setRegisteringOrg(true);
    try {
      await registerIssuerOrganization({
        name: orgName,
        domain: orgDomain,
        registrationNumber: orgRegNo,
        approvalStatus: 'PENDING_SUPER_ADMIN_APPROVAL',
      });
      await refreshIssuerState();
      setOrgName('');
      setOrgDomain('');
      setOrgRegNo('');
      setOrgModalOpen(false);
    } finally {
      setRegisteringOrg(false);
    }
  };

  const handleIssueSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIssueError(null);
    setNewlyIssued(null);

    if (
      !studentName.trim() ||
      !studentUsn.trim() ||
      !credentialTitle.trim() ||
      !pdfFile
    ) {
      setIssueError(
        'Please complete Student Name, USN/ID, Credential Title, and upload a PDF certificate.'
      );
      return;
    }

    setIssuing(true);
    try {
      const created = await issueOfficialCertificate({
        studentName,
        studentUsn,
        title: credentialTitle,
        documentType,
        cgpaOrGrade,
        file: pdfFile,
      });
      setNewlyIssued(created);
      setStudentName('');
      setStudentUsn('');
      setCredentialTitle('');
      setCgpaOrGrade('');
      setPdfFile(null);
      await refreshIssuerState();
    } catch (err) {
      setIssueError(
        err instanceof Error
          ? err.message
          : 'Failed to issue signed credential.'
      );
    } finally {
      setIssuing(false);
    }
  };

  const handleConfirmRevoke = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await revokeCertificate(
        revokeTarget.id,
        revokeReason.trim() || 'Administrative revocation by issuing authority'
      );
      await refreshIssuerState();
      setRevokeTarget(null);
      setRevokeReason('');
    } finally {
      setRevoking(false);
    }
  };

  if (loading || !profile) {
    return (
      <div className="mx-auto flex max-w-7xl items-center justify-center gap-3 px-4 py-24 text-sm text-slate-300">
        <Loader2 className="h-5 w-5 animate-spin text-indigo-400" />
        <span>Loading University / Issuer Governance Portal…</span>
      </div>
    );
  }

  const isApproved = profile.approvalStatus === 'APPROVED_TRUSTED_ISSUER';

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
      {/* 1. Organization Profile & Trust Verification Header */}
      <section className="rounded-2xl border border-slate-800 bg-[#0F172A]/95 p-5 shadow-xl transition-all hover:border-cyan-500/40 sm:p-6">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
              <Building2 className="h-7 w-7" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs uppercase tracking-widest text-indigo-300">
                  University / Organization Issuer Portal
                </span>
                <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                  {profile.organizationId}
                </span>
              </div>
              <h1 className="mt-1 text-2xl font-bold text-white sm:text-3xl">
                {profile.name}
              </h1>
              <p className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                <span>
                  Domain:{' '}
                  <span className="font-mono text-slate-200">
                    {profile.domain}
                  </span>
                </span>
                <span>
                  Reg No:{' '}
                  <span className="font-mono text-slate-200">
                    {profile.registrationNumber}
                  </span>
                </span>
              </p>
            </div>
          </div>

          <div className="flex flex-col items-start gap-3 sm:flex-row sm:items-center lg:flex-col lg:items-end">
            <div className="flex flex-wrap items-center gap-2">
              {isApproved ? (
                <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/45 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold tracking-wide text-emerald-300">
                  <BadgeCheck className="h-4 w-4 text-emerald-400" />
                  <span>APPROVED TRUSTED ISSUER</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-2 rounded-full border border-yellow-500/45 bg-yellow-500/15 px-3.5 py-1.5 text-xs font-semibold tracking-wide text-yellow-200">
                  <Clock className="h-4 w-4 text-yellow-400" />
                  <span>PENDING SUPER_ADMIN APPROVAL</span>
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleToggleApprovalSimulation}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800 cursor-pointer"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
                <span>
                  {isApproved
                    ? 'Simulate Pending Approval'
                    : 'Approve as Super Admin'}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setOrgModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-400 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Register New Organization</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Main Two-Column Grid: Public Key Registration + Official Issuance Form */}
      <div className="mt-8 grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* 2. Cryptographic Public-Key Registration Panel */}
        <section className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6 xl:col-span-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <KeyRound className="h-5 w-5 text-indigo-400" />
                <h2 className="text-lg font-bold text-white">
                  Cryptographic Public-Key Registry
                </h2>
              </div>
              <StatusBadge status="SIGNATURE_VERIFIED" />
            </div>

            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Generate or rotate the institutional verification public key
              anchored to CERTISHIELD&apos;s trust registry.
            </p>

            {/* Key Algorithm Selector + Action */}
            <div className="mt-4 flex flex-col gap-3 sm:flex-row">
              <select
                aria-label="Key signing algorithm"
                value={selectedAlgorithm}
                onChange={(e) =>
                  setSelectedAlgorithm(e.target.value as KeyAlgorithm)
                }
                className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs font-medium text-slate-100 focus:border-indigo-400 focus:outline-none sm:w-44"
              >
                <option value="Ed25519">Ed25519 (Recommended)</option>
                <option value="RSA-2048">RSA-2048 (PSS)</option>
              </select>

              <button
                type="button"
                onClick={handleRotateKey}
                disabled={rotatingKey}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-indigo-500/20 border border-indigo-500/45 px-4 py-2.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/30 disabled:opacity-60 cursor-pointer"
              >
                {rotatingKey ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RefreshCw className="h-4 w-4" />
                )}
                <span>Generate / Register {selectedAlgorithm} Key</span>
              </button>
            </div>

            {/* Active Key Fingerprint */}
            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/90 p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-400">
                  Active Public Key Fingerprint ({profile.keyAlgorithm})
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyText('key-fp', profile.keyFingerprint)
                  }
                  className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                >
                  {copiedKey === 'key-fp' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedKey === 'key-fp' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <p className="mt-1.5 break-all font-mono text-xs text-indigo-300">
                {profile.keyFingerprint}
              </p>
              <p className="mt-1 font-mono text-[10px] text-slate-300">
                Registered:{' '}
                {new Date(profile.keyRegisteredAt).toLocaleString()}
              </p>
            </div>

            {/* Public Key PEM */}
            <div className="mt-3 rounded-xl border border-slate-800 bg-slate-950/90 p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-400">
                  Public Key PEM (Shared for Verification)
                </span>
                <button
                  type="button"
                  onClick={() => handleCopyText('key-pem', profile.publicKeyPem)}
                  className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                >
                  {copiedKey === 'key-pem' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedKey === 'key-pem' ? 'Copied' : 'Copy PEM'}</span>
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto font-mono text-[11px] leading-relaxed text-emerald-300">
                {profile.publicKeyPem}
              </pre>
            </div>
          </div>

          {/* Private Key HSM Notice */}
          <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3.5 text-xs text-cyan-200">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
            <span>
              <strong>Zero-Exposure Key Custody:</strong> Private signing keys
              are isolated and protected inside server-side HSM/vault storage and
              are never transmitted or exposed to the browser client.
            </span>
          </div>
        </section>

        {/* 3. Official Certificate Issuance & Digital Signing Form */}
        <section className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6 xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <FileCheck2 className="h-5 w-5 text-emerald-400" />
              <h2 className="text-lg font-bold text-white">
                Official Certificate Issuance &amp; Digital Signing
              </h2>
            </div>
            <StatusBadge status="ISSUER_VERIFIED" />
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Computes the real browser SHA-256 hash of the PDF, attaches a{' '}
            <span className="font-mono text-indigo-300">
              {profile.keyAlgorithm}
            </span>{' '}
            VALID signature, and writes an immutable block to the shared ledger.
          </p>

          <form onSubmit={handleIssueSubmit} className="mt-5 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="issuer-student-name"
                  className="block text-xs font-medium text-slate-300"
                >
                  Student Full Name *
                </label>
                <input
                  id="issuer-student-name"
                  type="text"
                  required
                  value={studentName}
                  onChange={(e) => setStudentName(e.target.value)}
                  placeholder="e.g., Sharayu Deshmukh"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="issuer-student-usn"
                  className="block text-xs font-medium text-slate-300"
                >
                  USN / Student ID *
                </label>
                <input
                  id="issuer-student-usn"
                  type="text"
                  required
                  value={studentUsn}
                  onChange={(e) => setStudentUsn(e.target.value)}
                  placeholder="e.g., 4CB23CS042"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <label
                  htmlFor="issuer-cert-title"
                  className="block text-xs font-medium text-slate-300"
                >
                  Credential Title *
                </label>
                <input
                  id="issuer-cert-title"
                  type="text"
                  required
                  value={credentialTitle}
                  onChange={(e) => setCredentialTitle(e.target.value)}
                  placeholder="e.g., B.E. Computer Science & Engineering"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="issuer-doc-type"
                  className="block text-xs font-medium text-slate-300"
                >
                  Document Type *
                </label>
                <select
                  id="issuer-doc-type"
                  value={documentType}
                  onChange={(e) =>
                    setDocumentType(e.target.value as DocumentType)
                  }
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
                >
                  {ISSUABLE_DOC_TYPES.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="issuer-cgpa"
                  className="block text-xs font-medium text-slate-300"
                >
                  CGPA / Grade
                </label>
                <input
                  id="issuer-cgpa"
                  type="text"
                  value={cgpaOrGrade}
                  onChange={(e) => setCgpaOrGrade(e.target.value)}
                  placeholder="e.g., 9.25 CGPA (First Class Distinction)"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Official Certificate PDF *
                </label>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pdf,application/pdf"
                  onChange={(e) => setPdfFile(e.target.files?.[0] || null)}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="mt-1.5 flex w-full items-center justify-between gap-2 rounded-xl border border-dashed border-slate-600 bg-slate-950 px-3.5 py-2.5 text-xs text-slate-200 hover:border-cyan-400 cursor-pointer"
                >
                  <span className="truncate font-mono">
                    {pdfFile ? pdfFile.name : 'Choose official PDF document…'}
                  </span>
                  <FileUp className="h-4 w-4 shrink-0 text-cyan-400" />
                </button>
              </div>
            </div>

            {issueError && (
              <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
                <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                <span>{issueError}</span>
              </div>
            )}

            {newlyIssued && (
              <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-xs text-emerald-200">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
                    <ShieldCheck className="h-4 w-4" />
                    Issued &amp; Signed at Block #{newlyIssued.blockIndex}
                  </span>
                  <span className="font-mono text-cyan-300">
                    Token: {newlyIssued.shareToken}
                  </span>
                </div>
                <p className="mt-1.5 break-all font-mono text-[11px] text-slate-200">
                  SHA-256: {newlyIssued.sha256Hash}
                </p>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="text-[11px] text-slate-400">
                Synced automatically with Student Wallet &amp; Recruiter Portal
              </span>
              <button
                type="submit"
                disabled={issuing}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-950/30 hover:bg-emerald-400 disabled:opacity-60 cursor-pointer"
              >
                {issuing ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Fingerprint className="h-4 w-4" />
                )}
                <span>Sign &amp; Issue to Ledger</span>
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* 4. Issued Certificates Ledger & Revocation Table */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-lg font-bold text-white">
                Issued Certificates Ledger &amp; Revocation Registry
              </h2>
              <p className="text-xs text-slate-400">
                All institution-signed credentials anchored to the ledger.
                Revoking a credential immediately updates Recruiter &amp; Student
                portals.
              </p>
            </div>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {issuedCerts.length} signed record(s)
          </span>
        </div>

        <div className="mt-5 overflow-x-auto rounded-xl border border-slate-800">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="bg-slate-950/90 font-mono text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Student / USN</th>
                <th className="px-4 py-3">Credential Title</th>
                <th className="px-4 py-3">SHA-256 Fingerprint</th>
                <th className="px-4 py-3">Signature</th>
                <th className="px-4 py-3">Block #</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-950/40 text-slate-200">
              {issuedCerts.map((cert) => {
                const isRevoked = cert.revocationStatus === 'REVOKED';
                const sigLabel = cert.signatureAlgorithm.includes('RSA')
                  ? 'SIGNED - RSA-2048'
                  : 'SIGNED - Ed25519';

                return (
                  <tr key={cert.id} className="hover:bg-slate-900/60">
                    <td className="whitespace-nowrap px-4 py-3.5">
                      <div className="font-semibold text-white">
                        {cert.studentName || 'Sharayu Deshmukh'}
                      </div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {cert.studentUsn || cert.credentialCode || cert.id}
                      </div>
                    </td>

                    <td className="min-w-[200px] px-4 py-3.5">
                      <div className="font-medium text-slate-100">
                        {cert.title}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span>{cert.documentType}</span>
                        {cert.cgpaOrGrade && (
                          <span className="font-mono text-cyan-300">
                            • {cert.cgpaOrGrade}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="px-4 py-3.5">
                      <div className="flex items-center gap-1.5">
                        <span
                          title={cert.sha256Hash}
                          className="font-mono text-[11px] text-emerald-300"
                        >
                          {cert.sha256Hash.slice(0, 14)}…
                          {cert.sha256Hash.slice(-6)}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopyText(`tbl-${cert.id}`, cert.sha256Hash)
                          }
                          className="text-slate-400 hover:text-cyan-300 cursor-pointer"
                          title="Copy full SHA-256 hash"
                        >
                          {copiedKey === `tbl-${cert.id}` ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 font-mono text-[11px] font-medium text-indigo-200">
                        <KeyRound className="h-3 w-3 text-indigo-400" />
                        {sigLabel}
                      </span>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5 font-mono text-xs text-cyan-300">
                      #{cert.blockIndex}
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5">
                      {isRevoked ? (
                        <StatusBadge status="REVOKED_CREDENTIAL" showDot />
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-emerald-300">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                          ACTIVE
                        </span>
                      )}
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5 text-right">
                      {isRevoked ? (
                        <span className="font-mono text-[11px] text-rose-300">
                          Revoked
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setRevokeTarget(cert);
                            setRevokeReason('');
                          }}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 cursor-pointer"
                        >
                          <ShieldOff className="h-3.5 w-3.5" />
                          <span>Revoke Credential</span>
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 5. Verification Activity & Security Audit Feed */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Activity className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-bold text-white">
              Verification Activity &amp; Security Audit Feed
            </h2>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {auditFeed.length} event(s)
          </span>
        </div>

        <div className="mt-4 overflow-x-auto rounded-xl border border-slate-800">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="bg-slate-950/90 font-mono text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Target Certificate</th>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-950/40 text-slate-200">
              {auditFeed.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-900/60">
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-white">
                    {entry.actor}
                  </td>
                  <td className="min-w-[220px] px-4 py-3">{entry.action}</td>
                  <td className="min-w-[180px] px-4 py-3 font-mono text-[11px] text-cyan-300">
                    {entry.targetCertificate}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400">
                    {new Date(entry.timestamp).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                        entry.outcome === 'SUCCESS'
                          ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                          : entry.outcome === 'WARNING'
                            ? 'border-orange-500/40 bg-orange-500/15 text-orange-300'
                            : entry.outcome === 'ALERT'
                              ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                              : 'border-slate-600/40 bg-slate-800 text-slate-300'
                      }`}
                    >
                      {entry.outcome}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Register New Issuing Organization Modal */}
      {orgModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Register Issuing Organization"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setOrgModalOpen(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#0B1221] p-5 shadow-2xl sm:p-6"
          >
            <div className="flex items-start justify-between border-b border-slate-800 pb-4">
              <div>
                <p className="font-mono text-xs uppercase tracking-wider text-indigo-300">
                  Institutional Onboarding
                </p>
                <h3 className="mt-1 text-lg font-bold text-white">
                  Register Issuing Organization
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setOrgModalOpen(false)}
                className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleRegisterOrg} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="org-name-input"
                  className="block text-xs font-medium text-slate-300"
                >
                  University / Organization Name *
                </label>
                <input
                  id="org-name-input"
                  type="text"
                  required
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="e.g., Canara Engineering College"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 focus:border-indigo-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="org-domain-input"
                  className="block text-xs font-medium text-slate-300"
                >
                  Official Academic Domain *
                </label>
                <input
                  id="org-domain-input"
                  type="text"
                  required
                  value={orgDomain}
                  onChange={(e) => setOrgDomain(e.target.value)}
                  placeholder="e.g., canaraengineering.in"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 focus:border-indigo-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="org-reg-input"
                  className="block text-xs font-medium text-slate-300"
                >
                  Accreditation / AISHE / University Code *
                </label>
                <input
                  id="org-reg-input"
                  type="text"
                  required
                  value={orgRegNo}
                  onChange={(e) => setOrgRegNo(e.target.value)}
                  placeholder="e.g., VTU-AFF-4CB-2001"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 focus:border-indigo-400 focus:outline-none"
                />
              </div>

              <p className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 p-3 text-xs text-yellow-200">
                Newly registered organizations enter as{' '}
                <strong className="font-mono">
                  PENDING_SUPER_ADMIN_APPROVAL
                </strong>{' '}
                until approved by CERTISHIELD governance.
              </p>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setOrgModalOpen(false)}
                  className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={registeringOrg}
                  className="inline-flex items-center gap-2 rounded-xl bg-indigo-500 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-60 cursor-pointer"
                >
                  {registeringOrg && (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  )}
                  <span>Submit Registration</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Revoke Credential Confirmation Modal */}
      {revokeTarget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Confirm Credential Revocation"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setRevokeTarget(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-lg rounded-2xl border border-rose-500/40 bg-[#0B1221] p-5 shadow-2xl sm:p-6"
          >
            <div className="flex items-start justify-between border-b border-slate-800 pb-4">
              <div className="flex items-center gap-2.5">
                <AlertTriangle className="h-5 w-5 text-rose-400" />
                <div>
                  <p className="font-mono text-xs uppercase tracking-wider text-rose-300">
                    Irreversible Ledger Action
                  </p>
                  <h3 className="text-lg font-bold text-white">
                    Revoke Issued Credential
                  </h3>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmRevoke} className="mt-4 space-y-4">
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
                <div className="font-semibold text-white">
                  {revokeTarget.title}
                </div>
                <div className="mt-1 text-slate-400">
                  Student: {revokeTarget.studentName || 'Sharayu Deshmukh'} (
                  <span className="font-mono">
                    {revokeTarget.studentUsn || revokeTarget.id}
                  </span>
                  )
                </div>
                <div className="mt-1 break-all font-mono text-[11px] text-slate-300">
                  SHA-256: {revokeTarget.sha256Hash}
                </div>
              </div>

              <div>
                <label
                  htmlFor="revoke-reason-input"
                  className="block text-xs font-medium text-slate-300"
                >
                  Revocation Reason *
                </label>
                <input
                  id="revoke-reason-input"
                  type="text"
                  required
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(e.target.value)}
                  placeholder="Enter official reason recorded in audit log…"
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 focus:border-rose-400 focus:outline-none"
                />
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {REVOCATION_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setRevokeReason(preset)}
                      className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-rose-500/40 hover:text-rose-200 cursor-pointer"
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setRevokeTarget(null)}
                  className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={revoking}
                  className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-60 cursor-pointer"
                >
                  {revoking ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldOff className="h-3.5 w-3.5" />
                  )}
                  <span>Confirm Revocation</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
