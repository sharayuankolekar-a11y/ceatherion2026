import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  Check,
  Copy,
  FileCheck2,
  FileUp,
  Fingerprint,
  KeyRound,
  Layers,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import {
  getIssuerIssuedCertificates,
  issueOfficialCertificate,
  probeBackendHealth,
  revokeCertificate,
} from '../../services/api';
import type { CertificateRecord } from '../../types/certishield';

const ISSUER_ORGANIZATIONS = [
  'Canara Engineering College',
  'Visvesvaraya Technological University (VTU)',
  'Coursera',
  'Google Cloud',
  'NPTEL / IIT',
  'Infosys Springboard',
  'Other Organization',
] as const;

const REVOCATION_PRESETS = [
  'Superseded by corrected official transcript',
  'Administrative / Registrar hold',
  'Academic integrity violation confirmed',
];

export const IssuerDashboard: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [issuedCerts, setIssuedCerts] = useState<CertificateRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Issuance form state
  const [studentName, setStudentName] = useState('');
  const [studentUsn, setStudentUsn] = useState('');
  const [credentialTitle, setCredentialTitle] = useState('');
  const [selectedOrg, setSelectedOrg] = useState<string>(
    ISSUER_ORGANIZATIONS[0]
  );
  const [customOrgName, setCustomOrgName] = useState('');
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [newlyIssued, setNewlyIssued] = useState<CertificateRecord | null>(
    null
  );

  // Revocation modal state
  const [revokeTarget, setRevokeTarget] = useState<CertificateRecord | null>(
    null
  );
  const [revokeReason, setRevokeReason] = useState('');
  const [revoking, setRevoking] = useState(false);

  const refreshIssued = async () => {
    const certs = await getIssuerIssuedCertificates();
    setIssuedCerts(certs);
  };

  useEffect(() => {
    let active = true;
    Promise.all([probeBackendHealth(), getIssuerIssuedCertificates()])
      .then(([, certs]) => {
        if (active) setIssuedCerts(certs);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(id);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Ignore clipboard failure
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
        'Please complete Student Name, USN, Credential Title, and select a PDF file.'
      );
      return;
    }

    const resolvedOrg =
      selectedOrg === 'Other Organization'
        ? customOrgName.trim() || 'Registered Issuing Organization'
        : selectedOrg;

    setIssuing(true);
    try {
      const created = await issueOfficialCertificate({
        studentName,
        studentUsn,
        title: credentialTitle,
        documentType: 'Degree',
        cgpaOrGrade: '',
        issuerName: resolvedOrg,
        file: pdfFile,
      });
      setNewlyIssued(created);
      setStudentName('');
      setStudentUsn('');
      setCredentialTitle('');
      setCustomOrgName('');
      setPdfFile(null);
      await refreshIssued();
    } catch (err) {
      setIssueError(
        err instanceof Error
          ? err.message
          : 'Failed to sign and issue certificate.'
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
      await refreshIssued();
      setRevokeTarget(null);
      setRevokeReason('');
    } finally {
      setRevoking(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col gap-2 border-b border-gray-800 pb-6 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-gray-700 bg-gray-900 text-blue-400">
            <Building2 className="h-5 w-5" />
          </div>
          <div>
            <p className="font-mono text-xs uppercase tracking-widest text-gray-400">
              University / Issuer Portal
            </p>
            <h1 className="text-2xl font-bold text-white sm:text-3xl">
              Issue, Sign &amp; Manage Credentials
            </h1>
          </div>
        </div>
        <StatusBadge status="ISSUER_VERIFIED" size="md" showDot />
      </div>

      {/* Section 1: Issue & Sign Official Certificate */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <FileCheck2 className="h-5 w-5 text-blue-400" />
            <h2 className="text-lg font-bold text-white">
              Issue &amp; Sign Official Certificate
            </h2>
          </div>
          <span className="font-mono text-xs text-gray-300">
            Ed25519 + SHA-256
          </span>
        </div>

        <form onSubmit={handleIssueSubmit} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="issuer-student-name"
                className="block text-xs font-medium text-gray-300"
              >
                Student Name *
              </label>
              <input
                id="issuer-student-name"
                type="text"
                required
                value={studentName}
                onChange={(e) => setStudentName(e.target.value)}
                placeholder="e.g., Sharayu Deshmukh"
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 text-sm text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="issuer-student-usn"
                className="block text-xs font-medium text-gray-300"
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
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 font-mono text-sm text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="issuer-cert-title"
                className="block text-xs font-medium text-gray-300"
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
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 text-sm text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="issuer-org-select"
                className="block text-xs font-medium text-gray-300"
              >
                Organization *
              </label>
              <select
                id="issuer-org-select"
                value={selectedOrg}
                onChange={(e) => setSelectedOrg(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3 py-2.5 text-sm text-gray-100 focus:border-blue-500 focus:outline-none"
              >
                {ISSUER_ORGANIZATIONS.map((org) => (
                  <option key={org} value={org}>
                    {org}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {selectedOrg === 'Other Organization' && (
            <div>
              <label
                htmlFor="issuer-custom-org"
                className="block text-xs font-medium text-gray-300"
              >
                Custom Organization Name *
              </label>
              <input
                id="issuer-custom-org"
                type="text"
                required
                value={customOrgName}
                onChange={(e) => setCustomOrgName(e.target.value)}
                placeholder="Enter issuing university or organization name"
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 text-sm text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-gray-300">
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
              className="mt-1.5 flex w-full items-center justify-between gap-2 rounded-lg border border-dashed border-gray-700 bg-gray-950 px-4 py-3 text-xs text-gray-200 hover:border-gray-600 cursor-pointer"
            >
              <span className="truncate font-mono">
                {pdfFile ? pdfFile.name : 'Choose PDF certificate to sign…'}
              </span>
              <FileUp className="h-4 w-4 shrink-0 text-blue-400" />
            </button>
          </div>

          {issueError && (
            <div className="flex items-center gap-2 rounded-lg border border-red-800 bg-red-950 px-4 py-2.5 text-xs text-red-200">
              <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
              <span>{issueError}</span>
            </div>
          )}

          {newlyIssued && (
            <div className="rounded-lg border border-emerald-800 bg-emerald-950 p-4 text-xs text-emerald-200">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  Signed &amp; Issued (Block #{newlyIssued.blockIndex})
                </span>
                <span className="font-mono text-gray-200">
                  Token: {newlyIssued.shareToken}
                </span>
              </div>
              <p className="mt-1.5 break-all font-mono text-[11px] text-emerald-200">
                SHA-256: {newlyIssued.sha256Hash}
              </p>
            </div>
          )}

          <div className="flex justify-end pt-1">
            <button
              type="submit"
              disabled={issuing}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60 cursor-pointer"
            >
              {issuing ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Fingerprint className="h-4 w-4" />
              )}
              <span>Sign &amp; Issue</span>
            </button>
          </div>
        </form>
      </section>

      {/* Section 2: Issued Certificates Table */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-blue-400" />
            <h2 className="text-lg font-bold text-white">
              Issued Certificates
            </h2>
          </div>
          <span className="font-mono text-xs text-gray-300">
            {issuedCerts.length} record(s)
          </span>
        </div>

        {loading ? (
          <div className="mt-6 flex items-center justify-center gap-2 py-10 text-sm text-gray-300">
            <Loader2 className="h-5 w-5 animate-spin text-blue-400" />
            <span>Loading issued certificates…</span>
          </div>
        ) : issuedCerts.length === 0 ? (
          <div className="mt-5 rounded-lg border border-gray-800 bg-gray-950 py-10 text-center text-sm text-gray-400">
            No certificates issued yet. Use the form above to sign and issue your
            first official certificate.
          </div>
        ) : (
          <div className="mt-5 overflow-x-auto rounded-lg border border-gray-800">
            <table className="min-w-full divide-y divide-gray-800 text-left text-xs">
              <thead className="bg-gray-950 font-mono text-[11px] uppercase text-gray-300">
                <tr>
                  <th className="px-4 py-3">Student / USN</th>
                  <th className="px-4 py-3">Title &amp; Organization</th>
                  <th className="px-4 py-3">SHA-256</th>
                  <th className="px-4 py-3">Signature</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800 bg-gray-900 text-gray-200">
                {issuedCerts.map((cert) => {
                  const isRevoked = cert.revocationStatus === 'REVOKED';
                  return (
                    <tr key={cert.id} className="hover:bg-gray-800/60">
                      <td className="whitespace-nowrap px-4 py-3.5">
                        <div className="font-semibold text-white">
                          {cert.studentName || 'Student'}
                        </div>
                        <div className="font-mono text-[11px] text-gray-400">
                          {cert.studentUsn || cert.credentialCode || cert.id}
                        </div>
                      </td>
                      <td className="min-w-[200px] px-4 py-3.5">
                        <div className="font-medium text-gray-100">
                          {cert.title}
                        </div>
                        <div className="text-[11px] text-gray-300">
                          {cert.issuerName}
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-1.5">
                          <span
                            title={cert.sha256Hash}
                            className="font-mono text-[11px] text-gray-200"
                          >
                            0x{cert.sha256Hash.slice(0, 6)}...
                            {cert.sha256Hash.slice(-4)}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopy(`iss-${cert.id}`, cert.sha256Hash)
                            }
                            className="text-gray-400 hover:text-white cursor-pointer"
                            title="Copy SHA-256 hash"
                          >
                            {copiedKey === `iss-${cert.id}` ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3.5">
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-indigo-800 bg-indigo-950 px-2.5 py-1 font-mono text-[11px] text-indigo-300">
                          <KeyRound className="h-3 w-3 text-indigo-400" />
                          Ed25519
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3.5">
                        {isRevoked ? (
                          <StatusBadge status="REVOKED_CREDENTIAL" showDot />
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-800 bg-emerald-950 px-2.5 py-1 font-mono text-[11px] font-semibold text-emerald-300">
                            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                            ACTIVE
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3.5 text-right">
                        {isRevoked ? (
                          <span className="font-mono text-[11px] text-red-300">
                            Revoked
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setRevokeTarget(cert);
                              setRevokeReason('');
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-red-800 bg-red-950 px-3 py-1.5 text-xs font-semibold text-red-300 hover:bg-red-900 cursor-pointer"
                          >
                            <ShieldOff className="h-3.5 w-3.5" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Revoke Confirmation Modal */}
      {revokeTarget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Confirm Revocation"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          onClick={() => setRevokeTarget(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-xl border border-gray-800 bg-gray-900 p-5 sm:p-6"
          >
            <div className="flex items-start justify-between border-b border-gray-800 pb-3">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-red-400" />
                <h3 className="text-base font-bold text-white">
                  Revoke Credential
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                className="rounded-lg border border-gray-800 bg-gray-950 p-1 text-gray-300 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmRevoke} className="mt-4 space-y-4">
              <div className="rounded-lg border border-gray-800 bg-gray-950 p-3 text-xs">
                <div className="font-semibold text-white">
                  {revokeTarget.title}
                </div>
                <div className="mt-1 text-gray-300">
                  {revokeTarget.studentName} ({revokeTarget.studentUsn})
                </div>
              </div>

              <div>
                <label
                  htmlFor="revoke-reason-input"
                  className="block text-xs font-medium text-gray-300"
                >
                  Revocation Reason *
                </label>
                <input
                  id="revoke-reason-input"
                  type="text"
                  required
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(e.target.value)}
                  placeholder="Enter reason for revocation…"
                  className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3 py-2 text-sm text-gray-100 focus:border-blue-500 focus:outline-none"
                />
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {REVOCATION_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setRevokeReason(preset)}
                      className="rounded-md border border-gray-800 bg-gray-950 px-2 py-1 text-[11px] text-gray-300 hover:border-gray-700 cursor-pointer"
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setRevokeTarget(null)}
                  className="rounded-lg border border-gray-700 bg-gray-800 px-4 py-2 text-xs font-medium text-gray-200 hover:bg-gray-700 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={revoking}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-500 disabled:opacity-60 cursor-pointer"
                >
                  {revoking ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldOff className="h-3.5 w-3.5" />
                  )}
                  <span>Confirm Revoke</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
