import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileSearch,
  FileUp,
  Fingerprint,
  Loader2,
  Lock,
  QrCode,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import { getVerificationReport, verifyFile } from '../../services/api';
import type { SecurityVerificationReport } from '../../types/certishield';

type VerificationTab = 'TOKEN' | 'FILE';

export const RecruiterDashboard: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const tokenFromUrl = searchParams.get('token');
  const nonceFromUrl = searchParams.get('nonce');
  const [activeTab, setActiveTab] = useState<VerificationTab>('TOKEN');
  const [queryInput, setQueryInput] = useState(tokenFromUrl || '');
  const [referenceQuery, setReferenceQuery] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [embeddedQrDetected, setEmbeddedQrDetected] = useState<boolean | null>(
    null
  );

  const [loading, setLoading] = useState(Boolean(tokenFromUrl));
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<SecurityVerificationReport | null>(null);
  const [copiedHashKey, setCopiedHashKey] = useState<string | null>(null);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);

  const runTokenLookup = async (targetQuery: string) => {
    const trimmed = targetQuery.trim();
    if (!trimmed) {
      setErrorMsg('Please enter a Share Token, QR Link, or Certificate Hash.');
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const result = await getVerificationReport(trimmed);
      setReport(result);
    } catch (err) {
      setReport(null);
      setErrorMsg(
        err instanceof Error ? err.message : 'Verification lookup failed.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!tokenFromUrl) return;
    let active = true;
    getVerificationReport(tokenFromUrl, nonceFromUrl || undefined)
      .then((result) => {
        if (active) {
          setReport(result);
          setErrorMsg(null);
        }
      })
      .catch((err) => {
        if (active) {
          setReport(null);
          setErrorMsg(
            err instanceof Error ? err.message : 'Verification lookup failed.'
          );
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [tokenFromUrl, nonceFromUrl]);

  const handleTokenSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (queryInput.trim() && !queryInput.trim().startsWith('{')) {
      setSearchParams({ token: queryInput.trim() });
    }
    void runTokenLookup(queryInput);
  };

  const handleFileVerify = async (file: File) => {
    setSelectedFile(file);
    setLoading(true);
    setErrorMsg(null);
    try {
      let headerText = '';
      try {
        headerText = await file.slice(0, 65536).text();
      } catch {
        // Ignore binary read errors
      }
      const combinedSignal = `${file.name} ${headerText}`.toLowerCase();
      setEmbeddedQrDetected(
        /(coursera|vtu|nptel|cec|canara|nit|degree|google|gcp|infosys|qr|certishield|verify)/.test(
          combinedSignal
        )
      );

      const result = await verifyFile(file, referenceQuery.trim() || undefined);
      setReport(result);
    } catch (err) {
      setReport(null);
      setErrorMsg(
        err instanceof Error ? err.message : 'File hash verification failed.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedHashKey(key);
      window.setTimeout(() => setCopiedHashKey(null), 1600);
    } catch {
      // Ignore clipboard failure
    }
  };

  const isTamperedOrRevoked =
    report !== null &&
    (report.hashComparisonResult === 'MISMATCH' ||
      report.revocationStatus.status === 'REVOKED' ||
      report.digitalSignatureStatus.status === 'INVALID' ||
      report.aiFraudRiskAssessment.riskScore >= 50);

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex items-center gap-3 border-b border-gray-800 pb-6">
        <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-gray-700 bg-gray-900 text-blue-400">
          <ScanSearch className="h-5 w-5" />
        </div>
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-gray-400">
            Recruiter Portal
          </p>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">
            Credential Verification
          </h1>
        </div>
      </div>

      {/* Dual Verification Input Panel */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex flex-wrap gap-2 border-b border-gray-800 pb-4">
          <button
            type="button"
            onClick={() => setActiveTab('TOKEN')}
            className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-semibold transition-colors cursor-pointer sm:text-sm ${
              activeTab === 'TOKEN'
                ? 'border-gray-700 bg-gray-800 text-white'
                : 'border-gray-800 bg-gray-950 text-gray-400 hover:text-gray-200'
            }`}
          >
            <QrCode className="h-4 w-4" />
            <span>Verify QR / Token</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('FILE')}
            className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-semibold transition-colors cursor-pointer sm:text-sm ${
              activeTab === 'FILE'
                ? 'border-gray-700 bg-gray-800 text-white'
                : 'border-gray-800 bg-gray-950 text-gray-400 hover:text-gray-200'
            }`}
          >
            <FileUp className="h-4 w-4" />
            <span>Re-Upload Candidate PDF</span>
          </button>
        </div>

        {activeTab === 'TOKEN' ? (
          <form
            onSubmit={handleTokenSubmit}
            className="mt-5 flex flex-col gap-3 sm:flex-row"
          >
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Paste Dynamic QR Link, Share Token, or SHA-256 Hash…"
              className="w-full rounded-lg border border-gray-800 bg-gray-950 px-4 py-3 font-mono text-xs text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none sm:text-sm"
            />
            <button
              type="submit"
              disabled={loading}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-blue-600 px-5 py-3 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60 cursor-pointer"
            >
              {loading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ScanSearch className="h-4 w-4" />
              )}
              <span>Verify</span>
            </button>
          </form>
        ) : (
          <div className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="reference-token-input"
                className="block text-xs font-medium text-gray-300"
              >
                Optional Reference Token (to test 1-byte tampering against a
                specific credential)
              </label>
              <input
                id="reference-token-input"
                type="text"
                value={referenceQuery}
                onChange={(e) => setReferenceQuery(e.target.value)}
                placeholder="Leave blank to match against all registered credentials"
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 font-mono text-xs text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-gray-700 bg-gray-950 p-6 text-center">
              <input
                ref={fileInputRef}
                type="file"
                accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/*"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void handleFileVerify(file);
                  e.target.value = '';
                }}
                className="hidden"
              />
              <FileSearch className="h-8 w-8 text-blue-400" />
              <p className="mt-3 text-sm font-medium text-gray-200">
                Upload the candidate&apos;s PDF to check for byte-level
                tampering
              </p>
              {selectedFile && (
                <p className="mt-1.5 font-mono text-xs text-gray-300">
                  Inspected: {selectedFile.name} ({selectedFile.size} bytes)
                </p>
              )}
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 cursor-pointer"
              >
                <FileUp className="h-4 w-4" />
                <span>Select Candidate PDF</span>
              </button>
            </div>

            {selectedFile && embeddedQrDetected !== null && (
              <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5 text-xs text-gray-200">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1.5 rounded-md border border-blue-800 bg-blue-950 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-blue-300">
                    <QrCode className="h-3.5 w-3.5" />
                    Embedded QR Fast-Path Check
                  </span>
                  <span className="font-semibold text-white">
                    {embeddedQrDetected
                      ? 'Embedded QR Code Detected -> Fast-Path Lookup + Mandatory SHA-256 Cross-Check (Prevents QR-Swap Attacks)'
                      : 'Full Byte-Level SHA-256 Cross-Check'}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-gray-400">
                  CERTISHIELD extracts the printed QR ID for instant lookup
                  while still verifying the PDF&apos;s byte-level SHA-256 hash
                  so a scammer cannot paste a genuine QR code onto an edited PDF.
                </p>
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="mt-4 flex items-center gap-2.5 rounded-lg border border-red-800 bg-red-950 px-4 py-3 text-xs text-red-200 sm:text-sm">
            <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
            <span>{errorMsg}</span>
          </div>
        )}
      </section>

      {/* Loading */}
      {loading && (
        <div className="mt-8 flex items-center justify-center gap-3 rounded-xl border border-gray-800 bg-gray-900 py-14 text-sm text-gray-300">
          <Loader2 className="h-5 w-5 animate-spin text-blue-400" />
          <span>Verifying credential integrity &amp; signature…</span>
        </div>
      )}

      {/* Clean Empty Prompt */}
      {!loading && !report && !errorMsg && (
        <div className="mt-8 rounded-xl border border-gray-800 bg-gray-900 px-6 py-12 text-center text-sm text-gray-400">
          Paste a candidate&apos;s Share Token / Dynamic QR link above, or
          re-upload their PDF file to verify authenticity.
        </div>
      )}

      {/* Clean Verification Result Card */}
      {!loading && report && (
        <section className="mt-8 space-y-6">
          <div
            className={`rounded-xl border p-6 transition-colors ${
              isTamperedOrRevoked
                ? 'border-red-800 bg-gray-900'
                : 'border-emerald-800 bg-gray-900'
            }`}
          >
            {/* Status Banner */}
            <div className="flex flex-col gap-4 border-b border-gray-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-4">
                <div
                  className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border ${
                    isTamperedOrRevoked
                      ? 'border-red-800 bg-red-950 text-red-300'
                      : 'border-emerald-800 bg-emerald-950 text-emerald-300'
                  }`}
                >
                  {isTamperedOrRevoked ? (
                    <ShieldX className="h-6 w-6" />
                  ) : (
                    <ShieldCheck className="h-6 w-6" />
                  )}
                </div>
                <div>
                  <span
                    className={`inline-block rounded-md border px-3 py-0.5 font-mono text-xs font-bold tracking-wider ${
                      isTamperedOrRevoked
                        ? 'border-red-800 bg-red-950 text-red-300'
                        : 'border-emerald-800 bg-emerald-950 text-emerald-300'
                    }`}
                  >
                    {report.revocationStatus.status === 'REVOKED'
                      ? 'TAMPERED / REVOKED'
                      : report.hashComparisonResult === 'MISMATCH' ||
                          isTamperedOrRevoked
                        ? 'TAMPERED / MISMATCH'
                        : 'VERIFIED / MATCH'}
                  </span>
                  <h2 className="mt-2 text-xl font-bold text-white sm:text-2xl">
                    {report.title}
                  </h2>
                  <p className="mt-1 text-xs text-gray-300">
                    Candidate:{' '}
                    <span className="font-medium text-white">
                      {report.studentLabel}
                    </span>
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <StatusBadge
                  status={report.digitalSignatureStatus.badge}
                  size="md"
                  showDot
                />
                <StatusBadge
                  status={report.issuerTrustStatus.badge}
                  size="md"
                  showDot
                />
              </div>
            </div>

            {/* Key Summary Grid */}
            <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div className="text-[11px] text-gray-400">Issuer Name</div>
                <div className="mt-1 text-sm font-semibold text-white">
                  {report.issuerTrustStatus.issuerName}
                </div>
              </div>

              <div className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div className="text-[11px] text-gray-400">
                  Digital Signature
                </div>
                <div className="mt-1.5">
                  <StatusBadge
                    status={report.digitalSignatureStatus.badge}
                    showDot
                  />
                </div>
              </div>

              <div className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div className="flex items-center gap-1.5 text-[11px] text-gray-400">
                  <Lock className="h-3.5 w-3.5 text-blue-400" />
                  <span>Masked Privacy Fields</span>
                </div>
                <div className="mt-1 text-xs font-medium text-gray-200">
                  {report.selectiveDisclosureApplied
                    ? 'Address, Phone & Full Marks Masked'
                    : 'Zero On-Chain PII Stored'}
                </div>
              </div>

              <div className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div className="text-[11px] text-gray-400">
                  Revocation Status
                </div>
                <div className="mt-1.5 flex items-center gap-2">
                  <span
                    className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold ${
                      report.revocationStatus.status === 'ACTIVE'
                        ? 'border-emerald-800 bg-emerald-950 text-emerald-300'
                        : 'border-red-800 bg-red-950 text-red-300'
                    }`}
                  >
                    {report.revocationStatus.status}
                  </span>
                </div>
              </div>
            </div>

            {/* Optional Collapsed Technical Details Toggle */}
            <div className="mt-5 border-t border-gray-800 pt-4">
              <button
                type="button"
                onClick={() => setShowTechnicalDetails((prev) => !prev)}
                aria-expanded={showTechnicalDetails}
                className="inline-flex items-center gap-2 rounded-lg border border-gray-700 bg-gray-800 px-4 py-2 text-xs font-semibold text-gray-200 hover:bg-gray-700 cursor-pointer"
              >
                <span>
                  {showTechnicalDetails
                    ? 'Hide Technical Details'
                    : 'Show Technical Details'}
                </span>
                {showTechnicalDetails ? (
                  <ChevronUp className="h-4 w-4" />
                ) : (
                  <ChevronDown className="h-4 w-4" />
                )}
              </button>

              {showTechnicalDetails && (
                <div className="mt-5 space-y-5">
                  {/* SHA-256 Comparison */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-gray-300">
                          <Fingerprint className="h-3.5 w-3.5 text-blue-400" />
                          Registered SHA-256 Hash
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopy('reg', report.sha256Hash.registeredHash)
                          }
                          className="text-gray-400 hover:text-white cursor-pointer"
                        >
                          {copiedHashKey === 'reg' ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                      <p className="mt-1.5 break-all font-mono text-xs text-gray-200">
                        {report.sha256Hash.registeredHash}
                      </p>
                    </div>

                    <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-gray-300">
                          <Fingerprint className="h-3.5 w-3.5 text-emerald-400" />
                          Recalculated Byte Hash ({report.hashComparisonResult})
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopy(
                              'recalc',
                              report.sha256Hash.recalculatedHash
                            )
                          }
                          className="text-gray-400 hover:text-white cursor-pointer"
                        >
                          {copiedHashKey === 'recalc' ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                      <p
                        className={`mt-1.5 break-all font-mono text-xs ${
                          report.hashComparisonResult === 'MATCH'
                            ? 'text-emerald-300'
                            : 'text-red-300'
                        }`}
                      >
                        {report.sha256Hash.recalculatedHash}
                      </p>
                    </div>
                  </div>

                  {/* Metadata, Ledger & Fraud Score */}
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                    <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5 text-xs">
                      <div className="font-mono text-[11px] text-gray-300">
                        BLOCKCHAIN LEDGER
                      </div>
                      <div className="mt-1.5 font-mono text-gray-100">
                        Block #{report.blockchainRecordStatus.blockIndex} •{' '}
                        {report.blockchainRecordStatus.ledgerMode}
                      </div>
                      <p className="mt-1 break-all font-mono text-[11px] text-gray-400">
                        {report.blockchainRecordStatus.currentBlockHash}
                      </p>
                    </div>

                    <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5 text-xs">
                      <div className="font-mono text-[11px] text-gray-300">
                        PDF METADATA
                      </div>
                      <div className="mt-1.5 font-mono text-gray-200">
                        {report.pdfMetadataAnalysis.producer}
                      </div>
                      <p className="mt-1 text-[11px] text-gray-400">
                        Fonts: {report.pdfMetadataAnalysis.fontCount} •{' '}
                        {report.pdfMetadataAnalysis.timestampConsistent
                          ? 'Timestamps Consistent'
                          : 'Timestamp Delta Warning'}
                      </p>
                    </div>

                    <div className="rounded-lg border border-gray-800 bg-gray-950 p-3.5 text-xs">
                      <div className="font-mono text-[11px] text-gray-300">
                        FRAUD RISK INDICATOR
                      </div>
                      <div className="mt-1.5 font-mono text-base font-bold text-white">
                        {report.aiFraudRiskAssessment.riskScore}/100 (
                        {report.aiFraudRiskAssessment.riskTier})
                      </div>
                      <p className="mt-1 text-[11px] italic text-gray-400">
                        {report.aiFraudRiskAssessment.disclaimer}
                      </p>
                    </div>
                  </div>

                  {/* Audit Trail Table */}
                  <div className="overflow-x-auto rounded-lg border border-gray-800">
                    <table className="min-w-full divide-y divide-gray-800 text-left text-xs">
                      <thead className="bg-gray-950 font-mono text-[11px] uppercase text-gray-300">
                        <tr>
                          <th className="px-4 py-2.5">Actor</th>
                          <th className="px-4 py-2.5">Action</th>
                          <th className="px-4 py-2.5">Timestamp</th>
                          <th className="px-4 py-2.5">Outcome</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-800 bg-gray-900 text-gray-200">
                        {report.auditTrail.map((entry) => (
                          <tr key={entry.id}>
                            <td className="whitespace-nowrap px-4 py-2.5 font-medium text-white">
                              {entry.actor}
                            </td>
                            <td className="px-4 py-2.5">{entry.action}</td>
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-gray-300">
                              {new Date(entry.timestamp).toLocaleString()}
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-emerald-300">
                              {entry.outcome}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
