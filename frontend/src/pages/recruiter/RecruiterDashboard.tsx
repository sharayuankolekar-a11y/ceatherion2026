import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  BadgeCheck,
  Check,
  Copy,
  FileSearch,
  FileUp,
  Fingerprint,
  KeyRound,
  Layers,
  Loader2,
  QrCode,
  Scale,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import { getVerificationReport, verifyFile } from '../../services/api';
import type { SecurityVerificationReport } from '../../types/certishield';

type VerificationTab = 'TOKEN' | 'FILE';

const QUICK_TEST_PRESETS = [
  {
    label: 'Valid Signed Degree',
    query: 'CS-VALID-DEGREE-2026',
    tone: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20',
  },
  {
    label: 'Unsigned Coursera Cert',
    query: 'CS-UNSIGNED-COURSERA-2026',
    tone: 'border-slate-500/40 bg-slate-800/70 text-slate-200 hover:bg-slate-700/70',
  },
  {
    label: 'Tampered/Modified Marksheet',
    query: 'CS-TAMPERED-MARKSHEET-2026',
    tone: 'border-orange-500/40 bg-orange-500/10 text-orange-200 hover:bg-orange-500/20',
  },
  {
    label: 'Revoked Credential',
    query: 'CS-REVOKED-CRED-2026',
    tone: 'border-rose-500/40 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20',
  },
];

export const RecruiterDashboard: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const tokenFromUrl = searchParams.get('token');
  const nonceFromUrl = searchParams.get('nonce');
  const [activeTab, setActiveTab] = useState<VerificationTab>('TOKEN');
  const [queryInput, setQueryInput] = useState(
    tokenFromUrl || 'CS-VALID-DEGREE-2026'
  );
  const [referenceQuery, setReferenceQuery] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<SecurityVerificationReport | null>(null);
  const [copiedHashKey, setCopiedHashKey] = useState<string | null>(null);

  const runTokenLookup = async (targetQuery: string) => {
    const trimmed = targetQuery.trim();
    if (!trimmed) {
      setErrorMsg('Please enter a Share Token, Certificate Hash, or QR payload.');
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
    let active = true;
    const initial = tokenFromUrl || 'CS-VALID-DEGREE-2026';
    getVerificationReport(initial, nonceFromUrl || undefined)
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

  const handlePresetClick = (presetQuery: string) => {
    setActiveTab('TOKEN');
    setQueryInput(presetQuery);
    setSearchParams({ token: presetQuery });
    void runTokenLookup(presetQuery);
  };

  const handleFileVerify = async (file: File) => {
    setSelectedFile(file);
    setLoading(true);
    setErrorMsg(null);
    try {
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

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="border-b border-slate-800 pb-6">
        <p className="font-mono text-xs uppercase tracking-widest text-emerald-400">
          Recruiter Forensic Audit
        </p>
        <h1 className="mt-1 text-2xl font-bold text-white sm:text-3xl">
          Recruiter Verification &amp; 11-Point Security Report
        </h1>
        <p className="mt-1.5 max-w-3xl text-sm text-slate-400">
          Validate candidate QR tokens or re-upload a received PDF to perform
          byte-level SHA-256 comparison, cryptographic signature checks, and PDF
          tampering analysis.
        </p>
      </div>

      {/* Dual Verification Input Panel */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-4">
          <button
            type="button"
            onClick={() => setActiveTab('TOKEN')}
            className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition cursor-pointer sm:text-sm ${
              activeTab === 'TOKEN'
                ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:text-slate-200'
            }`}
          >
            <QrCode className="h-4 w-4" />
            <span>Verify by Share Token / Hash / QR</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('FILE')}
            className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2 text-xs font-semibold transition cursor-pointer sm:text-sm ${
              activeTab === 'FILE'
                ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileUp className="h-4 w-4" />
            <span>Re-Upload Candidate PDF (Byte-Level Hash Check)</span>
          </button>
        </div>

        {activeTab === 'TOKEN' ? (
          <div className="mt-5">
            <form
              onSubmit={handleTokenSubmit}
              className="flex flex-col gap-3 sm:flex-row"
            >
              <input
                type="text"
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                placeholder="Paste Share Token (e.g. CS-VALID-DEGREE-2026), SHA-256 hash, or JSON QR payload…"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none sm:text-sm"
              />
              <button
                type="submit"
                disabled={loading}
                className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60 cursor-pointer"
              >
                {loading ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <ScanSearch className="h-4 w-4" />
                )}
                <span>Verify Credential</span>
              </button>
            </form>

            {/* Quick-test Presets */}
            <div className="mt-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                Quick-Test Forensic Scenarios:
              </div>
              <div className="mt-2 flex flex-wrap gap-2">
                {QUICK_TEST_PRESETS.map((preset) => (
                  <button
                    key={preset.query}
                    type="button"
                    onClick={() => handlePresetClick(preset.query)}
                    className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition cursor-pointer ${preset.tone}`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="reference-token-input"
                className="block text-xs font-medium text-slate-300"
              >
                Optional Reference Token / Certificate ID (compare uploaded bytes
                against a specific record, or leave blank to search entire ledger)
              </label>
              <input
                id="reference-token-input"
                type="text"
                value={referenceQuery}
                onChange={(e) => setReferenceQuery(e.target.value)}
                placeholder="e.g., CS-VALID-DEGREE-2026 or leave blank for auto-lookup"
                className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none"
              />
            </div>

            <div className="flex flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-700 bg-slate-950/60 p-6 text-center">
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
              <FileSearch className="h-8 w-8 text-emerald-400" />
              <p className="mt-3 text-sm font-medium text-slate-200">
                Re-upload the candidate&apos;s PDF to recalculate SHA-256 bytes
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Even a 1-byte modification produces a completely different SHA-256
                fingerprint and triggers a crimson MISMATCH alert.
              </p>
              {selectedFile && (
                <p className="mt-2 font-mono text-xs text-cyan-300">
                  Last inspected: {selectedFile.name} ({selectedFile.size} bytes)
                </p>
              )}
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                <FileUp className="h-4 w-4" />
                <span>Select Candidate PDF</span>
              </button>
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 sm:text-sm">
            <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{errorMsg}</span>
          </div>
        )}
      </section>

      {/* Loading */}
      {loading && (
        <div className="mt-8 flex items-center justify-center gap-3 rounded-2xl border border-slate-800 bg-[#0F172A]/70 py-14 text-sm text-slate-300">
          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
          <span>Running 11-point cryptographic &amp; forensic verification…</span>
        </div>
      )}

      {/* 11-Point Security Verification Report */}
      {!loading && report && (
        <section className="mt-8 space-y-6">
          {/* Report Summary Header */}
          <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/95 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
            <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                    {report.documentType}
                  </span>
                  <span className="font-mono text-xs text-slate-400">
                    ID: {report.certificateId}
                  </span>
                  {report.selectiveDisclosureApplied && (
                    <span className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-200">
                      Selective Disclosure Mode Active
                    </span>
                  )}
                </div>
                <h2 className="mt-2 text-xl font-bold text-white sm:text-2xl">
                  {report.title}
                </h2>
                <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                  Candidate: <span className="text-slate-200">{report.studentLabel}</span>{' '}
                  • File: <span className="font-mono text-slate-300">{report.fileName}</span>
                </p>
                {report.thresholdStatement && (
                  <p className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-200">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>Disclosed Proof: {report.thresholdStatement}</span>
                  </p>
                )}
              </div>

              <div className="flex flex-wrap gap-2">
                <StatusBadge
                  status={report.documentIntegrityStatus.status}
                  size="md"
                  showDot
                />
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
                {report.revocationStatus.badge && (
                  <StatusBadge
                    status={report.revocationStatus.badge}
                    size="md"
                    showDot
                  />
                )}
              </div>
            </div>
          </div>

          {/* Points 1, 2, 3: Integrity + Side-by-Side SHA-256 + Comparison Result */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            {/* 1. Document Integrity Status */}
            <div
              className={`rounded-2xl border p-5 ${
                report.hashComparisonResult === 'MATCH' &&
                report.revocationStatus.status === 'ACTIVE'
                  ? 'border-emerald-500/40 bg-emerald-950/20'
                  : 'border-rose-500/40 bg-rose-950/20'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  01 • DOCUMENT INTEGRITY
                </span>
                {report.hashComparisonResult === 'MATCH' ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-400" />
                ) : (
                  <ShieldX className="h-5 w-5 text-rose-400" />
                )}
              </div>
              <div className="mt-3">
                <StatusBadge
                  status={report.documentIntegrityStatus.status}
                  size="md"
                  showDot
                />
              </div>
              <p className="mt-3 text-xs leading-relaxed text-slate-300">
                {report.documentIntegrityStatus.summary}
              </p>
            </div>

            {/* 2. SHA-256 Fingerprint Comparison */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-slate-400">
                  02 &amp; 03 • SHA-256 FINGERPRINT &amp; HASH COMPARISON RESULT
                </span>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-bold ${
                    report.hashComparisonResult === 'MATCH'
                      ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                      : 'border-rose-500/50 bg-rose-500/15 text-rose-300'
                  }`}
                >
                  <Fingerprint className="h-3.5 w-3.5" />
                  {report.hashComparisonResult}
                </span>
              </div>

              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-xl border border-slate-800 bg-slate-950/90 p-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-slate-400">
                      Registered Ledger Hash
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        handleCopy('reg', report.sha256Hash.registeredHash)
                      }
                      className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                    >
                      {copiedHashKey === 'reg' ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  </div>
                  <p className="mt-1.5 break-all font-mono text-xs text-cyan-200">
                    {report.sha256Hash.registeredHash}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950/90 p-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-slate-400">
                      Recalculated Byte Hash
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        handleCopy('recalc', report.sha256Hash.recalculatedHash)
                      }
                      className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                    >
                      {copiedHashKey === 'recalc' ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  </div>
                  <p
                    className={`mt-1.5 break-all font-mono text-xs ${
                      report.hashComparisonResult === 'MATCH'
                        ? 'text-emerald-300'
                        : 'text-rose-300'
                    }`}
                  >
                    {report.sha256Hash.recalculatedHash}
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Points 4, 5, 6: Digital Signature, Issuer Trust, Blockchain Ledger */}
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
            {/* 4. Digital Signature Status */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  04 • DIGITAL SIGNATURE
                </span>
                <KeyRound className="h-4 w-4 text-indigo-400" />
              </div>
              <div className="mt-3">
                <StatusBadge
                  status={report.digitalSignatureStatus.badge}
                  size="md"
                  showDot
                />
              </div>
              <dl className="mt-3 space-y-2 text-xs">
                <div>
                  <dt className="text-slate-300">Algorithm</dt>
                  <dd className="font-mono text-slate-200">
                    {report.digitalSignatureStatus.algorithm}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Signature Fingerprint</dt>
                  <dd className="break-all font-mono text-slate-300">
                    {report.digitalSignatureStatus.signatureFingerprint}
                  </dd>
                </div>
              </dl>
              <p className="mt-3 text-xs leading-relaxed text-slate-400">
                {report.digitalSignatureStatus.summary}
              </p>
            </div>

            {/* 5. Issuer Trust Status */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  05 • ISSUER TRUST STATUS
                </span>
                <BadgeCheck className="h-4 w-4 text-cyan-400" />
              </div>
              <div className="mt-3">
                <StatusBadge
                  status={report.issuerTrustStatus.badge}
                  size="md"
                  showDot
                />
              </div>
              <div className="mt-3 text-sm font-semibold text-white">
                {report.issuerTrustStatus.issuerName}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">
                {report.issuerTrustStatus.registryNote}
              </p>
            </div>

            {/* 6. Blockchain Ledger Record */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 md:col-span-2 lg:col-span-1">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  06 • BLOCKCHAIN RECORD
                </span>
                <Layers className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-xs font-semibold text-emerald-300">
                  Block #{report.blockchainRecordStatus.blockIndex}
                </span>
                <span className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                  {report.blockchainRecordStatus.ledgerMode}
                </span>
              </div>
              <dl className="mt-3 space-y-2 text-xs">
                <div>
                  <dt className="text-slate-300">Current Block / Tx Hash</dt>
                  <dd className="break-all font-mono text-slate-200">
                    {report.blockchainRecordStatus.currentBlockHash}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Previous Block Hash</dt>
                  <dd className="break-all font-mono text-slate-400">
                    {report.blockchainRecordStatus.previousBlockHash}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          {/* Points 7, 8, 9, 10: PDF Metadata, Anomalies, AI Fraud-Risk, Revocation */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* 7. PDF Metadata Analysis */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  07 • PDF METADATA ANALYSIS
                </span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                    report.pdfMetadataAnalysis.timestampConsistent
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                      : 'border-orange-500/40 bg-orange-500/10 text-orange-300'
                  }`}
                >
                  {report.pdfMetadataAnalysis.timestampConsistent
                    ? 'Timestamps Consistent'
                    : 'Timestamp Delta Warning'}
                </span>
              </div>
              <dl className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-slate-300">Creator</dt>
                  <dd className="mt-0.5 font-mono text-slate-200 break-words">
                    {report.pdfMetadataAnalysis.creator}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Producer</dt>
                  <dd className="mt-0.5 font-mono text-slate-200 break-words">
                    {report.pdfMetadataAnalysis.producer}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Created Timestamp</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(
                      report.pdfMetadataAnalysis.createdDate
                    ).toLocaleString()}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Modified Timestamp</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(
                      report.pdfMetadataAnalysis.modifiedDate
                    ).toLocaleString()}
                  </dd>
                </div>
              </dl>
              <p className="mt-3 text-xs text-slate-400">
                {report.pdfMetadataAnalysis.analysisNote} (Embedded fonts:{' '}
                <span className="font-mono text-slate-200">
                  {report.pdfMetadataAnalysis.fontCount}
                </span>
                )
              </p>
            </div>

            {/* 8. Document Anomaly Indicators */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  08 • DOCUMENT ANOMALY INDICATORS
                </span>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                  Severity: {report.documentAnomalyIndicators.severity} (
                  {report.documentAnomalyIndicators.count})
                </span>
              </div>

              {report.documentAnomalyIndicators.indicators.length === 0 ? (
                <div className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  <span>
                    Zero structural, font, or editing-software anomalies detected.
                  </span>
                </div>
              ) : (
                <ul className="mt-4 space-y-2">
                  {report.documentAnomalyIndicators.indicators.map((item) => (
                    <li
                      key={item}
                      className="flex items-start gap-2 rounded-xl border border-orange-500/25 bg-orange-500/5 p-2.5 text-xs text-orange-200"
                    >
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-400" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* 9. AI-Assisted Fraud-Risk Assessment */}
            <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  09 • AI-ASSISTED FRAUD-RISK ASSESSMENT
                </span>
                <Scale className="h-4 w-4 text-amber-400" />
              </div>

              <div className="mt-4 flex items-end justify-between">
                <div>
                  <span className="font-mono text-3xl font-extrabold text-white">
                    {report.aiFraudRiskAssessment.riskScore}
                  </span>
                  <span className="font-mono text-sm text-slate-400"> / 100</span>
                </div>
                <span
                  className={`rounded-full border px-3 py-1 font-mono text-xs font-semibold ${
                    report.aiFraudRiskAssessment.riskTier === 'CRITICAL'
                      ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                      : report.aiFraudRiskAssessment.riskTier === 'ELEVATED'
                        ? 'border-orange-500/40 bg-orange-500/15 text-orange-300'
                        : report.aiFraudRiskAssessment.riskTier === 'MODERATE'
                          ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                  }`}
                >
                  {report.aiFraudRiskAssessment.riskTier} RISK
                </span>
              </div>

              <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${
                    report.aiFraudRiskAssessment.riskScore >= 70
                      ? 'bg-rose-500'
                      : report.aiFraudRiskAssessment.riskScore >= 40
                        ? 'bg-orange-400'
                        : report.aiFraudRiskAssessment.riskScore >= 20
                          ? 'bg-amber-400'
                          : 'bg-emerald-400'
                  }`}
                  style={{ width: `${report.aiFraudRiskAssessment.riskScore}%` }}
                />
              </div>

              <p className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs font-medium italic text-amber-200/90">
                {report.aiFraudRiskAssessment.disclaimer}
              </p>
            </div>

            {/* 10. Revocation Status */}
            <div
              className={`rounded-2xl border p-5 transition-all hover:border-cyan-500/40 ${
                report.revocationStatus.status === 'REVOKED'
                  ? 'border-rose-500/50 bg-rose-950/20'
                  : 'border-slate-800 bg-[#0F172A]/90'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-slate-400">
                  10 • REVOCATION STATUS
                </span>
                <span className="font-mono text-xs text-slate-300">
                  Checked:{' '}
                  {new Date(report.revocationStatus.checkedAt).toLocaleTimeString()}
                </span>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-3">
                <span
                  className={`rounded-xl border px-4 py-2 font-mono text-sm font-bold ${
                    report.revocationStatus.status === 'ACTIVE'
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-rose-500/50 bg-rose-500/20 text-rose-200'
                  }`}
                >
                  {report.revocationStatus.status}
                </span>
                {report.revocationStatus.status === 'REVOKED' && (
                  <StatusBadge status="REVOKED_CREDENTIAL" size="md" showDot />
                )}
              </div>

              <p className="mt-3 text-xs leading-relaxed text-slate-300">
                {report.revocationStatus.reason ||
                  'No revocation entry recorded on the credential registry.'}
              </p>
            </div>
          </div>

          {/* 11. Security Audit Log Trail */}
          <div className="rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-slate-400">
                11 • SECURITY AUDIT LOG TRAIL
              </span>
              <span className="font-mono text-xs text-slate-300">
                {report.auditTrail.length} immutable events
              </span>
            </div>

            <div className="mt-4 overflow-x-auto rounded-xl border border-slate-800">
              <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
                <thead className="bg-slate-950/90 font-mono text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Outcome</th>
                    <th className="px-4 py-3">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 bg-slate-950/40 text-slate-200">
                  {report.auditTrail.map((entry) => (
                    <tr key={entry.id} className="hover:bg-slate-900/60">
                      <td className="whitespace-nowrap px-4 py-3 font-medium text-white">
                        {entry.actor}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {entry.action}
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
                      <td className="min-w-[220px] px-4 py-3 font-mono text-[11px] text-slate-400">
                        {entry.details || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
