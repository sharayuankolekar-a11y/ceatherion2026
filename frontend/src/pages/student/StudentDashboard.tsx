import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { QRCodeCanvas } from 'qrcode.react';
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  HelpCircle,
  Loader2,
  QrCode,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import type { User } from '@supabase/supabase-js';
import { AuthGateCard } from '../../components/AuthGateCard';
import { VerificationReportView } from '../../components/VerificationReportView';
import {
  DEFAULT_FIELD_PRIVACY,
  fetchCertificatePdfObjectUrl,
  fetchMyCertificates,
  getStudentCertificates,
  listCertificateSharesOnBackend,
  revokeCertificateShareOnBackend,
  shareCertificateOnBackend,
  uploadPdfToBackend,
  verifyCertificateOnBackend,
} from '../../services/api';
import { supabaseFrontendConfigured } from '../../services/supabase';
import type {
  BackendCertificateItem,
  BackendVerificationReport,
  CertificateRecord,
  DocumentType,
  FieldPrivacySettings,
  FinalVerificationStatus,
  ShareGrantRecord,
} from '../../types/certishield';

const DOCUMENT_TYPES: DocumentType[] = [
  'Coursera',
  'Degree',
  'Marksheet',
  'Google Cloud',
  'Internship',
  'Hackathon',
  'Professional',
];

const UPLOAD_STAGES = [
  'Validating PDF header & file size…',
  'Computing SHA-256 fingerprint & uploading to private storage…',
  'Extracting text, QR codes, and Coursera verification URLs…',
  'Checking official issuer record & PDF forensics…',
];

const MAX_PDF_BYTES = 10 * 1024 * 1024;

export const StudentDashboard: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [authUser, setAuthUser] = useState<User | null>(null);
  const [liveItems, setLiveItems] = useState<BackendCertificateItem[]>([]);
  const [sampleItems, setSampleItems] = useState<CertificateRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'ALL' | FinalVerificationStatus>('ALL');

  // Upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewObjectUrl, setPreviewObjectUrl] = useState<string | null>(null);
  const [selectedDocType, setSelectedDocType] = useState<DocumentType>('Coursera');
  const [customTitle, setCustomTitle] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [stageIndex, setStageIndex] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);

  // Report & PDF inspection modal
  const [activeReport, setActiveReport] = useState<BackendVerificationReport | null>(null);
  const [activePdfUrl, setActivePdfUrl] = useState<string | null>(null);
  const [reVerifyingId, setReVerifyingId] = useState<string | null>(null);

  // Share modal
  const [shareTarget, setShareTarget] = useState<BackendCertificateItem | null>(null);
  const [recruiterIdentifier, setRecruiterIdentifier] = useState('');
  const [expiryDays, setExpiryDays] = useState('7');
  const [fieldPrivacy, setFieldPrivacy] = useState<FieldPrivacySettings>({ ...DEFAULT_FIELD_PRIVACY });
  const [qrCopied, setQrCopied] = useState(false);
  const [sharingBusy, setSharingBusy] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [shareSuccess, setShareSuccess] = useState<string | null>(null);
  const [existingShares, setExistingShares] = useState<ShareGrantRecord[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const isLiveSession = Boolean(authUser) && supabaseFrontendConfigured;

  const loadPortfolio = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      if (isLiveSession) {
        const items = await fetchMyCertificates();
        setLiveItems(items);
      } else if (import.meta.env.DEV) {
        const fixtures = await getStudentCertificates();
        setSampleItems(fixtures);
      } else {
        setLiveItems([]);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load certificates');
    } finally {
      setLoading(false);
    }
  }, [isLiveSession]);

  useEffect(() => {
    void loadPortfolio();
  }, [loadPortfolio]);

  useEffect(() => {
    return () => {
      if (previewObjectUrl) URL.revokeObjectURL(previewObjectUrl);
    };
  }, [previewObjectUrl]);

  useEffect(() => {
    return () => {
      if (activePdfUrl) URL.revokeObjectURL(activePdfUrl);
    };
  }, [activePdfUrl]);

  const handleFileSelection = (file: File | undefined) => {
    setUploadError(null);
    setUploadSuccess(null);
    if (!file) return;
    const isPdf = file.type === 'application/pdf' || file.name.toLowerCase().endsWith('.pdf');
    if (!isPdf) {
      setUploadError('Only PDF certificate files (.pdf) are supported.');
      return;
    }
    if (file.size === 0 || file.size > MAX_PDF_BYTES) {
      setUploadError('PDF file size must be between 1 byte and 10 MB.');
      return;
    }
    if (previewObjectUrl) URL.revokeObjectURL(previewObjectUrl);
    setSelectedFile(file);
    setPreviewObjectUrl(URL.createObjectURL(file));
  };

  const handleUploadAndVerify = async () => {
    if (!selectedFile) {
      setUploadError('Please select or drop a PDF file first.');
      return;
    }
    if (!isLiveSession) {
      setUploadError('Please sign in with your Student account above before uploading to the live backend.');
      return;
    }

    setUploading(true);
    setUploadError(null);
    setUploadSuccess(null);
    setStageIndex(0);

    const timer = window.setInterval(() => {
      setStageIndex((prev) => (prev < UPLOAD_STAGES.length - 1 ? prev + 1 : prev));
    }, 900);

    try {
      const result = await uploadPdfToBackend(
        selectedFile,
        customTitle.trim() || undefined,
        selectedDocType
      );
      setActiveReport(result.verificationReport);
      setUploadSuccess(
        `Uploaded & verified (${result.verificationReport.finalStatus}). SHA-256: ${result.sha256.slice(0, 16)}…`
      );
      setSelectedFile(null);
      setCustomTitle('');
      if (previewObjectUrl) {
        URL.revokeObjectURL(previewObjectUrl);
        setPreviewObjectUrl(null);
      }
      await loadPortfolio();
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Upload and verification failed');
    } finally {
      window.clearInterval(timer);
      setUploading(false);
    }
  };

  const handleOpenReport = async (item: BackendCertificateItem) => {
    if (item.latestVerification) {
      setActiveReport(item.latestVerification);
    } else {
      setReVerifyingId(item.id);
      try {
        const report = await verifyCertificateOnBackend(item.id);
        setActiveReport(report);
        await loadPortfolio();
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Verification failed');
      } finally {
        setReVerifyingId(null);
      }
    }

    try {
      const url = await fetchCertificatePdfObjectUrl(item.id, 'owner');
      if (activePdfUrl) URL.revokeObjectURL(activePdfUrl);
      setActivePdfUrl(url);
    } catch {
      setActivePdfUrl(null);
    }
  };

  const handleReverify = async (item: BackendCertificateItem) => {
    setReVerifyingId(item.id);
    try {
      const report = await verifyCertificateOnBackend(item.id);
      setActiveReport(report);
      await loadPortfolio();
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Re-verification failed');
    } finally {
      setReVerifyingId(null);
    }
  };

  const openShareModal = async (item: BackendCertificateItem) => {
    setShareTarget(item);
    setRecruiterIdentifier('');
    setFieldPrivacy({ ...DEFAULT_FIELD_PRIVACY });
    setQrCopied(false);
    setShareError(null);
    setShareSuccess(null);
    try {
      const shares = await listCertificateSharesOnBackend(item.id);
      setExistingShares(shares);
    } catch {
      setExistingShares([]);
    }
  };

  const handleGrantShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareTarget) return;
    const trimmed = recruiterIdentifier.trim();
    if (!trimmed) {
      setShareError('Enter the recruiter email address or Supabase User ID.');
      return;
    }
    setSharingBusy(true);
    setShareError(null);
    setShareSuccess(null);
    try {
      const expiresAt = new Date(Date.now() + Number(expiryDays) * 86400_000).toISOString();
      const isUuid = /^[0-9a-f-]{36}$/i.test(trimmed);
      await shareCertificateOnBackend(shareTarget.id, {
        ...(isUuid ? { recruiterId: trimmed } : { recruiterEmail: trimmed }),
        expiresAt,
        privacySettings: fieldPrivacy,
      });
      setShareSuccess(`Certificate shared with ${trimmed} with server-enforced privacy redaction.`);
      setRecruiterIdentifier('');
      const shares = await listCertificateSharesOnBackend(shareTarget.id);
      setExistingShares(shares);
    } catch (err) {
      setShareError(err instanceof Error ? err.message : 'Unable to share certificate');
    } finally {
      setSharingBusy(false);
    }
  };

  const handleRevokeShare = async (shareId: string) => {
    if (!shareTarget) return;
    try {
      await revokeCertificateShareOnBackend(shareTarget.id, shareId);
      const shares = await listCertificateSharesOnBackend(shareTarget.id);
      setExistingShares(shares);
    } catch (err) {
      setShareError(err instanceof Error ? err.message : 'Unable to revoke share');
    }
  };

  const stats = useMemo(() => {
    const counts = { total: liveItems.length, verified: 0, suspicious: 0, inconclusive: 0 };
    for (const item of liveItems) {
      const status = item.latestVerification?.finalStatus;
      if (status === 'VERIFIED') counts.verified++;
      else if (status === 'SUSPICIOUS') counts.suspicious++;
      else counts.inconclusive++;
    }
    return counts;
  }, [liveItems]);

  const filteredLiveItems = useMemo(() => {
    if (statusFilter === 'ALL') return liveItems;
    return liveItems.filter(
      (item) => (item.latestVerification?.finalStatus ?? 'INCONCLUSIVE') === statusFilter
    );
  }, [liveItems, statusFilter]);

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Student Credential Portal</h1>
          <p className="mt-1 text-sm text-slate-400">
            Upload Coursera or academic PDFs for cybersecurity forensics, official verification, and secure recruiter sharing.
          </p>
        </div>
      </div>

      <AuthGateCard portalRole="STUDENT" portalLabel="Student Portal" onSessionChange={setAuthUser} />

      {/* Summary Cards */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">Total Uploaded</p>
          <p className="mt-1 text-2xl font-bold text-white">{stats.total}</p>
        </div>
        <div className="rounded-2xl border border-emerald-500/30 bg-emerald-950/20 p-4">
          <p className="text-xs text-emerald-300">Verified</p>
          <p className="mt-1 text-2xl font-bold text-emerald-200">{stats.verified}</p>
        </div>
        <div className="rounded-2xl border border-rose-500/30 bg-rose-950/20 p-4">
          <p className="text-xs text-rose-300">Suspicious</p>
          <p className="mt-1 text-2xl font-bold text-rose-200">{stats.suspicious}</p>
        </div>
        <div className="rounded-2xl border border-amber-500/30 bg-amber-950/20 p-4">
          <p className="text-xs text-amber-300">Inconclusive</p>
          <p className="mt-1 text-2xl font-bold text-amber-200">{stats.inconclusive}</p>
        </div>
      </div>

      {/* Upload & PDF Preview Section */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <UploadCloud className="h-5 w-5 text-cyan-400" />
            Upload Certificate PDF
          </h2>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Credential Type</label>
              <select
                value={selectedDocType}
                onChange={(e) => setSelectedDocType(e.target.value as DocumentType)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
              >
                {DOCUMENT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Title (Optional)</label>
              <input
                type="text"
                value={customTitle}
                onChange={(e) => setCustomTitle(e.target.value)}
                placeholder="e.g. Java Programming — Coursera"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              handleFileSelection(e.dataTransfer.files?.[0]);
            }}
            onClick={() => fileInputRef.current?.click()}
            className={`rounded-2xl border-2 border-dashed p-8 text-center transition-colors cursor-pointer ${
              isDragging
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-slate-700 bg-slate-950/60 hover:border-cyan-500/50'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".pdf,application/pdf"
              className="hidden"
              onChange={(e) => handleFileSelection(e.target.files?.[0])}
            />
            <FileText className="mx-auto h-10 w-10 text-cyan-400" />
            <p className="mt-3 text-sm font-medium text-white">
              {selectedFile ? selectedFile.name : 'Drag & drop your certificate PDF here, or click to browse'}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              {selectedFile
                ? `${(selectedFile.size / 1024).toFixed(1)} KB · Ready for verification`
                : 'PDF only · Max 10 MB'}
            </p>
          </div>

          {uploading && (
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/25 p-3 text-xs text-cyan-200 flex items-center gap-2.5">
              <Loader2 className="h-4 w-4 animate-spin shrink-0 text-cyan-400" />
              <span>{UPLOAD_STAGES[stageIndex]}</span>
            </div>
          )}

          {uploadError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200 flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" />
              <span>{uploadError}</span>
            </div>
          )}

          {uploadSuccess && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-3 text-xs text-emerald-200 flex items-start gap-2">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
              <span>{uploadSuccess}</span>
            </div>
          )}

          <button
            type="button"
            disabled={!selectedFile || uploading}
            onClick={() => void handleUploadAndVerify()}
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            {uploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            Upload & Run Verification Pipeline
          </button>
        </div>

        {/* Live PDF Preview */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 flex flex-col">
          <h2 className="text-base font-semibold text-white mb-3">PDF Preview</h2>
          {previewObjectUrl ? (
            <iframe
              src={previewObjectUrl}
              title="Selected Certificate PDF Preview"
              className="w-full flex-1 min-h-[320px] rounded-xl border border-slate-800 bg-slate-950"
            />
          ) : (
            <div className="flex-1 min-h-[320px] rounded-xl border border-slate-800 bg-slate-950/60 flex flex-col items-center justify-center text-center p-6 text-xs text-slate-400">
              <FileText className="h-8 w-8 text-slate-600 mb-2" />
              Select a PDF certificate to preview its rendered pages before uploading.
            </div>
          )}
        </div>
      </div>

      {/* Certificate History */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-white">Submitted Certificates & Verification Status</h2>
          <div className="flex flex-wrap gap-1.5 text-xs">
            {(['ALL', 'VERIFIED', 'SUSPICIOUS', 'INCONCLUSIVE'] as const).map((status) => (
              <button
                key={status}
                type="button"
                onClick={() => setStatusFilter(status)}
                className={`rounded-lg px-3 py-1.5 font-medium border cursor-pointer ${
                  statusFilter === status
                    ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                    : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-white'
                }`}
              >
                {status}
              </button>
            ))}
          </div>
        </div>

        {loadError && (
          <p className="rounded-xl border border-rose-500/30 bg-rose-950/25 p-3 text-xs text-rose-200">
            {loadError}
          </p>
        )}

        {loading ? (
          <div className="py-10 text-center text-sm text-slate-400 flex items-center justify-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading certificates…
          </div>
        ) : isLiveSession ? (
          filteredLiveItems.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-400">
              No certificates found for this filter. Upload a Coursera PDF above to begin.
            </p>
          ) : (
            <div className="space-y-3">
              {filteredLiveItems.map((item) => {
                const report = item.latestVerification;
                const finalStatus = report?.finalStatus ?? 'INCONCLUSIVE';
                return (
                  <div
                    key={item.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 flex flex-wrap items-center justify-between gap-4"
                  >
                    <div className="space-y-1 min-w-[240px]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-white text-sm">
                          {item.metadata?.title ||
                            report?.extractedDetails.courseName?.raw ||
                            item.metadata?.fileName ||
                            'Certificate PDF'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold border ${
                            finalStatus === 'VERIFIED'
                              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              : finalStatus === 'SUSPICIOUS'
                                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                                : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          }`}
                        >
                          {finalStatus === 'VERIFIED' ? (
                            <ShieldCheck className="h-3 w-3" />
                          ) : finalStatus === 'SUSPICIOUS' ? (
                            <ShieldAlert className="h-3 w-3" />
                          ) : (
                            <HelpCircle className="h-3 w-3" />
                          )}
                          {finalStatus}
                        </span>
                      </div>
                      <p className="text-xs text-slate-400">
                        Holder: {report?.extractedDetails.holderName?.raw ?? 'Not extracted'} · Uploaded{' '}
                        {new Date(item.createdAt).toLocaleString()}
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard.writeText(item.sha256);
                          setCopiedId(item.id);
                          setTimeout(() => setCopiedId(null), 1500);
                        }}
                        className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-300 hover:underline cursor-pointer"
                      >
                        <Fingerprint className="h-3 w-3" />
                        SHA-256: {item.sha256.slice(0, 20)}…
                        {copiedId === item.id ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleOpenReport(item)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        View Report & PDF
                      </button>
                      <button
                        type="button"
                        disabled={reVerifyingId === item.id}
                        onClick={() => void handleReverify(item)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
                      >
                        {reVerifyingId === item.id && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                        Re-Verify
                      </button>
                      <button
                        type="button"
                        onClick={() => void openShareModal(item)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/40 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                      >
                        <Share2 className="h-3.5 w-3.5" />
                        Share with Recruiter
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )
        ) : import.meta.env.DEV ? (
          <div className="space-y-2">
            <p className="text-xs text-amber-300 bg-amber-950/30 border border-amber-500/30 rounded-lg px-3 py-2">
              Development Sample Fixtures (sign in with Supabase Auth to view and verify live certificates):
            </p>
            {sampleItems.map((c) => (
              <div key={c.id} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs flex justify-between">
                <span className="text-slate-200 font-medium">{c.title} (Sample)</span>
                <span className="font-mono text-slate-400">{c.sha256Hash.slice(0, 16)}…</span>
              </div>
            ))}
          </div>
        ) : (
          <p className="py-8 text-center text-sm text-slate-400">
            Sign in with your Student account to view and manage your private certificates.
          </p>
        )}
      </div>

      {/* Verification Report & PDF Modal */}
      {activeReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 overflow-y-auto">
          <div className="w-full max-w-5xl rounded-2xl border border-slate-800 bg-[#0A101E] p-6 max-h-[92vh] overflow-y-auto space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-white">Certificate Verification Report</h3>
              <button
                type="button"
                onClick={() => {
                  setActiveReport(null);
                  if (activePdfUrl) {
                    URL.revokeObjectURL(activePdfUrl);
                    setActivePdfUrl(null);
                  }
                }}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <VerificationReportView report={activeReport} />

            {activePdfUrl && (
              <div className="space-y-2 pt-2">
                <h4 className="text-sm font-semibold text-white">Uploaded PDF Document</h4>
                <iframe
                  src={activePdfUrl}
                  title="Stored Certificate PDF"
                  className="w-full h-[380px] rounded-xl border border-slate-800 bg-slate-950"
                />
              </div>
            )}
          </div>
        </div>
      )}

      {/* Share with Recruiter Modal (Server-Enforced Privacy Redaction + Static QR) */}
      {shareTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 overflow-y-auto">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-[#0A101E] p-6 space-y-5 max-h-[92vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <QrCode className="h-5 w-5 text-cyan-400" />
                Share Certificate with Recruiter
              </h3>
              <button
                type="button"
                onClick={() => setShareTarget(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
              <form onSubmit={handleGrantShare} className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Recruiter Email or Supabase User ID
                  </label>
                  <input
                    type="text"
                    required
                    value={recruiterIdentifier}
                    onChange={(e) => setRecruiterIdentifier(e.target.value)}
                    placeholder="recruiter@company.com or UUID"
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Expiration Window</label>
                  <select
                    value={expiryDays}
                    onChange={(e) => setExpiryDays(e.target.value)}
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="1">24 Hours</option>
                    <option value="7">7 Days</option>
                    <option value="30">30 Days</option>
                  </select>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-2">
                  <p className="text-xs font-semibold text-slate-200">
                    Server-Enforced Privacy Redaction
                  </p>
                  {(
                    [
                      ['showFullName', 'Disclose Candidate Name'],
                      ['showIssuingOrganization', 'Disclose Issuing Platform / Org'],
                      ['showDegreeTitle', 'Disclose Course / Degree Title'],
                      ['showExactCgpa', 'Disclose Exact Grade / Score'],
                      ['showHomeAddress', 'Disclose Home Address'],
                      ['showPhoneNumber', 'Disclose Phone Number'],
                    ] as Array<[keyof FieldPrivacySettings, string]>
                  ).map(([key, label]) => {
                    const enabled = fieldPrivacy[key];
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() =>
                          setFieldPrivacy((prev) => ({ ...prev, [key]: !prev[key] }))
                        }
                        className="w-full flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40 cursor-pointer"
                      >
                        <span>{label}</span>
                        <span
                          className={`inline-flex items-center gap-1 font-semibold ${
                            enabled ? 'text-emerald-300' : 'text-amber-300'
                          }`}
                        >
                          {enabled ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
                          {enabled ? 'Visible' : 'Redacted'}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {shareError && (
                  <p className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
                    {shareError}
                  </p>
                )}
                {shareSuccess && (
                  <p className="rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
                    {shareSuccess}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={sharingBusy}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                >
                  {sharingBusy && <Loader2 className="h-4 w-4 animate-spin" />}
                  Grant Authorized Recruiter Access
                </button>
              </form>

              {/* Static Scoped QR Code */}
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 flex flex-col items-center justify-center text-center space-y-3">
                <p className="text-xs font-semibold text-white">Static Verification QR Code</p>
                <div className="rounded-xl bg-white p-3">
                  <QRCodeCanvas
                    value={`${window.location.origin}/recruiter?certificateId=${shareTarget.id}`}
                    size={168}
                    level="M"
                  />
                </div>
                <p className="text-[11px] text-slate-400">
                  Recruiters can scan this QR code, but backend authorization still requires an active share grant for their account.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(
                      `${window.location.origin}/recruiter?certificateId=${shareTarget.id}`
                    );
                    setQrCopied(true);
                    setTimeout(() => setQrCopied(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40 cursor-pointer"
                >
                  {qrCopied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {qrCopied ? 'Copied Recruiter Link' : 'Copy Recruiter Link'}
                </button>
              </div>
            </div>

            {existingShares.length > 0 && (
              <div className="pt-2 border-t border-slate-800 space-y-2">
                <p className="text-xs font-semibold text-slate-300">Active & Past Shares</p>
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {existingShares.map((s) => (
                    <div
                      key={s.id}
                      className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
                    >
                      <div>
                        <p className="font-mono text-slate-200">Recruiter: {s.recruiterId.slice(0, 12)}…</p>
                        <p className="text-slate-500">
                          {s.revokedAt ? 'Revoked' : `Expires ${new Date(s.expiresAt).toLocaleDateString()}`}
                        </p>
                      </div>
                      {!s.revokedAt && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeShare(s.id)}
                          className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                        >
                          <Trash2 className="h-3 w-3" />
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
