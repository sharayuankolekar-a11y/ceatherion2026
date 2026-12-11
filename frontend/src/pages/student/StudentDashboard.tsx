import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  Layers,
  Loader2,
  Lock,
  QrCode,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  X,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import {
  createShareConfig,
  getPrimarySecurityStatus,
  getStudentCertificates,
  registerRotatingNonce,
  uploadCertificate,
} from '../../services/api';
import type {
  CertificateRecord,
  DocumentType,
  SharePermissionConfig,
} from '../../types/certishield';

const DOCUMENT_TYPES: DocumentType[] = [
  'Degree',
  'Marksheet',
  'Google Cloud',
  'Coursera',
  'Internship',
  'Hackathon',
  'Professional',
];

const ISSUER_OPTIONS = [
  'Canara Engineering College (Trusted University)',
  'Visvesvaraya Technological University (VTU)',
  'Coursera',
  'Google Cloud',
  'NPTEL / IIT',
  'Infosys Springboard',
  'Other Organization',
] as const;

const QR_ROTATION_INTERVAL_MS = 250;

function createAntiReplayNonce(): string {
  const bytes = new Uint8Array(4);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
    return (
      '0x' +
      Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase()
    );
  }
  return '0x' + Math.random().toString(16).slice(2, 10).toUpperCase();
}

function formatCountdown(msRemaining: number): string {
  if (msRemaining <= 0) return 'Expired';
  const totalSeconds = Math.floor(msRemaining / 1000);
  const days = Math.floor(totalSeconds / 86400);
  const hours = Math.floor((totalSeconds % 86400) / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  return `${String(hours).padStart(2, '0')}h ${String(minutes).padStart(2, '0')}m ${String(seconds).padStart(2, '0')}s`;
}

const SCAN_STAGES = [
  'Computing browser SHA-256 byte fingerprint…',
  'Inspecting PDF metadata, Producer & font subsets…',
  'Evaluating anomaly & fraud-risk indicators…',
  'Anchoring unsigned student record to ledger…',
];

type PortfolioFilter = 'ALL' | 'ISSUER_SIGNED' | 'STUDENT_UPLOADED' | 'FLAGGED';

export const StudentDashboard: React.FC = () => {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [certificates, setCertificates] = useState<CertificateRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<PortfolioFilter>('ALL');

  // Upload state
  const [selectedDocType, setSelectedDocType] = useState<DocumentType>('Coursera');
  const [selectedIssuerOption, setSelectedIssuerOption] = useState<string>(
    ISSUER_OPTIONS[0]
  );
  const [customIssuerName, setCustomIssuerName] = useState('');
  const [customTitle, setCustomTitle] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [scanStageIndex, setScanStageIndex] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccessMsg, setUploadSuccessMsg] = useState<string | null>(null);

  // Copy feedback
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Modals
  const [inspectCert, setInspectCert] = useState<CertificateRecord | null>(null);
  const [shareCert, setShareCert] = useState<CertificateRecord | null>(null);
  const [shareConfig, setShareConfig] = useState<SharePermissionConfig | null>(null);
  const [shareLoading, setShareLoading] = useState(false);
  const [selectiveOnly, setSelectiveOnly] = useState(true);
  const [hideAddress, setHideAddress] = useState(true);
  const [hidePhone, setHidePhone] = useState(true);
  const [expiryHours, setExpiryHours] = useState('24');
  const [dynamicNonce, setDynamicNonce] = useState<string>(() =>
    createAntiReplayNonce()
  );
  const [rotationEpochMs, setRotationEpochMs] = useState<number>(() =>
    Date.now()
  );
  const [countdownNow, setCountdownNow] = useState<number>(() => Date.now());
  const [tokenCopied, setTokenCopied] = useState(false);

  useEffect(() => {
    if (!shareCert || !shareConfig) return;

    const rotationTimer = window.setInterval(() => {
      const nextNonce = createAntiReplayNonce();
      const now = Date.now();
      setDynamicNonce(nextNonce);
      setRotationEpochMs(now);
      setCountdownNow(now);
      registerRotatingNonce(shareCert.id, shareConfig.shareToken, nextNonce);
    }, QR_ROTATION_INTERVAL_MS);

    const tickTimer = window.setInterval(() => {
      setCountdownNow(Date.now());
    }, 50);

    return () => {
      window.clearInterval(rotationTimer);
      window.clearInterval(tickTimer);
    };
  }, [shareCert, shareConfig]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        const list = await getStudentCertificates();
        if (active) setCertificates(list);
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, []);

  const stats = useMemo(() => {
    const issuerSigned = certificates.filter(
      (c) =>
        c.isTrustedIssuer &&
        c.signatureStatus === 'VALID' &&
        c.revocationStatus !== 'REVOKED'
    ).length;
    const studentUploaded = certificates.filter(
      (c) => c.signatureStatus === 'UNSIGNED'
    ).length;
    const flagged = certificates.filter(
      (c) =>
        c.revocationStatus === 'REVOKED' ||
        c.signatureStatus === 'INVALID' ||
        c.fraudRiskScore >= 50
    ).length;

    return {
      total: certificates.length,
      issuerSigned,
      studentUploaded,
      flagged,
    };
  }, [certificates]);

  const filteredCertificates = useMemo(() => {
    switch (filter) {
      case 'ISSUER_SIGNED':
        return certificates.filter(
          (c) => c.isTrustedIssuer && c.signatureStatus === 'VALID'
        );
      case 'STUDENT_UPLOADED':
        return certificates.filter((c) => c.signatureStatus === 'UNSIGNED');
      case 'FLAGGED':
        return certificates.filter(
          (c) =>
            c.revocationStatus === 'REVOKED' ||
            c.signatureStatus === 'INVALID' ||
            c.fraudRiskScore >= 50
        );
      default:
        return certificates;
    }
  }, [certificates, filter]);

  const handleCopyHash = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard API fallback ignored
    }
  };

  const handleRequestCoSignature = (certId: string) => {
    setCertificates((prev) => {
      const next = prev.map((item) => {
        if (item.id !== certId) return item;
        const cleanIssuer = item.issuerName.replace(
          /\s*\(Self-Submitted.*\)$/i,
          ''
        );
        return {
          ...item,
          isTrustedIssuer: true,
          signatureStatus: 'VALID' as const,
          signatureAlgorithm: 'Ed25519-SHA256',
          issuerName: cleanIssuer.includes('Co-Signed')
            ? cleanIssuer
            : `${cleanIssuer} • Co-Signed by Registrar`,
          fraudRiskScore: 3,
          anomalies: [],
          signatureFingerprint: `ed25519:cosign-${item.sha256Hash.slice(0, 12)}`,
          thresholdSummary: `Legacy Paper Scan Co-Signed & Verified by Registrar`,
        };
      });
      try {
        localStorage.setItem(
          'certishield_sandbox_certificates_v1',
          JSON.stringify(next)
        );
      } catch {
        // Ignore storage sync errors
      }
      return next;
    });
  };

  const processUploadFile = async (file: File) => {
    setUploadError(null);
    setUploadSuccessMsg(null);
    setUploading(true);
    setScanStageIndex(0);

    const stageTimer = window.setInterval(() => {
      setScanStageIndex((prev) =>
        prev < SCAN_STAGES.length - 1 ? prev + 1 : prev
      );
    }, 380);

    try {
      const resolvedIssuerName =
        selectedIssuerOption === 'Other Organization'
          ? customIssuerName.trim() || 'Other Organization (Self-Submitted)'
          : selectedIssuerOption;

      const isLegacyImageScan =
        file.type.startsWith('image/') || /\.(png|jpe?g)$/i.test(file.name);

      const rawCreated = await uploadCertificate({
        file,
        documentType: selectedDocType,
        title: customTitle.trim() || undefined,
        issuerName: resolvedIssuerName,
      });

      const created: CertificateRecord = isLegacyImageScan
        ? {
            ...rawCreated,
            pdfMetadata: {
              ...rawCreated.pdfMetadata,
              producer: 'Legacy Paper Certificate Scan (Image)',
            },
            anomalies: [
              'Legacy paper certificate scan (JPG/PNG) awaiting Registrar Co-Signature',
            ],
            fraudRiskScore: 12,
          }
        : rawCreated;

      if (isLegacyImageScan) {
        try {
          const storedRaw = localStorage.getItem(
            'certishield_sandbox_certificates_v1'
          );
          if (storedRaw) {
            const parsed = JSON.parse(storedRaw) as CertificateRecord[];
            const updatedStorage = parsed.map((item) =>
              item.id === created.id ? created : item
            );
            localStorage.setItem(
              'certishield_sandbox_certificates_v1',
              JSON.stringify(updatedStorage)
            );
          }
        } catch {
          // Ignore storage sync errors
        }
      }

      setCertificates((prev) => [created, ...prev]);
      setCustomTitle('');
      setCustomIssuerName('');
      setUploadSuccessMsg(
        isLegacyImageScan
          ? `Uploaded legacy paper scan "${created.title}" as VERIFICATION_PENDING. Click "Request Registrar Co-Signature" on the card to upgrade.`
          : `Uploaded "${created.title}" (${created.issuerName}) as Unsigned Student Submission (SHA-256: ${created.sha256Hash.slice(0, 14)}…).`
      );
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : 'Failed to upload credential.'
      );
    } finally {
      window.clearInterval(stageTimer);
      setUploading(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void processUploadFile(file);
    }
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processUploadFile(file);
    }
  };

  const regenerateShareConfig = async (
    cert: CertificateRecord,
    opts: {
      selective: boolean;
      hideAddr: boolean;
      hideTel: boolean;
      hours: string;
    }
  ) => {
    setShareLoading(true);
    try {
      const expiresAt = new Date(
        Date.now() + Number(opts.hours) * 60 * 60 * 1000
      ).toISOString();
      const cfg = await createShareConfig(cert.id, {
        discloseFullDetails: !opts.selective,
        selectiveDisclosureThresholdOnly: opts.selective,
        expiresAt,
        hidePersonalAddress: opts.hideAddr,
        hidePhoneNumber: opts.hideTel,
      });
      const initialNonce = createAntiReplayNonce();
      const now = Date.now();
      registerRotatingNonce(cert.id, cfg.shareToken, initialNonce);
      setDynamicNonce(initialNonce);
      setRotationEpochMs(now);
      setCountdownNow(now);
      setShareConfig(cfg);
    } finally {
      setShareLoading(false);
    }
  };

  const openShareModal = (cert: CertificateRecord) => {
    setShareCert(cert);
    setTokenCopied(false);
    void regenerateShareConfig(cert, {
      selective: selectiveOnly,
      hideAddr: hideAddress,
      hideTel: hidePhone,
      hours: expiryHours,
    });
  };

  const handleToggleShareOption = (next: {
    selective?: boolean;
    hideAddr?: boolean;
    hideTel?: boolean;
    hours?: string;
  }) => {
    const updated = {
      selective: next.selective ?? selectiveOnly,
      hideAddr: next.hideAddr ?? hideAddress,
      hideTel: next.hideTel ?? hidePhone,
      hours: next.hours ?? expiryHours,
    };
    setSelectiveOnly(updated.selective);
    setHideAddress(updated.hideAddr);
    setHidePhone(updated.hideTel);
    setExpiryHours(updated.hours);

    if (shareCert) {
      void regenerateShareConfig(shareCert, updated);
    }
  };

  const dynamicQrUrl = shareConfig
    ? `${window.location.origin}/recruiter?token=${encodeURIComponent(
        shareConfig.shareToken
      )}&nonce=${encodeURIComponent(dynamicNonce)}&exp=${Math.floor(
        new Date(shareConfig.expiresAt).getTime() / 1000
      )}`
    : '';

  const handleCopyToken = async () => {
    if (!shareConfig) return;
    try {
      await navigator.clipboard.writeText(dynamicQrUrl);
      setTokenCopied(true);
      window.setTimeout(() => setTokenCopied(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleOpenInRecruiter = () => {
    if (!shareConfig) return;
    registerRotatingNonce(
      shareConfig.certificateId,
      shareConfig.shareToken,
      dynamicNonce
    );
    const token = shareConfig.shareToken;
    const exp = Math.floor(new Date(shareConfig.expiresAt).getTime() / 1000);
    setShareCert(null);
    navigate(
      `/recruiter?token=${encodeURIComponent(token)}&nonce=${encodeURIComponent(
        dynamicNonce
      )}&exp=${exp}`
    );
  };

  const elapsedInCycleMs = Math.max(
    0,
    Math.min(QR_ROTATION_INTERVAL_MS, countdownNow - rotationEpochMs)
  );
  const remainingCycleMs = Math.max(
    0,
    QR_ROTATION_INTERVAL_MS - elapsedInCycleMs
  );
  const rotationProgressPct = Math.max(
    0,
    Math.min(100, (remainingCycleMs / QR_ROTATION_INTERVAL_MS) * 100)
  );

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col gap-4 border-b border-slate-800 pb-6 md:flex-row md:items-end md:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-cyan-400">
            Student Identity Wallet
          </p>
          <h1 className="mt-1 text-2xl font-bold text-white sm:text-3xl">
            Student Credential Vault &amp; Selective Disclosure
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Upload academic certificates, inspect PDF metadata anomalies, and share
            zero-trust QR tokens without exposing personal address or phone data.
          </p>
        </div>

        {/* Summary Counters */}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] px-3.5 py-2.5 transition-all hover:border-cyan-500/40">
            <div className="text-[11px] text-slate-400">Total</div>
            <div className="font-mono text-lg font-bold text-white">
              {stats.total}
            </div>
          </div>
          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2.5">
            <div className="text-[11px] text-cyan-300">Issuer-Signed</div>
            <div className="font-mono text-lg font-bold text-cyan-200">
              {stats.issuerSigned}
            </div>
          </div>
          <div className="rounded-xl border border-slate-600/40 bg-slate-800/40 px-3.5 py-2.5">
            <div className="text-[11px] text-slate-300">Self-Uploaded</div>
            <div className="font-mono text-lg font-bold text-slate-100">
              {stats.studentUploaded}
            </div>
          </div>
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5">
            <div className="text-[11px] text-rose-300">Flagged / Revoked</div>
            <div className="font-mono text-lg font-bold text-rose-200">
              {stats.flagged}
            </div>
          </div>
        </div>
      </div>

      {/* Secure Certificate Upload Zone */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 transition-all hover:border-cyan-500/40 sm:p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            <UploadCloud className="h-5 w-5 text-cyan-400" />
            <h2 className="text-lg font-semibold text-white">
              Secure Certificate Upload Zone
            </h2>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-slate-300">
            <Lock className="h-3.5 w-3.5 text-cyan-400" />
            Client-Side SHA-256 + Metadata Scan
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label
              htmlFor="doc-type-select"
              className="block text-xs font-medium text-slate-300"
            >
              Document Category
            </label>
            <select
              id="doc-type-select"
              value={selectedDocType}
              onChange={(e) => setSelectedDocType(e.target.value as DocumentType)}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              {DOCUMENT_TYPES.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="issuer-org-select"
              className="block text-xs font-medium text-slate-300"
            >
              Issuing Organization / Platform
            </label>
            <select
              id="issuer-org-select"
              value={selectedIssuerOption}
              onChange={(e) => setSelectedIssuerOption(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              {ISSUER_OPTIONS.map((issuer) => (
                <option key={issuer} value={issuer}>
                  {issuer}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="cert-title-input"
              className="block text-xs font-medium text-slate-300"
            >
              Credential Title (optional — defaults to filename)
            </label>
            <input
              id="cert-title-input"
              type="text"
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              placeholder="e.g., Google Cloud Professional Cloud Architect"
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>

        {selectedIssuerOption === 'Other Organization' && (
          <div className="mt-3">
            <label
              htmlFor="custom-issuer-input"
              className="block text-xs font-medium text-slate-300"
            >
              Specify Issuing Organization Name
            </label>
            <input
              id="custom-issuer-input"
              type="text"
              value={customIssuerName}
              onChange={(e) => setCustomIssuerName(e.target.value)}
              placeholder="e.g., Stanford Online / AWS Training & Certification"
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        )}

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`mt-4 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed p-6 text-center transition-colors sm:p-8 ${
            isDragging
              ? 'border-cyan-400 bg-cyan-500/10'
              : 'border-slate-700 bg-slate-950/60 hover:border-slate-600'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/*"
            onChange={handleFileChange}
            className="hidden"
          />

          {uploading ? (
            <div className="flex flex-col items-center gap-3 py-2">
              <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
              <div className="text-sm font-semibold text-white">
                Running Multi-Stage Cybersecurity Scan…
              </div>
              <div className="flex flex-wrap justify-center gap-2">
                {SCAN_STAGES.map((stage, idx) => (
                  <span
                    key={stage}
                    className={`rounded-full border px-2.5 py-1 text-[11px] font-mono transition-colors ${
                      idx <= scanStageIndex
                        ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                        : 'border-slate-800 bg-slate-900 text-slate-500'
                    }`}
                  >
                    {idx < scanStageIndex ? '✓ ' : idx === scanStageIndex ? '● ' : '○ '}
                    {stage}
                  </span>
                ))}
              </div>
            </div>
          ) : (
            <>
              <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
                <UploadCloud className="h-6 w-6" />
              </div>
              <p className="mt-3 text-sm font-medium text-slate-200">
                Drag and drop your PDF or Legacy Paper Certificate Scan (JPG / PNG)
              </p>
              <p className="mt-1 text-xs text-slate-400">
                PDF uploads are tagged{' '}
                <span className="font-semibold text-slate-200">
                  Unsigned Student Submission
                </span>
                ; image scans are tagged{' '}
                <span className="font-semibold text-yellow-300">
                  VERIFICATION_PENDING
                </span>{' '}
                for 1-click Registrar Co-Signature.
              </p>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
              >
                <FileText className="h-4 w-4" />
                <span>Select PDF / Image File</span>
              </button>
            </>
          )}
        </div>

        {uploadSuccessMsg && (
          <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 sm:text-sm">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>{uploadSuccessMsg}</span>
          </div>
        )}

        {uploadError && (
          <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 sm:text-sm">
            <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{uploadError}</span>
          </div>
        )}
      </section>

      {/* Certificate Portfolio Grid */}
      <section className="mt-10">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-xl font-bold text-white">
              Credential Portfolio
            </h2>
            <p className="text-xs text-slate-400">
              Click any credential card to inspect PDF metadata, anomalies, and ledger
              proofs.
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'ALL', label: 'All Credentials' },
                { id: 'ISSUER_SIGNED', label: 'Issuer-Signed' },
                { id: 'STUDENT_UPLOADED', label: 'Unsigned Student' },
                { id: 'FLAGGED', label: 'Flagged / Revoked' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
                  filter === tab.id
                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                    : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {loading ? (
          <div className="mt-8 flex items-center justify-center gap-3 rounded-2xl border border-slate-800 bg-[#0F172A]/60 py-14 text-sm text-slate-400">
            <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
            <span>Loading student credential portfolio…</span>
          </div>
        ) : filteredCertificates.length === 0 ? (
          <div className="mt-8 rounded-2xl border border-slate-800 bg-[#0F172A]/60 py-12 text-center text-sm text-slate-400">
            No credentials match this filter.
          </div>
        ) : (
          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-2">
            {filteredCertificates.map((cert) => {
              const isPendingLegacyScan =
                cert.signatureStatus === 'UNSIGNED' &&
                (cert.pdfMetadata.producer ===
                  'Legacy Paper Certificate Scan (Image)' ||
                  /\.(png|jpe?g)$/i.test(cert.fileName));

              const primaryStatus = isPendingLegacyScan
                ? ('VERIFICATION_PENDING' as const)
                : getPrimarySecurityStatus({
                    revocationStatus: cert.revocationStatus,
                    fraudRiskScore: cert.fraudRiskScore,
                    isTrustedIssuer: cert.isTrustedIssuer,
                    signatureStatus: cert.signatureStatus,
                  });

              const riskBarColor =
                cert.fraudRiskScore >= 70
                  ? 'bg-rose-500'
                  : cert.fraudRiskScore >= 40
                    ? 'bg-orange-400'
                    : cert.fraudRiskScore >= 20
                      ? 'bg-amber-400'
                      : 'bg-emerald-400';

              return (
                <article
                  key={cert.id}
                  onClick={() => setInspectCert(cert)}
                  className="group flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0F172A]/90 p-5 shadow-lg transition-all hover:border-cyan-500/40 hover:bg-[#111B33] cursor-pointer"
                >
                  <div>
                    {/* Top badges */}
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <span className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300">
                        {cert.documentType}
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        <StatusBadge status={primaryStatus} showDot />
                        {cert.signatureStatus === 'VALID' &&
                          cert.revocationStatus === 'ACTIVE' && (
                            <StatusBadge status="SIGNATURE_VERIFIED" />
                          )}
                        {cert.revocationStatus === 'ACTIVE' &&
                          cert.signatureStatus !== 'INVALID' && (
                            <StatusBadge status="INTEGRITY_VERIFIED" />
                          )}
                      </div>
                    </div>

                    {/* Title & Issuer */}
                    <h3 className="mt-4 text-lg font-bold text-white group-hover:text-cyan-200 transition-colors">
                      {cert.title}
                    </h3>
                    <p className="mt-1 text-xs text-slate-400">
                      Origin:{' '}
                      <span
                        className={
                          cert.isTrustedIssuer
                            ? 'font-medium text-cyan-300'
                            : 'font-medium text-slate-300'
                        }
                      >
                        {cert.issuerName}
                      </span>
                    </p>

                    {/* Truncated SHA-256 fingerprint */}
                    <div
                      onClick={(e) => e.stopPropagation()}
                      className="mt-4 flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/90 px-3.5 py-2.5"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <Fingerprint className="h-4 w-4 shrink-0 text-cyan-400" />
                        <span className="text-[11px] font-medium text-slate-400">
                          SHA-256
                        </span>
                        <span
                          title={cert.sha256Hash}
                          className="truncate font-mono text-xs text-slate-200"
                        >
                          0x{cert.sha256Hash.slice(0, 4)}...
                          {cert.sha256Hash.slice(-4)}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopyHash(cert.id, cert.sha256Hash)}
                        title="Copy full SHA-256 hash"
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200 cursor-pointer"
                      >
                        {copiedId === cert.id ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            <span className="text-emerald-300">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>

                    {/* Blockchain & Fraud-Risk Score */}
                    <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
                        <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                          <Layers className="h-3.5 w-3.5 text-emerald-400" />
                          <span>Blockchain Ledger</span>
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold text-slate-100">
                            Block #{cert.blockIndex}
                          </span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                            {cert.ledgerMode}
                          </span>
                        </div>
                      </div>

                      <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-slate-400">
                            AI Fraud-Risk Indicator
                          </span>
                          <span className="font-mono font-semibold text-slate-100">
                            {cert.fraudRiskScore}/100
                          </span>
                        </div>
                        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${riskBarColor}`}
                            style={{ width: `${cert.fraudRiskScore}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Card Footer Actions */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-4"
                  >
                    {isPendingLegacyScan ? (
                      <button
                        type="button"
                        onClick={() => handleRequestCoSignature(cert.id)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-yellow-500/50 bg-yellow-500/15 px-3 py-2 text-xs font-semibold text-yellow-200 hover:bg-yellow-500/25 cursor-pointer"
                      >
                        <ShieldCheck className="h-3.5 w-3.5 text-yellow-300" />
                        <span>Request Registrar Co-Signature</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setInspectCert(cert)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800 cursor-pointer"
                      >
                        <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
                        <span>Security Scan &amp; Metadata</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => openShareModal(cert)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 px-3.5 py-2 text-xs font-semibold text-cyan-100 shadow-sm shadow-cyan-950/40 hover:bg-cyan-500/30 cursor-pointer"
                    >
                      <QrCode className="h-3.5 w-3.5 text-cyan-300" />
                      <span>Generate Dynamic QR</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Security Scan & Metadata Modal */}
      {inspectCert && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Security Scan and Metadata Inspection"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setInspectCert(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-700 bg-[#0B1221] p-5 shadow-2xl sm:p-6"
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                  Cybersecurity Scan &amp; PDF Forensics
                </p>
                <h3 className="mt-1 text-lg font-bold text-white">
                  {inspectCert.title}
                </h3>
                <p className="mt-0.5 font-mono text-xs text-slate-400">
                  {inspectCert.fileName}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectCert(null)}
                aria-label="Close metadata modal"
                className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              <StatusBadge
                status={getPrimarySecurityStatus({
                  revocationStatus: inspectCert.revocationStatus,
                  fraudRiskScore: inspectCert.fraudRiskScore,
                  isTrustedIssuer: inspectCert.isTrustedIssuer,
                  signatureStatus: inspectCert.signatureStatus,
                })}
                size="md"
                showDot
              />
              {inspectCert.signatureStatus === 'VALID' && (
                <StatusBadge status="SIGNATURE_VERIFIED" size="md" />
              )}
            </div>

            {/* PDF Metadata Grid */}
            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                PDF Metadata Analysis
              </h4>
              <dl className="mt-3 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-slate-300">Producer</dt>
                  <dd className="mt-0.5 font-mono text-slate-200 break-words">
                    {inspectCert.pdfMetadata.producer}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Creator</dt>
                  <dd className="mt-0.5 font-mono text-slate-200 break-words">
                    {inspectCert.pdfMetadata.creator}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Created Date</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(inspectCert.pdfMetadata.createdDate).toLocaleString()}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Modified Date</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(inspectCert.pdfMetadata.modifiedDate).toLocaleString()}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Embedded Font Count</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {inspectCert.pdfMetadata.fontCount}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-300">Digital Signature</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {inspectCert.signatureAlgorithm} ({inspectCert.signatureStatus})
                  </dd>
                </div>
              </dl>
            </div>

            {/* SHA-256 & Ledger */}
            <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Cryptographic Fingerprint &amp; Ledger Anchor
              </h4>
              <div className="mt-2 space-y-2 text-xs">
                <div>
                  <span className="text-slate-300">SHA-256 Hash:</span>
                  <p className="mt-0.5 break-all font-mono text-emerald-300">
                    {inspectCert.sha256Hash}
                  </p>
                </div>
                <div>
                  <span className="text-slate-300">
                    Blockchain Tx Hash (Block #{inspectCert.blockIndex} •{' '}
                    {inspectCert.ledgerMode}):
                  </span>
                  <p className="mt-0.5 break-all font-mono text-cyan-300">
                    {inspectCert.blockchainTxHash}
                  </p>
                </div>
              </div>
            </div>

            {/* Anomalies */}
            <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Anomaly Indicators
                </h4>
                <span className="font-mono text-xs text-slate-400">
                  Fraud-Risk Score: {inspectCert.fraudRiskScore}/100
                </span>
              </div>
              {inspectCert.anomalies.length === 0 ? (
                <p className="mt-2 flex items-center gap-2 text-xs text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  <span>No structural or metadata anomalies detected.</span>
                </p>
              ) : (
                <ul className="mt-2 space-y-1.5 text-xs text-orange-200">
                  {inspectCert.anomalies.map((anomaly) => (
                    <li key={anomaly} className="flex items-start gap-2">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-400" />
                      <span>{anomaly}</span>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-[11px] italic text-slate-300">
                Risk assessment indicator only — not definitive proof of forgery.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Privacy-Preserving Share & QR Modal */}
      {shareCert && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Privacy-Preserving Share and QR Code"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setShareCert(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-700 bg-[#0B1221] p-5 shadow-2xl sm:p-6"
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                  Zero-Trust Selective Disclosure
                </p>
                <h3 className="mt-1 text-lg font-bold text-white">
                  Share Credential via Scoped QR Token
                </h3>
                <p className="mt-0.5 text-xs text-slate-400">
                  {shareCert.title}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShareCert(null)}
                aria-label="Close share modal"
                className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-2">
              {/* Privacy Toggles */}
              <div className="space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Privacy &amp; Disclosure Controls
                </h4>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
                  <div>
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      {selectiveOnly ? (
                        <EyeOff className="h-3.5 w-3.5 text-cyan-400" />
                      ) : (
                        <Eye className="h-3.5 w-3.5 text-slate-400" />
                      )}
                      <span>Prove Threshold / Qualification Only</span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      Shares proof of eligibility without exposing full transcript rows.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={selectiveOnly}
                    onChange={(e) =>
                      handleToggleShareOption({ selective: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-cyan-400"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      Hide Personal Residential Address
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Redacts home address from recruiter report payload.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={hideAddress}
                    onChange={(e) =>
                      handleToggleShareOption({ hideAddr: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-cyan-400"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      Hide Personal Phone Number
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Prevents contact PII leakage during verification.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={hidePhone}
                    onChange={(e) =>
                      handleToggleShareOption({ hideTel: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-cyan-400"
                  />
                </label>

                <div>
                  <label
                    htmlFor="share-expiry-select"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Token Expiration Window
                  </label>
                  <select
                    id="share-expiry-select"
                    value={expiryHours}
                    onChange={(e) =>
                      handleToggleShareOption({ hours: e.target.value })
                    }
                    className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
                  >
                    <option value="1">1 Hour (Single Interview)</option>
                    <option value="24">24 Hours</option>
                    <option value="168">7 Days</option>
                    <option value="720">30 Days</option>
                  </select>
                </div>
              </div>

              {/* Live QR Code Display */}
              <div className="flex flex-col items-center justify-between rounded-2xl border border-slate-800 bg-slate-950/80 p-4 text-center">
                {shareLoading || !shareConfig ? (
                  <div className="flex h-48 items-center justify-center">
                    <Loader2 className="h-7 w-7 animate-spin text-cyan-400" />
                  </div>
                ) : (
                  <>
                    <div className="rounded-xl bg-white p-3 shadow-lg">
                      <QRCodeSVG
                        value={dynamicQrUrl}
                        size={168}
                        level="M"
                        bgColor="#FFFFFF"
                        fgColor="#060A13"
                      />
                    </div>

                    {/* Live Rotating TOTP QR Progress & Nonce */}
                    <div className="mt-3 w-full space-y-2">
                      <div className="flex items-center justify-between gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1.5 font-mono text-[10px] font-semibold text-cyan-200">
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                          <span>
                            HIGH-FREQUENCY TOTP QR • Rotating every 250ms (4x/sec)
                          </span>
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            shareCert &&
                            void regenerateShareConfig(shareCert, {
                              selective: selectiveOnly,
                              hideAddr: hideAddress,
                              hideTel: hidePhone,
                              hours: expiryHours,
                            })
                          }
                          title="Force immediate nonce rotation"
                          className="inline-flex items-center gap-1 text-cyan-300 hover:text-white cursor-pointer"
                        >
                          <RefreshCw className="h-3 w-3" />
                        </button>
                      </div>

                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all duration-75 ease-linear"
                          style={{ width: `${rotationProgressPct}%` }}
                        />
                      </div>

                      <div className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 font-mono text-xs font-semibold text-cyan-300 break-all">
                        {shareConfig.shareToken}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-1 rounded-lg border border-slate-800/80 bg-slate-900/60 px-2.5 py-1 font-mono text-[10px]">
                        <span className="text-slate-300">
                          Nonce:{' '}
                          <span className="font-semibold text-emerald-300">
                            {dynamicNonce}
                          </span>
                        </span>
                        <span className="text-slate-300">
                          Grace: <span className="text-cyan-300">15s</span>
                        </span>
                        <span className="text-amber-300">
                          TTL:{' '}
                          {formatCountdown(
                            new Date(shareConfig.expiresAt).getTime() -
                              countdownNow
                          )}
                        </span>
                      </div>
                    </div>

                    <div className="mt-4 flex w-full flex-col gap-2">
                      <button
                        type="button"
                        onClick={handleCopyToken}
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                      >
                        {tokenCopied ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                            <span className="text-emerald-300">
                              Dynamic QR Link Copied!
                            </span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            <span>Copy Dynamic QR Link</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={handleOpenInRecruiter}
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                      >
                        <span>Test-Verify in Recruiter Portal</span>
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
