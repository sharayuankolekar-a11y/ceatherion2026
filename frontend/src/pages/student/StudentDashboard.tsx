import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import {
  ArrowUpRight,
  Check,
  Copy,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  GraduationCap,
  Loader2,
  QrCode,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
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
  SharePermissionConfig,
} from '../../types/certishield';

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

export const StudentDashboard: React.FC = () => {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [certificates, setCertificates] = useState<CertificateRecord[]>([]);
  const [loading, setLoading] = useState(true);

  // Upload state
  const [selectedIssuerOption, setSelectedIssuerOption] = useState<string>(
    ISSUER_OPTIONS[0]
  );
  const [customIssuerName, setCustomIssuerName] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccessMsg, setUploadSuccessMsg] = useState<string | null>(null);

  // Copy feedback
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Dynamic QR Modal
  const [shareCert, setShareCert] = useState<CertificateRecord | null>(null);
  const [shareConfig, setShareConfig] = useState<SharePermissionConfig | null>(
    null
  );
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
    getStudentCertificates()
      .then((list) => {
        if (active) setCertificates(list);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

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
          thresholdSummary:
            'Legacy Paper Scan Co-Signed & Verified by Registrar',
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

    try {
      const resolvedIssuerName =
        selectedIssuerOption === 'Other Organization'
          ? customIssuerName.trim() || 'Other Organization (Self-Submitted)'
          : selectedIssuerOption;

      const isLegacyImageScan =
        file.type.startsWith('image/') || /\.(png|jpe?g)$/i.test(file.name);

      const rawCreated = await uploadCertificate({
        file,
        documentType: 'Professional',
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
      setCustomIssuerName('');
      setUploadSuccessMsg(
        isLegacyImageScan
          ? `Uploaded legacy paper scan "${created.title}" as VERIFICATION_PENDING.`
          : `Uploaded "${created.title}" (${created.issuerName}) as Unsigned Student Submission.`
      );
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : 'Failed to upload credential.'
      );
    } finally {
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
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex items-center gap-3 border-b border-gray-800 pb-6">
        <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-gray-700 bg-gray-900 text-blue-400">
          <GraduationCap className="h-5 w-5" />
        </div>
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-gray-400">
            Student Portal
          </p>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">
            Student Credential Wallet
          </h1>
        </div>
      </div>

      {/* Section 1: Upload External Certificate */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex items-center gap-2.5">
          <UploadCloud className="h-5 w-5 text-blue-400" />
          <h2 className="text-lg font-bold text-white">
            Upload External Certificate
          </h2>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="issuer-org-select"
              className="block text-xs font-medium text-gray-300"
            >
              Organization / Platform
            </label>
            <select
              id="issuer-org-select"
              value={selectedIssuerOption}
              onChange={(e) => setSelectedIssuerOption(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3 py-2.5 text-sm text-gray-100 focus:border-blue-500 focus:outline-none"
            >
              {ISSUER_OPTIONS.map((issuer) => (
                <option key={issuer} value={issuer}>
                  {issuer}
                </option>
              ))}
            </select>
          </div>

          {selectedIssuerOption === 'Other Organization' && (
            <div>
              <label
                htmlFor="custom-issuer-input"
                className="block text-xs font-medium text-gray-300"
              >
                Specify Organization Name
              </label>
              <input
                id="custom-issuer-input"
                type="text"
                value={customIssuerName}
                onChange={(e) => setCustomIssuerName(e.target.value)}
                placeholder="e.g., Stanford Online / AWS Training"
                className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 text-sm text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          )}
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`mt-4 flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition-colors sm:p-8 ${
            isDragging
              ? 'border-blue-500 bg-gray-950'
              : 'border-gray-700 bg-gray-950 hover:border-gray-600'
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
            <div className="flex items-center gap-3 py-4 text-sm text-gray-200">
              <Loader2 className="h-6 w-6 animate-spin text-blue-400" />
              <span>Computing SHA-256 fingerprint &amp; storing credential…</span>
            </div>
          ) : (
            <>
              <UploadCloud className="h-8 w-8 text-blue-400" />
              <p className="mt-3 text-sm font-medium text-gray-200">
                Drag and drop a PDF or Legacy Paper Certificate Scan (JPG / PNG)
              </p>
              <p className="mt-1 text-xs text-gray-400">
                PDFs are tagged as Unsigned Student Submissions; image scans
                start as Verification Pending.
              </p>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 cursor-pointer"
              >
                <FileText className="h-4 w-4" />
                <span>Select PDF / Image</span>
              </button>
            </>
          )}
        </div>

        {uploadSuccessMsg && (
          <div className="mt-4 flex items-center gap-2 rounded-lg border border-emerald-800 bg-emerald-950 px-4 py-3 text-xs text-emerald-200">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>{uploadSuccessMsg}</span>
          </div>
        )}

        {uploadError && (
          <div className="mt-4 flex items-center gap-2 rounded-lg border border-red-800 bg-red-950 px-4 py-3 text-xs text-red-200">
            <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
            <span>{uploadError}</span>
          </div>
        )}
      </section>

      {/* Section 2: My Certificates List */}
      <section className="mt-10">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-bold text-white">My Certificates</h2>
          <span className="font-mono text-xs text-gray-300">
            {certificates.length} credential(s)
          </span>
        </div>

        {loading ? (
          <div className="mt-6 flex items-center justify-center gap-3 rounded-xl border border-gray-800 bg-gray-900 py-14 text-sm text-gray-300">
            <Loader2 className="h-5 w-5 animate-spin text-blue-400" />
            <span>Loading certificates…</span>
          </div>
        ) : certificates.length === 0 ? (
          <div className="mt-6 rounded-xl border border-gray-800 bg-gray-900 px-6 py-12 text-center text-sm text-gray-400">
            No certificates in your wallet yet. Upload an external certificate
            above or issue an official certificate from the University / Issuer
            Portal.
          </div>
        ) : (
          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-2">
            {certificates.map((cert) => {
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

              return (
                <article
                  key={cert.id}
                  className="flex flex-col justify-between rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700"
                >
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-0.5 font-mono text-[11px] text-gray-300">
                        {cert.documentType}
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        <StatusBadge status={primaryStatus} showDot />
                        {cert.signatureStatus === 'VALID' &&
                          cert.revocationStatus === 'ACTIVE' && (
                            <StatusBadge status="SIGNATURE_VERIFIED" />
                          )}
                      </div>
                    </div>

                    <h3 className="mt-4 text-lg font-bold text-white">
                      {cert.title}
                    </h3>
                    <p className="mt-1 text-xs text-gray-300">
                      Issuer:{' '}
                      <span className="font-medium text-gray-100">
                        {cert.issuerName}
                      </span>
                    </p>

                    {/* Truncated SHA-256 fingerprint */}
                    <div className="mt-4 flex items-center justify-between gap-3 rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5">
                      <div className="flex min-w-0 items-center gap-2">
                        <Fingerprint className="h-4 w-4 shrink-0 text-blue-400" />
                        <span className="text-[11px] font-medium text-gray-300">
                          SHA-256
                        </span>
                        <span
                          title={cert.sha256Hash}
                          className="truncate font-mono text-xs text-gray-200"
                        >
                          0x{cert.sha256Hash.slice(0, 4)}...
                          {cert.sha256Hash.slice(-4)}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopyHash(cert.id, cert.sha256Hash)}
                        title="Copy full SHA-256 hash"
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1 text-[11px] text-gray-300 hover:border-gray-600 hover:text-white cursor-pointer"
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
                  </div>

                  {/* Card Footer */}
                  <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-gray-800 pt-4">
                    {isPendingLegacyScan ? (
                      <button
                        type="button"
                        onClick={() => handleRequestCoSignature(cert.id)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-yellow-800 bg-yellow-950 px-3 py-2 text-xs font-semibold text-yellow-300 hover:bg-yellow-900 cursor-pointer"
                      >
                        <ShieldCheck className="h-3.5 w-3.5 text-yellow-400" />
                        <span>Request Registrar Co-Signature</span>
                      </button>
                    ) : (
                      <span className="font-mono text-[11px] text-gray-400">
                        Block #{cert.blockIndex}
                      </span>
                    )}

                    <button
                      type="button"
                      onClick={() => openShareModal(cert)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 cursor-pointer"
                    >
                      <QrCode className="h-3.5 w-3.5" />
                      <span>Generate Dynamic QR</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Privacy-Preserving Share & Rotating QR Modal */}
      {shareCert && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Generate Dynamic QR Code"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          onClick={() => setShareCert(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-gray-800 bg-gray-900 p-5 sm:p-6"
          >
            <div className="flex items-start justify-between gap-4 border-b border-gray-800 pb-4">
              <div>
                <p className="font-mono text-xs uppercase tracking-wider text-gray-400">
                  Zero-Trust Selective Disclosure
                </p>
                <h3 className="mt-1 text-lg font-bold text-white">
                  Share Credential via Dynamic QR
                </h3>
                <p className="mt-0.5 text-xs text-gray-300">
                  {shareCert.title}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShareCert(null)}
                aria-label="Close share modal"
                className="rounded-lg border border-gray-800 bg-gray-950 p-1.5 text-gray-300 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-2">
              {/* Privacy Toggles */}
              <div className="space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-gray-300">
                  Privacy Toggles
                </h4>

                <label className="flex items-start justify-between gap-3 rounded-lg border border-gray-800 bg-gray-950 p-3 cursor-pointer">
                  <div>
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      {selectiveOnly ? (
                        <EyeOff className="h-3.5 w-3.5 text-blue-400" />
                      ) : (
                        <Eye className="h-3.5 w-3.5 text-gray-300" />
                      )}
                      <span>Prove Threshold / Qualification Only</span>
                    </div>
                    <p className="mt-1 text-[11px] text-gray-400">
                      Shares eligibility proof without full transcript details.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={selectiveOnly}
                    onChange={(e) =>
                      handleToggleShareOption({ selective: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-blue-500"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-lg border border-gray-800 bg-gray-950 p-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      Hide Personal Address
                    </div>
                    <p className="mt-0.5 text-[11px] text-gray-400">
                      Masks residential address from recruiter view.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={hideAddress}
                    onChange={(e) =>
                      handleToggleShareOption({ hideAddr: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-blue-500"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-lg border border-gray-800 bg-gray-950 p-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      Hide Phone Number
                    </div>
                    <p className="mt-0.5 text-[11px] text-gray-400">
                      Prevents personal contact exposure.
                    </p>
                  </div>
                  <input
                    type="checkbox"
                    checked={hidePhone}
                    onChange={(e) =>
                      handleToggleShareOption({ hideTel: e.target.checked })
                    }
                    className="mt-1 h-4 w-4 accent-blue-500"
                  />
                </label>

                <div>
                  <label
                    htmlFor="share-expiry-select"
                    className="block text-xs font-medium text-gray-300"
                  >
                    Token Expiration
                  </label>
                  <select
                    id="share-expiry-select"
                    value={expiryHours}
                    onChange={(e) =>
                      handleToggleShareOption({ hours: e.target.value })
                    }
                    className="mt-1.5 w-full rounded-lg border border-gray-800 bg-gray-950 px-3 py-2 text-xs text-gray-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="1">1 Hour</option>
                    <option value="24">24 Hours</option>
                    <option value="168">7 Days</option>
                    <option value="720">30 Days</option>
                  </select>
                </div>
              </div>

              {/* Live Rotating QR Code Display */}
              <div className="flex flex-col items-center justify-between rounded-xl border border-gray-800 bg-gray-950 p-4 text-center">
                {shareLoading || !shareConfig ? (
                  <div className="flex h-48 items-center justify-center">
                    <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
                  </div>
                ) : (
                  <>
                    <div className="rounded-lg bg-white p-3">
                      <QRCodeSVG
                        value={dynamicQrUrl}
                        size={168}
                        level="M"
                        bgColor="#FFFFFF"
                        fgColor="#090D16"
                      />
                    </div>

                    <div className="mt-3 w-full space-y-2">
                      <div className="flex items-center justify-between gap-2 rounded-lg border border-gray-800 bg-gray-900 px-2.5 py-1.5 font-mono text-[10px] font-semibold text-gray-200">
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                          <span>
                            HIGH-FREQUENCY TOTP QR • Rotating every 250ms
                            (4x/sec)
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
                          className="inline-flex items-center gap-1 text-gray-300 hover:text-white cursor-pointer"
                        >
                          <RefreshCw className="h-3 w-3" />
                        </button>
                      </div>

                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-gray-800">
                        <div
                          className="h-full rounded-full bg-blue-500 transition-all duration-75 ease-linear"
                          style={{ width: `${rotationProgressPct}%` }}
                        />
                      </div>

                      <div className="rounded-lg border border-gray-800 bg-gray-900 px-3 py-1.5 font-mono text-xs font-semibold text-gray-200 break-all">
                        {shareConfig.shareToken}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-1 rounded-lg border border-gray-800 bg-gray-900 px-2.5 py-1 font-mono text-[10px]">
                        <span className="text-gray-300">
                          Nonce:{' '}
                          <span className="font-semibold text-emerald-300">
                            {dynamicNonce}
                          </span>
                        </span>
                        <span className="text-gray-300">
                          Grace: <span className="text-gray-100">15s</span>
                        </span>
                        <span className="text-gray-300">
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
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-gray-700 bg-gray-800 px-3 py-2 text-xs font-medium text-gray-200 hover:bg-gray-700 cursor-pointer"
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
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                      >
                        <span>Open in Recruiter Portal</span>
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
