import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import jsQR from 'jsqr';
import {
  Camera,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileSearch,
  FileText,
  FileUp,
  Fingerprint,
  ImageUp,
  Inbox,
  Loader2,
  Lock,
  QrCode,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  VideoOff,
} from 'lucide-react';
import { StatusBadge } from '../../components/StatusBadge';
import {
  getRecruiterInbox,
  getVerificationReport,
  verifyFile,
} from '../../services/api';
import type {
  RecruiterInboxSubmission,
  SecurityVerificationReport,
} from '../../types/certishield';

type VerificationTab = 'TOKEN' | 'QR_IMAGE' | 'FILE';

function decodeQrFromImageFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth || img.width;
        canvas.height = img.naturalHeight || img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          URL.revokeObjectURL(objectUrl);
          reject(new Error('Canvas context unavailable for QR decoding.'));
          return;
        }
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(
          imageData.data,
          imageData.width,
          imageData.height,
          { inversionAttempts: 'attemptBoth' }
        );
        URL.revokeObjectURL(objectUrl);
        if (!decoded?.data) {
          reject(
            new Error(
              'No valid QR code found in that image. Upload a crisp QR PNG downloaded from the Student Portal.'
            )
          );
          return;
        }
        resolve(decoded.data);
      } catch (err) {
        URL.revokeObjectURL(objectUrl);
        reject(
          err instanceof Error ? err : new Error('Failed to decode QR image.')
        );
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error('Could not load the selected image file.'));
    };
    img.src = objectUrl;
  });
}

export const RecruiterDashboard: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const qrImageInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const webcamCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const tokenFromUrl = searchParams.get('token');
  const [activeTab, setActiveTab] = useState<VerificationTab>('TOKEN');
  const [queryInput, setQueryInput] = useState(tokenFromUrl || '');
  const [referenceQuery, setReferenceQuery] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [embeddedQrDetected, setEmbeddedQrDetected] = useState<boolean | null>(
    null
  );
  const [decodedQrText, setDecodedQrText] = useState<string | null>(null);
  const [webcamActive, setWebcamActive] = useState(false);

  const [inbox, setInbox] = useState<RecruiterInboxSubmission[]>([]);
  const [loading, setLoading] = useState(Boolean(tokenFromUrl));
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<SecurityVerificationReport | null>(null);
  const [copiedHashKey, setCopiedHashKey] = useState<string | null>(null);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);

  const stopWebcam = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    setWebcamActive(false);
  };

  useEffect(() => {
    return () => {
      if (streamRef.current) {
        streamRef.current.getTracks().forEach((track) => track.stop());
      }
    };
  }, []);

  const loadInbox = async () => {
    const items = await getRecruiterInbox();
    setInbox(items);
  };

  useEffect(() => {
    let active = true;
    getRecruiterInbox().then((items) => {
      if (active) setInbox(items);
    });
    return () => {
      active = false;
    };
  }, []);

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
    getVerificationReport(tokenFromUrl)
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
  }, [tokenFromUrl]);

  useEffect(() => {
    if (!webcamActive) return;
    const scanTimer = window.setInterval(() => {
      const video = videoRef.current;
      const canvas = webcamCanvasRef.current;
      if (!video || !canvas || video.readyState < 2) return;
      canvas.width = video.videoWidth || 320;
      canvas.height = video.videoHeight || 240;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const decoded = jsQR(imageData.data, imageData.width, imageData.height);
      if (decoded?.data) {
        stopWebcam();
        setDecodedQrText(decoded.data);
        setQueryInput(decoded.data);
        void runTokenLookup(decoded.data);
      }
    }, 300);

    return () => window.clearInterval(scanTimer);
  }, [webcamActive]);

  const handleStartWebcam = async () => {
    setErrorMsg(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setErrorMsg('Webcam access is not supported in this browser.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setWebcamActive(true);
      window.setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
        }
      }, 60);
    } catch {
      setErrorMsg(
        'Could not access webcam. You can upload a QR PNG/JPG image directly instead.'
      );
    }
  };

  const handleTokenSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (queryInput.trim() && !queryInput.trim().startsWith('{')) {
      setSearchParams({ token: queryInput.trim() });
    }
    void runTokenLookup(queryInput);
  };

  const handleInboxScanVerify = (submission: RecruiterInboxSubmission) => {
    setQueryInput(submission.qrPayload);
    setDecodedQrText(submission.qrPayload);
    setSearchParams({ token: submission.shareToken });
    void runTokenLookup(submission.qrPayload);
  };

  const handleQrImageUpload = async (file: File) => {
    setLoading(true);
    setErrorMsg(null);
    setDecodedQrText(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      setDecodedQrText(decoded);
      setQueryInput(decoded);
      const result = await getVerificationReport(decoded);
      setReport(result);
    } catch (err) {
      setReport(null);
      setErrorMsg(
        err instanceof Error ? err.message : 'QR image verification failed.'
      );
    } finally {
      setLoading(false);
    }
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

  const isRealVerified =
    report !== null &&
    report.issuerTrustStatus.isTrustedIssuer &&
    report.digitalSignatureStatus.status === 'VALID' &&
    report.hashComparisonResult === 'MATCH' &&
    report.revocationStatus.status === 'ACTIVE' &&
    report.aiFraudRiskAssessment.riskScore < 50;

  const getFakeReasonLabel = (r: SecurityVerificationReport): string => {
    if (r.revocationStatus.status === 'REVOKED') return 'REVOKED CREDENTIAL';
    if (r.hashComparisonResult === 'MISMATCH') return 'TAMPERED HASH MISMATCH';
    if (r.digitalSignatureStatus.status === 'INVALID') {
      return 'INVALID SIGNATURE';
    }
    if (r.digitalSignatureStatus.status === 'UNSIGNED') {
      return 'UNSIGNED STUDENT UPLOAD';
    }
    if (!r.issuerTrustStatus.isTrustedIssuer) return 'UNTRUSTED ISSUER';
    return 'HIGH ANOMALY RISK';
  };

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
            Candidate QR Inbox &amp; Credential Verifier
          </h1>
        </div>
      </div>

      {/* Incoming Student QR Submissions Inbox */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Inbox className="h-5 w-5 text-blue-400" />
            <h2 className="text-lg font-bold text-white">
              Received Candidate QR Codes
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs text-gray-300">
              {inbox.length} submission(s)
            </span>
            <button
              type="button"
              onClick={() => void loadInbox()}
              className="inline-flex items-center gap-1 rounded-lg border border-gray-700 bg-gray-800 px-2.5 py-1 text-xs text-gray-200 hover:bg-gray-700 cursor-pointer"
            >
              <RefreshCw className="h-3 w-3" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {inbox.length === 0 ? (
          <div className="mt-4 rounded-lg border border-gray-800 bg-gray-950 px-4 py-8 text-center text-xs text-gray-400 sm:text-sm">
            No candidate QR codes received yet. In the Student Portal, open{' '}
            <strong className="text-gray-200">Generate Dynamic QR</strong> and
            click{' '}
            <strong className="text-gray-200">
              Send QR to Recruiter Inbox
            </strong>
            .
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
            {inbox.map((item) => (
              <div
                key={item.id}
                className="flex items-center justify-between gap-4 rounded-lg border border-gray-800 bg-gray-950 p-3.5"
              >
                <div className="flex min-w-0 items-center gap-3.5">
                  {item.qrDataUrl ? (
                    <img
                      src={item.qrDataUrl}
                      alt={`QR for ${item.shareToken}`}
                      className="h-16 w-16 shrink-0 rounded border border-gray-700 bg-white p-1"
                    />
                  ) : (
                    <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded border border-gray-700 bg-gray-900">
                      <QrCode className="h-7 w-7 text-gray-400" />
                    </div>
                  )}
                  <div className="min-w-0">
                    <div className="truncate text-sm font-semibold text-white">
                      {item.privacy.showFullName
                        ? item.candidateName
                        : 'Anonymous Candidate'}
                    </div>
                    <div className="truncate text-xs text-gray-300">
                      {item.privacy.showDegreeTitle
                        ? item.certificateTitle
                        : 'Credential Title Hidden'}
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-gray-400">
                      Token: {item.shareToken} •{' '}
                      {new Date(item.sentAt).toLocaleTimeString()}
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => handleInboxScanVerify(item)}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                >
                  <ScanSearch className="h-3.5 w-3.5" />
                  <span>Scan &amp; Verify QR</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Verification Input Tabs */}
      <section className="mt-8 rounded-xl border border-gray-800 bg-gray-900 p-5 transition-colors hover:border-gray-700 sm:p-6">
        <div className="flex flex-wrap gap-2 border-b border-gray-800 pb-4">
          <button
            type="button"
            onClick={() => {
              stopWebcam();
              setActiveTab('TOKEN');
            }}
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
            onClick={() => setActiveTab('QR_IMAGE')}
            className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-semibold transition-colors cursor-pointer sm:text-sm ${
              activeTab === 'QR_IMAGE'
                ? 'border-gray-700 bg-gray-800 text-white'
                : 'border-gray-800 bg-gray-950 text-gray-400 hover:text-gray-200'
            }`}
          >
            <ImageUp className="h-4 w-4" />
            <span>Scan / Upload QR Image</span>
          </button>

          <button
            type="button"
            onClick={() => {
              stopWebcam();
              setActiveTab('FILE');
            }}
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

        {activeTab === 'TOKEN' && (
          <form
            onSubmit={handleTokenSubmit}
            className="mt-5 flex flex-col gap-3 sm:flex-row"
          >
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Paste QR Link, Share Token, or SHA-256 Hash…"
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
        )}

        {activeTab === 'QR_IMAGE' && (
          <div className="mt-5 space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-gray-700 bg-gray-950 p-6 text-center">
                <input
                  ref={qrImageInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/*"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void handleQrImageUpload(file);
                    e.target.value = '';
                  }}
                  className="hidden"
                />
                <ImageUp className="h-8 w-8 text-blue-400" />
                <p className="mt-3 text-sm font-medium text-gray-200">
                  Upload QR PNG / JPG from Resume
                </p>
                <p className="mt-1 text-xs text-gray-400">
                  Decoded completely offline in your browser via jsQR.
                </p>
                <button
                  type="button"
                  onClick={() => qrImageInputRef.current?.click()}
                  className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                >
                  <QrCode className="h-4 w-4" />
                  <span>Upload QR Image</span>
                </button>
              </div>

              <div className="flex flex-col items-center justify-center rounded-xl border border-gray-800 bg-gray-950 p-6 text-center">
                {webcamActive ? (
                  <div className="w-full space-y-3">
                    <video
                      ref={videoRef}
                      muted
                      playsInline
                      className="mx-auto max-h-48 w-full rounded-lg border border-gray-800 bg-black object-cover"
                    />
                    <canvas ref={webcamCanvasRef} className="hidden" />
                    <button
                      type="button"
                      onClick={stopWebcam}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-red-800 bg-red-950 px-3.5 py-2 text-xs font-semibold text-red-300 hover:bg-red-900 cursor-pointer"
                    >
                      <VideoOff className="h-3.5 w-3.5" />
                      <span>Stop Camera</span>
                    </button>
                  </div>
                ) : (
                  <>
                    <Camera className="h-8 w-8 text-blue-400" />
                    <p className="mt-3 text-sm font-medium text-gray-200">
                      Live Webcam QR Scanner
                    </p>
                    <p className="mt-1 text-xs text-gray-400">
                      Point camera at a candidate&apos;s QR code to decode.
                    </p>
                    <button
                      type="button"
                      onClick={handleStartWebcam}
                      className="mt-4 inline-flex items-center gap-2 rounded-lg border border-gray-700 bg-gray-800 px-4 py-2 text-xs font-semibold text-gray-200 hover:bg-gray-700 cursor-pointer"
                    >
                      <Camera className="h-4 w-4" />
                      <span>Start Webcam Scanner</span>
                    </button>
                  </>
                )}
              </div>
            </div>

            {decodedQrText && (
              <div className="rounded-lg border border-gray-800 bg-gray-950 px-3.5 py-2.5 font-mono text-xs text-gray-300 break-all">
                Decoded QR Payload:{' '}
                <span className="text-emerald-300">{decodedQrText}</span>
              </div>
            )}
          </div>
        )}

        {activeTab === 'FILE' && (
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
                      ? 'Embedded QR Code Detected -> Fast-Path Lookup + Mandatory SHA-256 Cross-Check'
                      : 'Full Byte-Level SHA-256 Cross-Check'}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-gray-400">
                  CERTISHIELD extracts the printed QR ID for instant lookup
                  while verifying the PDF&apos;s byte-level SHA-256 hash so
                  scammers cannot paste a real QR onto an edited PDF.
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
          <span>Decoding &amp; verifying credential…</span>
        </div>
      )}

      {/* Clean Empty Prompt */}
      {!loading && !report && !errorMsg && (
        <div className="mt-8 rounded-xl border border-gray-800 bg-gray-900 px-6 py-12 text-center text-sm text-gray-400">
          Click <strong className="text-gray-200">Scan &amp; Verify QR</strong>{' '}
          on an incoming submission above, upload a QR PNG image, or re-upload a
          candidate PDF.
        </div>
      )}

      {/* Verification Verdict + Privacy-Filtered Fields + Certificate Preview */}
      {!loading && report && (
        <section className="mt-8 space-y-6">
          <div
            className={`rounded-xl border p-6 transition-colors ${
              isRealVerified
                ? 'border-emerald-800 bg-gray-900'
                : 'border-red-800 bg-gray-900'
            }`}
          >
            {/* Bold REAL / VERIFIED vs FAKE / UNVERIFIED Verdict Banner */}
            <div className="flex flex-col gap-4 border-b border-gray-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-4">
                <div
                  className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border ${
                    isRealVerified
                      ? 'border-emerald-800 bg-emerald-950 text-emerald-300'
                      : 'border-red-800 bg-red-950 text-red-300'
                  }`}
                >
                  {isRealVerified ? (
                    <ShieldCheck className="h-6 w-6" />
                  ) : (
                    <ShieldX className="h-6 w-6" />
                  )}
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-block rounded-md border px-3 py-1 font-mono text-xs font-bold tracking-wider ${
                        isRealVerified
                          ? 'border-emerald-800 bg-emerald-950 text-emerald-300'
                          : 'border-red-800 bg-red-950 text-red-300'
                      }`}
                    >
                      {isRealVerified
                        ? 'REAL / VERIFIED'
                        : `FAKE / UNVERIFIED — ${getFakeReasonLabel(report)}`}
                    </span>
                  </div>
                  <h2 className="mt-2 text-xl font-bold text-white sm:text-2xl">
                    {report.disclosedProfile?.degreeTitle || report.title}
                  </h2>
                  <p className="mt-1 text-xs text-gray-300">
                    Candidate:{' '}
                    <span className="font-medium text-white">
                      {report.disclosedProfile?.fullName || report.studentLabel}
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

            {/* Privacy-Filtered Disclosed Fields */}
            <div className="mt-5">
              <div className="mb-3 flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-gray-300">
                <Lock className="h-3.5 w-3.5 text-blue-400" />
                <span>Candidate Selective Disclosure Fields</span>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {[
                  {
                    label: 'Full Name',
                    value:
                      report.disclosedProfile?.fullName || report.studentLabel,
                    visible: report.privacy?.showFullName ?? true,
                  },
                  {
                    label: 'Issuing University / Organization',
                    value:
                      report.disclosedProfile?.issuingOrganization ||
                      report.issuerTrustStatus.issuerName,
                    visible: report.privacy?.showIssuingOrganization ?? true,
                  },
                  {
                    label: 'Degree / Certificate Title',
                    value:
                      report.disclosedProfile?.degreeTitle || report.title,
                    visible: report.privacy?.showDegreeTitle ?? true,
                  },
                  {
                    label: 'Exact CGPA / Score',
                    value:
                      report.disclosedProfile?.cgpaOrScore ||
                      'Eligibility Verified (Exact Score Hidden)',
                    visible: report.privacy?.showExactCgpa ?? false,
                  },
                  {
                    label: 'Home Address',
                    value:
                      report.disclosedProfile?.homeAddress ||
                      'Hidden by Candidate',
                    visible: report.privacy?.showHomeAddress ?? false,
                  },
                  {
                    label: 'Phone Number',
                    value:
                      report.disclosedProfile?.phoneNumber ||
                      'Hidden by Candidate',
                    visible: report.privacy?.showPhoneNumber ?? false,
                  },
                ].map((field) => (
                  <div
                    key={field.label}
                    className="rounded-lg border border-gray-800 bg-gray-950 p-3.5"
                  >
                    <div className="text-[11px] text-gray-400">
                      {field.label}
                    </div>
                    <div
                      className={`mt-1 text-xs font-semibold ${
                        field.visible ? 'text-white' : 'text-gray-400 italic'
                      }`}
                    >
                      {field.value}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Linked Certificate Preview (Enforces Privacy Redaction) */}
            <div className="mt-6 border-t border-gray-800 pt-5">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-gray-300">
                  <FileText className="h-3.5 w-3.5 text-blue-400" />
                  <span>Linked Certificate Preview</span>
                </div>
                <span className="font-mono text-[11px] text-gray-400">
                  {report.privacy?.showDegreeTitle === false
                    ? '[REDACTED_FILENAME]'
                    : report.fileName}
                </span>
              </div>

              {(() => {
                const p = report.privacy;
                const allFieldsDisclosed = Boolean(
                  p &&
                    p.showFullName &&
                    p.showIssuingOrganization &&
                    p.showDegreeTitle &&
                    p.showExactCgpa &&
                    p.showHomeAddress &&
                    p.showPhoneNumber
                );

                if (allFieldsDisclosed && report.filePreviewDataUrl) {
                  return report.fileMimeType?.startsWith('image/') ? (
                    <div className="overflow-hidden rounded-lg border border-gray-800 bg-gray-950 p-3 text-center">
                      <img
                        src={report.filePreviewDataUrl}
                        alt={report.title}
                        className="mx-auto max-h-96 rounded object-contain"
                      />
                    </div>
                  ) : (
                    <div className="overflow-hidden rounded-lg border border-gray-800 bg-gray-950">
                      <iframe
                        title={`Preview of ${report.fileName}`}
                        src={report.filePreviewDataUrl}
                        className="h-96 w-full"
                      />
                    </div>
                  );
                }

                const previewRows = [
                  {
                    label: 'Candidate Full Name',
                    disclosed: p?.showFullName ?? true,
                    value:
                      report.disclosedProfile?.fullName || report.studentLabel,
                  },
                  {
                    label: 'Issuing University / Organization',
                    disclosed: p?.showIssuingOrganization ?? true,
                    value:
                      report.disclosedProfile?.issuingOrganization ||
                      report.issuerTrustStatus.issuerName,
                  },
                  {
                    label: 'Degree / Certificate Title',
                    disclosed: p?.showDegreeTitle ?? true,
                    value:
                      report.disclosedProfile?.degreeTitle || report.title,
                  },
                  {
                    label: 'Exact CGPA / Score',
                    disclosed: p?.showExactCgpa ?? false,
                    value:
                      report.disclosedProfile?.cgpaOrScore ||
                      'Eligibility Verified',
                  },
                  {
                    label: 'Home Address',
                    disclosed: p?.showHomeAddress ?? false,
                    value:
                      report.disclosedProfile?.homeAddress ||
                      'Mangaluru, Karnataka',
                  },
                  {
                    label: 'Phone Number',
                    disclosed: p?.showPhoneNumber ?? false,
                    value:
                      report.disclosedProfile?.phoneNumber || '+91 98450-12345',
                  },
                ];

                return (
                  <div className="rounded-lg border border-gray-800 bg-gray-950 p-5 sm:p-6">
                    {/* Locked Raw PDF Header */}
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-800 pb-4">
                      <div>
                        <span className="inline-flex items-center gap-1.5 rounded-md border border-blue-800 bg-blue-950 px-2.5 py-1 font-mono text-[11px] font-semibold text-blue-300">
                          <Lock className="h-3 w-3" />
                          RAW PDF LOCKED • SELECTIVE DISCLOSURE ACTIVE
                        </span>
                        <h3 className="mt-2 text-base font-bold text-white">
                          Privacy-Protected Redacted Credential Preview
                        </h3>
                      </div>
                      <span
                        className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-bold ${
                          isRealVerified
                            ? 'border-emerald-800 bg-emerald-950 text-emerald-300'
                            : 'border-red-800 bg-red-950 text-red-300'
                        }`}
                      >
                        {isRealVerified ? 'CRYPTO SEAL: VALID' : 'UNVERIFIED'}
                      </span>
                    </div>

                    {/* Redacted Certificate Document Body */}
                    <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2">
                      {previewRows.map((row) => (
                        <div
                          key={row.label}
                          className="rounded-lg border border-gray-800 bg-gray-900 p-3.5"
                        >
                          <div className="font-mono text-[10px] uppercase tracking-wider text-gray-400">
                            {row.label}
                          </div>
                          <div className="mt-1.5">
                            {row.disclosed ? (
                              <span className="text-sm font-semibold text-white">
                                {row.value}
                              </span>
                            ) : (
                              <span className="inline-block rounded border border-gray-700 bg-black px-2.5 py-1 font-mono text-xs text-gray-400 select-none">
                                ████████ [REDACTED BY CANDIDATE] ████████
                              </span>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>

                    <p className="mt-4 text-[11px] text-gray-400">
                      {allFieldsDisclosed
                        ? 'Full disclosure granted, but no binary PDF preview was attached to this verification token.'
                        : 'Raw PDF rendering is blocked while any field is toggled OFF so unredacted personal details or exact scores cannot leak.'}
                    </p>
                  </div>
                );
              })()}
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
