import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import jsQR from 'jsqr';
import {
  Camera,
  Eye,
  FileText,
  HelpCircle,
  Inbox,
  Loader2,
  QrCode,
  Search,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
  X,
} from 'lucide-react';
import type { User } from '@supabase/supabase-js';
import { AuthGateCard } from '../../components/AuthGateCard';
import { VerificationReportView } from '../../components/VerificationReportView';
import {
  fetchCertificatePdfObjectUrl,
  fetchCertificateReportFromBackend,
  fetchMyCertificates,
} from '../../services/api';
import { supabaseFrontendConfigured } from '../../services/supabase';
import type {
  BackendCertificateItem,
  BackendVerificationReport,
  FinalVerificationStatus,
} from '../../types/certishield';

function extractCertificateIdFromQrPayload(raw: string): string | null {
  const trimmed = raw.trim();
  if (/^[0-9a-f-]{36}$/i.test(trimmed)) return trimmed;
  try {
    const parsed = new URL(trimmed);
    const paramId = parsed.searchParams.get('certificateId') || parsed.searchParams.get('id');
    if (paramId && /^[0-9a-f-]{36}$/i.test(paramId)) return paramId;
  } catch {
    // Not a URL; try JSON payload
    try {
      const obj = JSON.parse(trimmed) as { certificateId?: string; id?: string };
      const id = obj.certificateId || obj.id;
      if (id && /^[0-9a-f-]{36}$/i.test(id)) return id;
    } catch {
      // Ignore
    }
  }
  return null;
}

export const RecruiterDashboard: React.FC = () => {
  const [searchParams] = useSearchParams();
  const qrImageInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const [authUser, setAuthUser] = useState<User | null>(null);
  const [sharedCertificates, setSharedCertificates] = useState<BackendCertificateItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | FinalVerificationStatus>('ALL');

  const [selectedId, setSelectedId] = useState<string | null>(
    searchParams.get('certificateId')
  );
  const [activeReport, setActiveReport] = useState<BackendVerificationReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [pdfUrl, setPdfUrl] = useState<string | null>(null);

  // QR Scanner state
  const [scannerOpen, setScannerOpen] = useState(false);
  const [cameraActive, setCameraActive] = useState(false);
  const [qrStatus, setQrStatus] = useState<string | null>(null);

  const isLiveSession = Boolean(authUser) && supabaseFrontendConfigured;

  const openAuthorizedReportById = useCallback(async (certificateId: string) => {
    setSelectedId(certificateId);
    setReportLoading(true);
    setErrorMsg(null);
    try {
      const report = await fetchCertificateReportFromBackend(certificateId);
      setActiveReport(report);
      try {
        const url = await fetchCertificatePdfObjectUrl(certificateId, 'shared');
        setPdfUrl((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return url;
        });
      } catch {
        setPdfUrl(null);
      }
    } catch (err) {
      setActiveReport(null);
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Access denied or verification report unavailable'
      );
    } finally {
      setReportLoading(false);
    }
  }, []);

  const loadSharedCertificates = useCallback(async () => {
    if (!isLiveSession) {
      setSharedCertificates([]);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const items = await fetchMyCertificates();
      setSharedCertificates(items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to load shared certificates');
    } finally {
      setLoading(false);
    }
  }, [isLiveSession]);

  useEffect(() => {
    void loadSharedCertificates();
  }, [loadSharedCertificates]);

  useEffect(() => {
    const paramId = searchParams.get('certificateId');
    if (isLiveSession && paramId && /^[0-9a-f-]{36}$/i.test(paramId)) {
      void openAuthorizedReportById(paramId);
    }
  }, [isLiveSession, openAuthorizedReportById, searchParams]);

  useEffect(() => {
    return () => {
      if (pdfUrl) URL.revokeObjectURL(pdfUrl);
    };
  }, [pdfUrl]);

  const stopCamera = useCallback(() => {
    setCameraActive(false);
    const stream = videoRef.current?.srcObject as MediaStream | null | undefined;
    stream?.getTracks().forEach((t) => t.stop());
    if (videoRef.current) videoRef.current.srcObject = null;
  }, []);

  useEffect(() => {
    if (!cameraActive) return;
    let rafId = 0;
    const scanFrame = () => {
      const video = videoRef.current;
      const canvas = canvasRef.current;
      if (video && canvas && video.readyState === video.HAVE_ENOUGH_DATA) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d');
        if (ctx) {
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const decoded = jsQR(imageData.data, imageData.width, imageData.height);
          if (decoded?.data) {
            const certId = extractCertificateIdFromQrPayload(decoded.data);
            stopCamera();
            if (certId) {
              setQrStatus(`QR decoded certificate ID: ${certId}. Verifying backend authorization…`);
              void openAuthorizedReportById(certId);
            } else {
              setQrStatus('QR code decoded, but it does not contain a valid CERTISHIELD certificate ID.');
            }
            return;
          }
        }
      }
      rafId = requestAnimationFrame(scanFrame);
    };
    rafId = requestAnimationFrame(scanFrame);
    return () => cancelAnimationFrame(rafId);
  }, [cameraActive, openAuthorizedReportById, stopCamera]);

  const startCamera = async () => {
    setQrStatus(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      setCameraActive(true);
    } catch {
      setQrStatus('Camera permission denied or unavailable. Use "Scan QR Image" instead.');
    }
  };

  const handleQrImageUpload = async (file: File | undefined) => {
    if (!file) return;
    setQrStatus(null);
    const img = new Image();
    const objUrl = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imageData.data, imageData.width, imageData.height);
        if (!decoded?.data) {
          setQrStatus('No QR code could be decoded from the uploaded image.');
          return;
        }
        const certId = extractCertificateIdFromQrPayload(decoded.data);
        if (!certId) {
          setQrStatus('Decoded QR does not reference a valid CERTISHIELD certificate ID.');
          return;
        }
        setQrStatus(`QR decoded certificate ID: ${certId}. Verifying backend authorization…`);
        void openAuthorizedReportById(certId);
      } finally {
        URL.revokeObjectURL(objUrl);
      }
    };
    img.src = objUrl;
  };

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sharedCertificates.filter((item) => {
      const report = item.latestVerification;
      const status = report?.finalStatus ?? 'INCONCLUSIVE';
      if (statusFilter !== 'ALL' && status !== statusFilter) return false;
      if (!q) return true;
      const haystack = [
        item.id,
        item.sha256,
        item.metadata?.title,
        item.metadata?.fileName,
        report?.extractedDetails.holderName?.raw,
        report?.extractedDetails.courseName?.raw,
        report?.extractedDetails.certificateId?.raw,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [sharedCertificates, searchQuery, statusFilter]);

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            Recruiter Inbox &amp; Verification Portal
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect certificates explicitly shared with you, scan candidate QR codes, compare official Coursera records, and review forensic evidence.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            if (scannerOpen) stopCamera();
            setScannerOpen((prev) => !prev);
          }}
          className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
        >
          <QrCode className="h-4 w-4" />
          {scannerOpen ? 'Close QR Scanner' : 'Scan Candidate QR Code'}
        </button>
      </div>

      <AuthGateCard portalRole="RECRUITER" portalLabel="Recruiter Portal" onSessionChange={setAuthUser} />

      {/* jsQR Webcam & Image Scanner */}
      {scannerOpen && (
        <div className="rounded-2xl border border-cyan-500/30 bg-slate-900/80 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-white">jsQR Candidate Verification Scanner</h2>
              <p className="text-xs text-slate-400">
                QR codes only locate the credential; authenticity and access are strictly enforced by the backend.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {!cameraActive ? (
                <button
                  type="button"
                  onClick={() => void startCamera()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
                >
                  <Camera className="h-3.5 w-3.5" />
                  Start Webcam Scan
                </button>
              ) : (
                <button
                  type="button"
                  onClick={stopCamera}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-400 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                  Stop Camera
                </button>
              )}
              <button
                type="button"
                onClick={() => qrImageInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer"
              >
                <UploadCloud className="h-3.5 w-3.5" />
                Scan QR Image
              </button>
              <input
                ref={qrImageInputRef}
                type="file"
                accept="image/*"
                className="hidden"
                onChange={(e) => void handleQrImageUpload(e.target.files?.[0])}
              />
            </div>
          </div>

          {cameraActive && (
            <div className="rounded-xl overflow-hidden border border-slate-800 bg-black max-w-md">
              <video ref={videoRef} className="w-full" muted playsInline />
              <canvas ref={canvasRef} className="hidden" />
            </div>
          )}

          {qrStatus && (
            <p className="rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-3 py-2 text-xs text-cyan-200">
              {qrStatus}
            </p>
          )}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Search & Filter */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by candidate name, course, certificate ID, or SHA-256…"
            className="w-full rounded-xl border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Authenticated Recruiter Inbox */}
        <div className="lg:col-span-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Inbox className="h-4 w-4 text-cyan-400" />
              Recruiter Inbox
            </h2>
            <span className="text-[11px] text-slate-400">{filtered.length} shared</span>
          </div>

          {loading ? (
            <div className="py-8 text-center text-xs text-slate-400 flex items-center justify-center gap-2">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading shared certificates…
            </div>
          ) : !isLiveSession ? (
            <p className="py-6 text-xs text-slate-400">
              Sign in with your Recruiter account to view certificates explicitly shared with you.
            </p>
          ) : filtered.length === 0 ? (
            <p className="py-6 text-xs text-slate-400">
              No shared certificates match your current search or filter.
            </p>
          ) : (
            <div className="space-y-2.5">
              {filtered.map((item) => {
                const status = item.latestVerification?.finalStatus ?? 'INCONCLUSIVE';
                const active = selectedId === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => void openAuthorizedReportById(item.id)}
                    className={`w-full text-left rounded-xl border p-3.5 transition-colors cursor-pointer ${
                      active
                        ? 'border-cyan-500/50 bg-cyan-950/25'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-white truncate">
                        {item.latestVerification?.extractedDetails.holderName?.raw ||
                          item.metadata?.title ||
                          'Shared Certificate'}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold border ${
                          status === 'VERIFIED'
                            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            : status === 'SUSPICIOUS'
                              ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                              : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {status === 'VERIFIED' ? (
                          <ShieldCheck className="h-3 w-3" />
                        ) : status === 'SUSPICIOUS' ? (
                          <ShieldAlert className="h-3 w-3" />
                        ) : (
                          <HelpCircle className="h-3 w-3" />
                        )}
                        {status}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400 truncate">
                      {item.latestVerification?.extractedDetails.courseName?.raw ||
                        item.metadata?.fileName ||
                        item.id}
                    </p>
                    {item.shareInfo?.expiresAt && (
                      <p className="mt-1 text-[10px] text-slate-500">
                        Share expires: {new Date(item.shareInfo.expiresAt).toLocaleDateString()}
                      </p>
                    )}
                    <div className="mt-2 inline-flex items-center gap-1 text-[11px] text-cyan-300">
                      <Eye className="h-3 w-3" />
                      Open Security Report
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Security Report & Shared PDF Detail */}
        <div className="lg:col-span-8 space-y-5">
          {reportLoading ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-12 text-center text-sm text-slate-400 flex items-center justify-center gap-2">
              <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
              Loading verification report &amp; forensic evidence…
            </div>
          ) : activeReport ? (
            <>
              <VerificationReportView report={activeReport} allowDownload />
              {pdfUrl && (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-2">
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <FileText className="h-4 w-4 text-cyan-400" />
                    Shared Certificate PDF
                  </h3>
                  <iframe
                    src={pdfUrl}
                    title="Shared Certificate PDF"
                    className="w-full h-[420px] rounded-xl border border-slate-800 bg-slate-950"
                  />
                </div>
              )}
            </>
          ) : (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-12 text-center text-sm text-slate-400">
              Select a shared certificate from your Recruiter Inbox or scan a candidate QR code to inspect its official Coursera comparison, forensic findings, and PDF document.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
