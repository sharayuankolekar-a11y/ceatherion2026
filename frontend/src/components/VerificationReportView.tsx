import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileSearch,
  Fingerprint,
  HelpCircle,
  KeyRound,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { BackendVerificationReport, FinalVerificationStatus } from '../types/certishield';

interface VerificationReportViewProps {
  report: BackendVerificationReport;
  allowDownload?: boolean;
}

const STATUS_BANNER_STYLES: Record<
  FinalVerificationStatus,
  { container: string; badge: string; label: string; Icon: React.FC<{ className?: string }> }
> = {
  VERIFIED: {
    container: 'border-emerald-500/40 bg-emerald-950/25',
    badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    label: 'VERIFIED',
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    container: 'border-rose-500/45 bg-rose-950/30',
    badge: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
    label: 'SUSPICIOUS — LIKELY MANIPULATED',
    Icon: ShieldAlert,
  },
  INCONCLUSIVE: {
    container: 'border-amber-500/40 bg-amber-950/25',
    badge: 'bg-amber-500/20 text-amber-200 border-amber-500/40',
    label: 'INCONCLUSIVE',
    Icon: HelpCircle,
  },
};

export const VerificationReportView: React.FC<VerificationReportViewProps> = ({
  report,
  allowDownload = true,
}) => {
  const banner = STATUS_BANNER_STYLES[report.finalStatus];
  const BannerIcon = banner.Icon;

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `certishield-report-${report.certificateId.slice(0, 8)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const official = report.officialVerification.officialRecord;
  const extracted = report.extractedDetails;

  return (
    <div className="space-y-5">
      {/* Final Status Banner */}
      <div className={`rounded-2xl border p-5 ${banner.container}`}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <BannerIcon className="h-6 w-6 shrink-0 text-white mt-0.5" />
            <div>
              <span className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-bold tracking-wide ${banner.badge}`}>
                {banner.label}
              </span>
              <p className="mt-2 text-sm text-slate-100 leading-relaxed">
                {report.finalExplanation}
              </p>
              <p className="mt-1.5 text-xs text-slate-400 font-mono">
                Verified at: {new Date(report.verifiedAt).toLocaleString()} · Source: {report.verificationSource}
              </p>
            </div>
          </div>
          {allowDownload && (
            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-500/50 hover:text-white cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" />
              Download Report (JSON)
            </button>
          )}
        </div>
      </div>

      {/* Credential Summary Grid */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Candidate Name</p>
          <p className="mt-1 text-sm font-semibold text-white">
            {official?.holderName || extracted.holderName?.raw || 'Not extracted'}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Course Name</p>
          <p className="mt-1 text-sm font-semibold text-white">
            {official?.courseName || extracted.courseName?.raw || 'Not extracted'}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Issuer / Platform</p>
          <p className="mt-1 text-sm font-semibold text-white">
            {official?.issuer || extracted.issuerName?.raw || report.officialVerification.issuerDisplayName}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Certificate ID</p>
          <p className="mt-1 text-sm font-mono font-semibold text-cyan-300">
            {official?.certificateId || extracted.certificateId?.raw || 'Unavailable'}
          </p>
        </div>
      </div>

      {/* Official Verification URL */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-semibold text-slate-300">Official Verification URL: </span>
            {report.officialVerification.verificationUrl ? (
              <a
                href={report.officialVerification.verificationUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-cyan-300 hover:underline break-all"
              >
                {report.officialVerification.verificationUrl}
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            ) : (
              <span className="text-slate-400">None found in PDF or QR codes</span>
            )}
          </div>
          <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300">
            Retrieval: {report.officialVerification.retrievalStatus}
          </span>
        </div>
        <p className="mt-1.5 text-slate-400">{report.officialVerification.explanation}</p>
      </div>

      {/* Field-by-Field Official vs Uploaded Comparison Table */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="border-b border-slate-800 px-4 py-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileSearch className="h-4 w-4 text-cyan-400" />
            Official Issuer vs. Uploaded PDF Comparison
          </h3>
          <span className="text-xs font-mono text-slate-400">
            Overall: {report.comparison.overallStatus}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Field</th>
                <th className="px-4 py-2.5">Official Record</th>
                <th className="px-4 py-2.5">Uploaded PDF</th>
                <th className="px-4 py-2.5">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {report.comparison.fields.map((field) => (
                <tr key={field.field} className={field.status === 'MISMATCH' ? 'bg-rose-950/20' : ''}>
                  <td className="px-4 py-2.5 font-medium text-slate-200">{field.label}</td>
                  <td className="px-4 py-2.5 text-slate-300">{field.officialValue ?? '—'}</td>
                  <td className="px-4 py-2.5 text-slate-300">{field.uploadedValue ?? '—'}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 font-semibold border ${
                        field.status === 'MATCH'
                          ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                          : field.status === 'MISMATCH'
                            ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                            : 'border-slate-700 bg-slate-800 text-slate-400'
                      }`}
                    >
                      {field.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Cryptographic & Forensic Checks */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs space-y-2">
          <div className="flex items-center gap-2 font-semibold text-white">
            <Fingerprint className="h-4 w-4 text-cyan-400" />
            SHA-256 Fingerprint
          </div>
          <p className="font-mono text-[11px] text-cyan-300 break-all">
            {report.sha256.uploadedFileHash}
          </p>
          <p className="text-slate-400">{report.sha256.explanation}</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs space-y-2">
          <div className="flex items-center gap-2 font-semibold text-white">
            <KeyRound className="h-4 w-4 text-indigo-400" />
            Digital Signature
          </div>
          <p className="font-mono text-[11px] text-slate-200">
            {report.digitalSignature.status} · {report.digitalSignature.issuerTrust}
          </p>
          <p className="text-slate-400">{report.digitalSignature.explanation}</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs space-y-2">
          <div className="flex items-center gap-2 font-semibold text-white">
            <Layers className="h-4 w-4 text-amber-400" />
            Pixel / SSIM Comparison
          </div>
          <p className="font-mono text-[11px] text-slate-200">
            {report.pixelComparison.status === 'COMPLETED'
              ? `SSIM: ${report.pixelComparison.ssim} · Diff: ${((report.pixelComparison.pixelDifferenceRatio ?? 0) * 100).toFixed(2)}%`
              : 'UNAVAILABLE'}
          </p>
          <p className="text-slate-400">{report.pixelComparison.explanation}</p>
        </div>
      </div>

      {/* Explainable Findings */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-white">Explainable Security Findings</h3>
          <span className="text-xs text-slate-400">
            Forensic Risk Score: <strong className="text-white">{report.forensics.riskScore}/100</strong> ({report.forensics.riskClassification})
          </span>
        </div>
        <div className="space-y-2.5">
          {report.findings.map((finding, idx) => (
            <div key={`${finding.checkName}-${idx}`} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-slate-100">
                  {finding.status === 'PASS' ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  ) : finding.status === 'FAIL' ? (
                    <AlertTriangle className="h-4 w-4 text-rose-400" />
                  ) : (
                    <HelpCircle className="h-4 w-4 text-amber-400" />
                  )}
                  <span>{finding.checkName}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {finding.status} · {finding.severity}
                </span>
              </div>
              <p className="mt-1 text-slate-300">{finding.explanation}</p>
              <p className="mt-1 font-mono text-[11px] text-slate-500 break-all">Evidence: {finding.evidence}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
