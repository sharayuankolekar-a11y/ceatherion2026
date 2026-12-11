import React from 'react';
import {
  AlertTriangle,
  BadgeCheck,
  Clock,
  FileWarning,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { SecurityStatus } from '../types/certishield';

interface StatusConfig {
  label: string;
  description: string;
  classes: string;
  dotColor: string;
  Icon: React.ComponentType<{ className?: string }>;
}

const STATUS_MAP: Record<SecurityStatus, StatusConfig> = {
  INTEGRITY_VERIFIED: {
    label: 'Integrity Verified',
    description: 'SHA-256 byte fingerprint matches the registered document hash.',
    classes: 'bg-emerald-950 text-emerald-300 border-emerald-800',
    dotColor: 'bg-emerald-400',
    Icon: ShieldCheck,
  },
  ISSUER_VERIFIED: {
    label: 'Issuer Verified',
    description: 'Issued by a trusted, registered university or credential authority.',
    classes: 'bg-blue-950 text-blue-300 border-blue-800',
    dotColor: 'bg-blue-400',
    Icon: BadgeCheck,
  },
  SIGNATURE_VERIFIED: {
    label: 'Signature Verified',
    description: 'Valid Ed25519 / RSA cryptographic signature verified against issuer key.',
    classes: 'bg-indigo-950 text-indigo-300 border-indigo-800',
    dotColor: 'bg-indigo-400',
    Icon: KeyRound,
  },
  UNSIGNED_STUDENT_SUBMISSION: {
    label: 'Unsigned Student Submission',
    description:
      'Uploaded by student without an issuer cryptographic signature. Not issuer-authenticated.',
    classes: 'bg-gray-800 text-gray-300 border-gray-700',
    dotColor: 'bg-gray-400',
    Icon: FileWarning,
  },
  SUSPICIOUS_DOCUMENT: {
    label: 'Suspicious Document',
    description:
      'AI/PDF metadata anomaly risk flags detected. Requires manual review.',
    classes: 'bg-orange-950 text-orange-300 border-orange-800',
    dotColor: 'bg-orange-400',
    Icon: AlertTriangle,
  },
  VERIFICATION_PENDING: {
    label: 'Verification Pending',
    description: 'Security pipeline scan or blockchain confirmation in progress.',
    classes: 'bg-yellow-950 text-yellow-300 border-yellow-800',
    dotColor: 'bg-yellow-400',
    Icon: Clock,
  },
  REVOKED_CREDENTIAL: {
    label: 'Revoked Credential',
    description:
      'This credential has been formally revoked by the issuing institution.',
    classes: 'bg-red-950 text-red-300 border-red-800',
    dotColor: 'bg-red-400',
    Icon: ShieldAlert,
  },
};

export interface StatusBadgeProps {
  status: SecurityStatus;
  size?: 'sm' | 'md';
  showDot?: boolean;
  className?: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  status,
  size = 'sm',
  showDot = false,
  className = '',
}) => {
  const config = STATUS_MAP[status];
  const { Icon } = config;

  const sizeClasses =
    size === 'md'
      ? 'px-3 py-1.5 text-xs gap-2'
      : 'px-2.5 py-1 text-[11px] gap-1.5';

  const iconSize = size === 'md' ? 'h-3.5 w-3.5' : 'h-3 w-3';

  return (
    <span
      title={config.description}
      className={`inline-flex items-center font-medium rounded-md border tracking-wide whitespace-nowrap transition-colors ${sizeClasses} ${config.classes} ${className}`}
    >
      {showDot && (
        <span className={`h-1.5 w-1.5 rounded-full ${config.dotColor}`} />
      )}
      <Icon className={`${iconSize} shrink-0`} />
      <span>{config.label}</span>
    </span>
  );
};
