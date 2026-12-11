import type { ExtractedCertificateInfo, OfficialCredentialRecord } from '../issuers/issuerAdapter.js';

export type FieldComparisonStatus = 'MATCH' | 'MISMATCH' | 'UNAVAILABLE';

export interface FieldComparisonResult {
  field: 'holderName' | 'courseName' | 'certificateId' | 'issuer' | 'credentialStatus';
  label: string;
  officialValue: string | null;
  uploadedValue: string | null;
  normalizedOfficial: string | null;
  normalizedUploaded: string | null;
  status: FieldComparisonStatus;
  explanation: string;
}

export interface CredentialComparisonReport {
  overallStatus: 'MATCH' | 'MISMATCH' | 'INCONCLUSIVE';
  fields: FieldComparisonResult[];
  mismatchedFields: string[];
  summary: string;
}

export function normalizeForComparison(value: string | null | undefined, stripPunctuation = true): string | null {
  if (!value) return null;
  let normalized = value.normalize('NFKC').toLowerCase().trim();
  if (stripPunctuation) {
    normalized = normalized.replace(/[^\p{L}\p{N}\s]+/gu, ' ');
  }
  normalized = normalized.replace(/\s+/g, ' ').trim();
  return normalized || null;
}

function compareField(
  field: FieldComparisonResult['field'],
  label: string,
  officialValue: string | null,
  uploadedValue: string | null,
  strictIdentifier = false
): FieldComparisonResult {
  const normOfficial = normalizeForComparison(officialValue, !strictIdentifier);
  const normUploaded = normalizeForComparison(uploadedValue, !strictIdentifier);

  if (!normOfficial || !normUploaded) {
    return {
      field,
      label,
      officialValue: officialValue ?? null,
      uploadedValue: uploadedValue ?? null,
      normalizedOfficial: normOfficial,
      normalizedUploaded: normUploaded,
      status: 'UNAVAILABLE',
      explanation: !normOfficial
        ? `Official ${label.toLowerCase()} could not be retrieved from the issuer.`
        : `Uploaded PDF ${label.toLowerCase()} could not be extracted for comparison.`,
    };
  }

  if (normOfficial === normUploaded) {
    return {
      field,
      label,
      officialValue,
      uploadedValue,
      normalizedOfficial: normOfficial,
      normalizedUploaded: normUploaded,
      status: 'MATCH',
      explanation: `Uploaded ${label.toLowerCase()} matches the official issuer record after whitespace and case normalization.`,
    };
  }

  return {
    field,
    label,
    officialValue,
    uploadedValue,
    normalizedOfficial: normOfficial,
    normalizedUploaded: normUploaded,
    status: 'MISMATCH',
    explanation: `${label} mismatch: official record has "${officialValue}", while uploaded PDF states "${uploadedValue}".`,
  };
}

export function compareCredentialRecords(
  official: OfficialCredentialRecord | null,
  extracted: ExtractedCertificateInfo
): CredentialComparisonReport {
  if (!official) {
    return {
      overallStatus: 'INCONCLUSIVE',
      fields: [
        compareField('holderName', 'Certificate Holder Name', null, extracted.holderName?.raw ?? null),
        compareField('courseName', 'Course Name', null, extracted.courseName?.raw ?? null),
        compareField('certificateId', 'Certificate ID', null, extracted.certificateId?.raw ?? null, true),
        compareField('issuer', 'Issuer / Platform', null, extracted.issuerName?.raw ?? null),
      ],
      mismatchedFields: [],
      summary: 'No official issuer record was available to compare against the uploaded PDF.',
    };
  }

  const fields: FieldComparisonResult[] = [
    compareField('holderName', 'Certificate Holder Name', official.holderName, extracted.holderName?.raw ?? null),
    compareField('courseName', 'Course Name', official.courseName, extracted.courseName?.raw ?? null),
    compareField('certificateId', 'Certificate ID', official.certificateId, extracted.certificateId?.raw ?? null, true),
    compareField('issuer', 'Issuer / Platform', official.issuer, extracted.issuerName?.raw ?? null),
    {
      field: 'credentialStatus',
      label: 'Credential Status',
      officialValue: official.credentialStatus,
      uploadedValue: 'ACTIVE',
      normalizedOfficial: official.credentialStatus.toLowerCase(),
      normalizedUploaded: 'active',
      status:
        official.credentialStatus === 'UNKNOWN'
          ? 'UNAVAILABLE'
          : official.credentialStatus === 'REVOKED'
            ? 'MISMATCH'
            : 'MATCH',
      explanation:
        official.credentialStatus === 'REVOKED'
          ? 'Official issuer record indicates this credential has been revoked.'
          : official.credentialStatus === 'ACTIVE'
            ? 'Official issuer record indicates the credential is active.'
            : 'Official credential status was not explicitly stated.',
    },
  ];

  const mismatchedFields = fields.filter(f => f.status === 'MISMATCH').map(f => f.label);
  if (mismatchedFields.length > 0) {
    return {
      overallStatus: 'MISMATCH',
      fields,
      mismatchedFields,
      summary: `Official credential comparison detected mismatch(es) in: ${mismatchedFields.join(', ')}.`,
    };
  }

  const holderMatch = fields.find(f => f.field === 'holderName')?.status === 'MATCH';
  const courseMatch = fields.find(f => f.field === 'courseName')?.status === 'MATCH';
  if (holderMatch && courseMatch) {
    return {
      overallStatus: 'MATCH',
      fields,
      mismatchedFields: [],
      summary: 'Uploaded certificate holder name, course name, and available metadata match the official issuer record.',
    };
  }

  return {
    overallStatus: 'INCONCLUSIVE',
    fields,
    mismatchedFields: [],
    summary: 'Partial fields matched, but required identity fields (holder name and course name) could not both be confirmed.',
  };
}
