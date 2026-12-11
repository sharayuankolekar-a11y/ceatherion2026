import type { SharePrivacySettings } from '../../repositories/shares.js';
import type { CompleteVerificationReport } from './verifyCertificate.js';

const REDACTED_VALUE = '[REDACTED BY CANDIDATE]';

export function redactVerificationReportForShare(
  report: CompleteVerificationReport,
  privacy?: SharePrivacySettings
): CompleteVerificationReport {
  if (!privacy) return report;

  const hideName = privacy.showFullName === false;
  const hideIssuer = privacy.showIssuingOrganization === false;
  const hideTitle = privacy.showDegreeTitle === false;
  const anyRedacted = hideName || hideIssuer || hideTitle || !privacy.showHomeAddress || !privacy.showPhoneNumber;

  if (!hideName && !hideIssuer && !hideTitle) {
    return report;
  }

  return {
    ...report,
    extractedDetails: {
      ...report.extractedDetails,
      holderName:
        hideName && report.extractedDetails.holderName
          ? { ...report.extractedDetails.holderName, raw: REDACTED_VALUE, normalized: REDACTED_VALUE }
          : report.extractedDetails.holderName,
      issuerName:
        hideIssuer && report.extractedDetails.issuerName
          ? { ...report.extractedDetails.issuerName, raw: REDACTED_VALUE, normalized: REDACTED_VALUE }
          : report.extractedDetails.issuerName,
      courseName:
        hideTitle && report.extractedDetails.courseName
          ? { ...report.extractedDetails.courseName, raw: REDACTED_VALUE, normalized: REDACTED_VALUE }
          : report.extractedDetails.courseName,
      rawTextPreview: anyRedacted ? '[REDACTED FOR SELECTIVE DISCLOSURE]' : report.extractedDetails.rawTextPreview,
      ...(report.extractedDetails.ocrTextPreview
        ? { ocrTextPreview: anyRedacted ? '[REDACTED FOR SELECTIVE DISCLOSURE]' : report.extractedDetails.ocrTextPreview }
        : {}),
    },
    officialVerification: {
      ...report.officialVerification,
      officialRecord: report.officialVerification.officialRecord
        ? {
            ...report.officialVerification.officialRecord,
            holderName: hideName ? REDACTED_VALUE : report.officialVerification.officialRecord.holderName,
            issuer: hideIssuer ? REDACTED_VALUE : report.officialVerification.officialRecord.issuer,
            courseName: hideTitle ? REDACTED_VALUE : report.officialVerification.officialRecord.courseName,
          }
        : null,
    },
    comparison: {
      ...report.comparison,
      fields: report.comparison.fields.map(field => {
        const shouldRedact =
          (field.field === 'holderName' && hideName) ||
          (field.field === 'issuer' && hideIssuer) ||
          (field.field === 'courseName' && hideTitle);
        if (!shouldRedact) return field;
        return {
          ...field,
          officialValue: field.officialValue ? REDACTED_VALUE : null,
          uploadedValue: field.uploadedValue ? REDACTED_VALUE : null,
          normalizedOfficial: field.normalizedOfficial ? REDACTED_VALUE : null,
          normalizedUploaded: field.normalizedUploaded ? REDACTED_VALUE : null,
        };
      }),
    },
  };
}
