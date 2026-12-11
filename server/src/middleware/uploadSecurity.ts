import multer from 'multer';
import { env } from '../config/env.js';

export const pdfUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: env.MAX_FILE_SIZE_MB * 1024 * 1024, files: 1 }, fileFilter: (_req, file, cb) => file.mimetype === 'application/pdf' ? cb(null, true) : cb(new Error('Only PDF files are accepted')) });
export function validatePdfBuffer(buffer: Buffer) {
  if (buffer.length < 12 || buffer.subarray(0, 5).toString('ascii') !== '%PDF-') throw new Error('Invalid PDF signature');
  const tail = buffer.subarray(Math.max(0, buffer.length - 2048)).toString('latin1'); if (!tail.includes('%%EOF')) throw new Error('Malformed PDF: terminal marker missing');
}
