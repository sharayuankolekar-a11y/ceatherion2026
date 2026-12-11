import { PDFParse } from 'pdf-parse';
import { PNG } from 'pngjs';

export interface PixelRegionHighlight {
  gridX: number;
  gridY: number;
  meanDifference: number;
}

export interface PixelComparisonResult {
  status: 'COMPLETED' | 'UNAVAILABLE';
  ssim: number | null;
  pixelDifferenceRatio: number | null;
  dimensions: { width: number; height: number } | null;
  changedRegions: PixelRegionHighlight[];
  explanation: string;
}

async function renderPdfFirstPageToPng(buffer: Buffer, width = 800): Promise<PNG | null> {
  const parser = new PDFParse({
    data: buffer,
    stopAtErrors: true,
    maxImageSize: 20_000_000,
    isEvalSupported: false,
    enableXfa: false,
  });
  try {
    const rendered = await parser.getScreenshot({
      partial: [1],
      desiredWidth: width,
      imageBuffer: true,
      imageDataUrl: false,
    });
    const page = rendered.pages?.[0];
    if (!page?.data) return null;
    return PNG.sync.read(Buffer.from(page.data));
  } catch {
    return null;
  } finally {
    await parser.destroy();
  }
}

function toLuminanceGrid(png: PNG, targetWidth: number, targetHeight: number): Float64Array {
  const out = new Float64Array(targetWidth * targetHeight);
  for (let y = 0; y < targetHeight; y++) {
    const srcY = Math.min(png.height - 1, Math.floor((y * png.height) / targetHeight));
    for (let x = 0; x < targetWidth; x++) {
      const srcX = Math.min(png.width - 1, Math.floor((x * png.width) / targetWidth));
      const idx = (srcY * png.width + srcX) * 4;
      const r = png.data[idx] ?? 255;
      const g = png.data[idx + 1] ?? 255;
      const b = png.data[idx + 2] ?? 255;
      out[y * targetWidth + x] = 0.299 * r + 0.587 * g + 0.114 * b;
    }
  }
  return out;
}

export function compareLuminanceBuffers(
  refLum: Float64Array,
  testLum: Float64Array,
  width: number,
  height: number
): Omit<PixelComparisonResult, 'status' | 'explanation'> {
  const n = width * height;
  if (n === 0 || refLum.length !== n || testLum.length !== n) {
    return { ssim: null, pixelDifferenceRatio: null, dimensions: null, changedRegions: [] };
  }

  let meanX = 0;
  let meanY = 0;
  let diffPixels = 0;
  for (let i = 0; i < n; i++) {
    const x = refLum[i]!;
    const y = testLum[i]!;
    meanX += x;
    meanY += y;
    if (Math.abs(x - y) > 15) diffPixels++;
  }
  meanX /= n;
  meanY /= n;

  let varX = 0;
  let varY = 0;
  let covXY = 0;
  for (let i = 0; i < n; i++) {
    const dx = refLum[i]! - meanX;
    const dy = testLum[i]! - meanY;
    varX += dx * dx;
    varY += dy * dy;
    covXY += dx * dy;
  }
  varX /= n;
  varY /= n;
  covXY /= n;

  const c1 = (0.01 * 255) ** 2;
  const c2 = (0.03 * 255) ** 2;
  const ssim =
    ((2 * meanX * meanY + c1) * (2 * covXY + c2)) /
    ((meanX * meanX + meanY * meanY + c1) * (varX + varY + c2));

  // Identify 4x4 grid regions with significant pixel difference
  const gridCols = 4;
  const gridRows = 4;
  const cellW = Math.max(1, Math.floor(width / gridCols));
  const cellH = Math.max(1, Math.floor(height / gridRows));
  const changedRegions: PixelRegionHighlight[] = [];

  for (let gy = 0; gy < gridRows; gy++) {
    for (let gx = 0; gx < gridCols; gx++) {
      let sumDiff = 0;
      let count = 0;
      const yEnd = gy === gridRows - 1 ? height : (gy + 1) * cellH;
      const xEnd = gx === gridCols - 1 ? width : (gx + 1) * cellW;
      for (let y = gy * cellH; y < yEnd; y++) {
        for (let x = gx * cellW; x < xEnd; x++) {
          const idx = y * width + x;
          sumDiff += Math.abs(refLum[idx]! - testLum[idx]!) / 255;
          count++;
        }
      }
      const meanDiff = count > 0 ? sumDiff / count : 0;
      if (meanDiff > 0.03) {
        changedRegions.push({
          gridX: gx,
          gridY: gy,
          meanDifference: Number(meanDiff.toFixed(4)),
        });
      }
    }
  }

  return {
    ssim: Number(Math.max(0, Math.min(1, ssim)).toFixed(4)),
    pixelDifferenceRatio: Number((diffPixels / n).toFixed(4)),
    dimensions: { width, height },
    changedRegions,
  };
}

export async function comparePdfPixelsWithTrustedOriginal(
  candidatePdf: Buffer,
  trustedOriginalPdf?: Buffer
): Promise<PixelComparisonResult> {
  if (!trustedOriginalPdf) {
    return {
      status: 'UNAVAILABLE',
      ssim: null,
      pixelDifferenceRatio: null,
      dimensions: null,
      changedRegions: [],
      explanation:
        'Pixel-level comparison is unavailable because no trusted original reference PDF was provided.',
    };
  }

  const [refPng, testPng] = await Promise.all([
    renderPdfFirstPageToPng(trustedOriginalPdf),
    renderPdfFirstPageToPng(candidatePdf),
  ]);

  if (!refPng || !testPng) {
    return {
      status: 'UNAVAILABLE',
      ssim: null,
      pixelDifferenceRatio: null,
      dimensions: null,
      changedRegions: [],
      explanation: 'PDF page rendering failed; pixel-level comparison could not be performed.',
    };
  }

  const targetW = Math.min(refPng.width, testPng.width, 800);
  const targetH = Math.min(refPng.height, testPng.height, 1000);
  const refLum = toLuminanceGrid(refPng, targetW, targetH);
  const testLum = toLuminanceGrid(testPng, targetW, targetH);
  const metrics = compareLuminanceBuffers(refLum, testLum, targetW, targetH);

  return {
    status: 'COMPLETED',
    ...metrics,
    explanation:
      metrics.ssim !== null && metrics.ssim >= 0.99
        ? 'Rendered page closely matches the trusted original reference (high SSIM).'
        : 'Rendered page exhibits visual differences compared to the trusted original reference.',
  };
}
