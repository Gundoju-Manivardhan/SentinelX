export interface ExternalImage {
  src: string;
  alt: string;
  width: number | null;
  height: number | null;
}

export interface TrackingPixel {
  src: string;
  reason: string;
}

export interface ImageAnalysisResult {
  externalImages: ExternalImage[];
  trackingPixels: TrackingPixel[];
  suspiciousImages: string[];
  score: number;
  details: string[];
}

const KNOWN_TRACKER_DOMAINS = [
  'mailchimp.com', 'sendgrid.net', 'constantcontact.com',
  'campaign-archive.com', 'list-manage.com', 'hubspot.com',
  'marketo.com', 'eloqua.com',
];

function extractImages(html: string): Array<{ src: string; alt: string; width: number | null; height: number | null }> {
  const images: Array<{ src: string; alt: string; width: number | null; height: number | null }> = [];
  const imgRegex = /<img\s([^>]+)>/gi;
  let match: RegExpExecArray | null;

  while ((match = imgRegex.exec(html)) !== null) {
    const attrs = match[1];
    const srcMatch = /src=["']([^"']+)["']/i.exec(attrs);
    const altMatch = /alt=["']([^"']*)["']/i.exec(attrs);
    const widthMatch = /width=["'](\d+)["']/i.exec(attrs);
    const heightMatch = /height=["'](\d+)["']/i.exec(attrs);

    if (srcMatch) {
      images.push({
        src: srcMatch[1],
        alt: altMatch ? altMatch[1] : '',
        width: widthMatch ? parseInt(widthMatch[1], 10) : null,
        height: heightMatch ? parseInt(heightMatch[1], 10) : null,
      });
    }
  }
  return images;
}

export function analyzeImages(htmlBody: string): ImageAnalysisResult {
  if (!htmlBody) {
    return { externalImages: [], trackingPixels: [], suspiciousImages: [], score: 0, details: [] };
  }

  const allImages = extractImages(htmlBody);
  const externalImages: ExternalImage[] = [];
  const trackingPixels: TrackingPixel[] = [];
  const suspiciousImages: string[] = [];
  const details: string[] = [];
  let score = 0;

  for (const img of allImages) {
    if (!img.src.startsWith('http')) continue;

    externalImages.push(img);

    // Detect tracking pixels (1x1 images)
    if (img.width === 1 && img.height === 1) {
      trackingPixels.push({ src: img.src, reason: '1×1 pixel image – likely tracking pixel' });
      score += 5;
    } else if (img.src.includes('track') || img.src.includes('open') || img.src.includes('pixel')) {
      trackingPixels.push({ src: img.src, reason: 'URL pattern suggests tracking pixel' });
      score += 3;
    }

    // Check for known tracker domains
    try {
      const host = new URL(img.src).hostname;
      if (KNOWN_TRACKER_DOMAINS.some((d) => host.endsWith(d))) {
        trackingPixels.push({ src: img.src, reason: `Known email tracker: ${host}` });
      }
    } catch {
      suspiciousImages.push(img.src);
      score += 5;
    }
  }

  if (externalImages.length > 10) {
    score += 10;
    details.push(`High number of external images: ${externalImages.length}`);
  }
  if (trackingPixels.length > 0) {
    details.push(`Tracking pixels detected: ${trackingPixels.length}`);
  }
  if (suspiciousImages.length > 0) {
    details.push(`Suspicious image sources: ${suspiciousImages.length}`);
  }

  return {
    externalImages,
    trackingPixels,
    suspiciousImages,
    score: Math.min(score, 100),
    details,
  };
}
