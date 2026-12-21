import jsQR from 'jsqr';

/**
 * Attempts to decode a QR code locally in the browser using jsQR before
 * sending the image to the server for multimodal threat analysis.
 */
export async function decodeQrFromImageFile(file: File): Promise<string | null> {
  try {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(new Error('Failed to read image file'));
      reader.readAsDataURL(file);
    });

    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const image = new Image();
      image.onload = () => resolve(image);
      image.onerror = () => reject(new Error('Failed to load image for QR decode'));
      image.src = dataUrl;
    });

    const maxDim = 1200;
    let width = img.naturalWidth || img.width;
    let height = img.naturalHeight || img.height;
    if (width <= 0 || height <= 0) return null;

    if (Math.max(width, height) > maxDim) {
      const scale = maxDim / Math.max(width, height);
      width = Math.round(width * scale);
      height = Math.round(height * scale);
    }

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    // White backing handles transparent PNG QR codes gracefully
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);

    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: 'attemptBoth',
    });
    if (decoded?.data?.trim()) {
      return decoded.data.trim();
    }

    // Second pass: upscale small screenshots / boost contrast for faint QR codes
    const scale2 = width < 600 ? 2 : 1;
    const c2 = document.createElement('canvas');
    c2.width = width * scale2;
    c2.height = height * scale2;
    const ctx2 = c2.getContext('2d');
    if (!ctx2) return null;
    ctx2.fillStyle = '#FFFFFF';
    ctx2.fillRect(0, 0, c2.width, c2.height);
    ctx2.imageSmoothingEnabled = false;
    ctx2.drawImage(canvas, 0, 0, c2.width, c2.height);

    const imgData2 = ctx2.getImageData(0, 0, c2.width, c2.height);
    const px = imgData2.data;
    for (let i = 0; i < px.length; i += 4) {
      const lum = px[i] * 0.299 + px[i + 1] * 0.587 + px[i + 2] * 0.114;
      const bin = lum > 155 ? 255 : 0;
      px[i] = bin;
      px[i + 1] = bin;
      px[i + 2] = bin;
    }
    const decoded2 = jsQR(imgData2.data, imgData2.width, imgData2.height, {
      inversionAttempts: 'attemptBoth',
    });

    return decoded2?.data?.trim() || null;
  } catch {
    return null;
  }
}

export function readFileAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Unable to read image file.'));
    reader.readAsDataURL(file);
  });
}
