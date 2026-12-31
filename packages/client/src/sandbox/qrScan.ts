import decodeQR from 'qr/decode.js';
import {
  MAX_SANDBOX_QR_IMAGE_BYTES,
  MAX_SANDBOX_QR_IMAGE_SIDE,
  MAX_SANDBOX_QR_TEXT_LENGTH,
  type SandboxQrReply,
} from '@hvault/shared';

/**
 * The QR decoder, inside the isolated document.
 *
 * ---------------------------------------------------------------------------
 * WHY THIS FILE EXISTS AS A SEPARATE MODULE
 * ---------------------------------------------------------------------------
 *
 * Two reasons, and the second one is not obvious.
 *
 * FIRST, containment. `qr` is a third-party decoder fed pixels that ultimately
 * come from whatever the camera was pointed at. Running it here means a
 * compromised release of it has no vault key beside it, no token and no storage.
 * What it could still send out, by navigating the frame or over WebRTC, is the
 * picture it was given (SECURITY.md, "Importing codes from Google Authenticator").
 * It is the same rule that keeps Prettier and the JSON repairer out of the app.
 *
 * SECOND, the chunk name. `sandbox.ts` imports THIS module dynamically and this
 * module imports `qr/decode.js` statically. Importing `qr/decode.js` directly
 * from `sandbox.ts` would emit a chunk named after the package's own entry file,
 * `decode`, which is already the name of the chunk `src/sandbox/decode.ts`
 * produces. Rollup would resolve the collision as `decode2`, and `chunkBaseName`
 * in the bundle gate maps that to no budget at all, so the new chunk would be
 * silently unbudgeted. The wrapper is what gives it a name of its own.
 *
 * ---------------------------------------------------------------------------
 * WHAT GOES BACK
 * ---------------------------------------------------------------------------
 *
 * One bounded string, and only if it looks like an OTP URI. The frame does not
 * parse it, does not interpret it and never sends a pixel back. Refusing
 * anything that is not an `otpauth:` or `otpauth-migration:` URI here means a QR
 * code on a poster cannot hand the application an arbitrary string to reason
 * about, and it costs one regular expression.
 */

const OTP_URI = /^otpauth(-migration)?:/i;

/**
 * This ENGINE cannot read images at all — as opposed to this IMAGE being one it
 * will not read.
 *
 * The two are answered with opposite message kinds and the difference is the
 * whole point of the split. Everything about one image (too many bytes, too many
 * pixels, a format that will not decode) is a `qrFailed` naming that request, so
 * a running camera keeps going and the next frame gets its chance. A browser with
 * no usable `OffscreenCanvas` 2D context will refuse every frame it is ever
 * handed, so answering per-image leaves the camera looping in silence for ever
 * with nothing on screen — `TotpScanPanel.pump` swallows per-image refusals by
 * design, because at 8 frames a second it must. That case is exactly what the
 * session-ending `failed` exists for, and it is the only category `toImageData`
 * raises that no later image can improve.
 */
class QrEngineUnavailableError extends Error {
  constructor() {
    super('This browser gives the scanner no way to read images.');
    this.name = 'QrEngineUnavailableError';
  }
}

/**
 * THIS image was too large to decode — by its bytes or by its decoded sides.
 *
 * A TYPE, so the answer is chosen from what was thrown rather than from its
 * wording: the reply carries a code, and the application words it.
 */
class QrImageTooLargeError extends Error {
  constructor() {
    super('That image is too large to read.');
    this.name = 'QrImageTooLargeError';
  }
}

/** Pixels, however the request carried them. */
async function toImageData(image: unknown): Promise<ImageData> {
  let bitmap: ImageBitmap;

  if (typeof ImageBitmap !== 'undefined' && image instanceof ImageBitmap) {
    bitmap = image;
  } else if (image instanceof Blob) {
    // The only control against a decompression bomb on this path, and it has to
    // come BEFORE the decode: the decoded size is what kills the tab, and by the
    // time a bitmap exists the memory is already gone.
    if (image.size > MAX_SANDBOX_QR_IMAGE_BYTES) {
      throw new QrImageTooLargeError();
    }
    bitmap = await createImageBitmap(image);
  } else {
    // Neither of the two things a scan request may carry. Refused as THIS image
    // being unreadable, since the request itself parsed and named its id.
    throw new Error('Not an image.');
  }

  try {
    // Checked after the decode as well, because a small file can declare an
    // enormous canvas.
    if (bitmap.width > MAX_SANDBOX_QR_IMAGE_SIDE || bitmap.height > MAX_SANDBOX_QR_IMAGE_SIDE) {
      throw new QrImageTooLargeError();
    }
    // Both of these describe the ENGINE, never the image, so both are raised as
    // {@link QrEngineUnavailableError} and end the session rather than refusing
    // one frame. `OffscreenCanvas` is checked by name rather than left to throw a
    // `ReferenceError`, so the refusal is the specific code the host can act on.
    if (typeof OffscreenCanvas === 'undefined') {
      throw new QrEngineUnavailableError();
    }
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = canvas.getContext('2d');
    if (context === null) {
      throw new QrEngineUnavailableError();
    }
    context.drawImage(bitmap, 0, 0);
    return context.getImageData(0, 0, bitmap.width, bitmap.height);
  } finally {
    // Release the decoded pixels as soon as they have been copied, rather than
    // waiting for collection: at a camera's frame rate that is the difference
    // between steady memory and a sawtooth.
    bitmap.close();
  }
}

/**
 * Decode one image.
 *
 * `effort` and `timeLimit` are the caller's, because a live camera frame and a
 * still photograph want opposite settings: a frame that does not read quickly
 * should be dropped for the next one, while a photograph deserves everything the
 * decoder has.
 */
export async function scanImage(
  requestId: number,
  image: unknown,
  effort: number,
  timeLimitMs: number,
): Promise<SandboxQrReply> {
  let pixels: ImageData;
  try {
    pixels = await toImageData(image);
  } catch (error) {
    // One exception: a fault in the ENGINE rather than in the image. It will
    // refuse the next frame too, so answering per-image would leave a camera
    // scanning in silence for ever. See {@link QrEngineUnavailableError}.
    if (error instanceof QrEngineUnavailableError) {
      return { kind: 'failed', code: 'engineUnavailable' };
    }
    // `qrFailed`, NOT `failed`, and the difference is the whole point of the
    // two kinds. Everything else `toImageData` refuses is a property of THIS
    // image — too many bytes, too many pixels, a format this engine cannot
    // decode — and the next image may well be fine. Answering with the
    // unattributable `failed` told the host the session had died, which stopped a
    // running camera because somebody picked one oversized photograph.
    //
    // A CODE, chosen by what was thrown. The browser's own message for an
    // undecodable file is not forwarded either: the application words every
    // refusal it shows, and "too large" is the only one worth distinguishing.
    return {
      kind: 'qrFailed',
      requestId,
      code: error instanceof QrImageTooLargeError ? 'imageTooLarge' : 'imageUnreadable',
    };
  }

  let text: string;
  try {
    text = decodeQR(
      { width: pixels.width, height: pixels.height, data: pixels.data },
      { effort, timeLimit: timeLimitMs },
    );
  } catch {
    // The decoder throws when it finds nothing, which while aiming a camera is
    // the ordinary case rather than an error.
    return { kind: 'qrMiss', requestId };
  }

  if (text.length > MAX_SANDBOX_QR_TEXT_LENGTH || !OTP_URI.test(text)) {
    // A real code, but not one this feature can use. Reported as a miss so the
    // camera keeps looking rather than stopping on a poster.
    return { kind: 'qrMiss', requestId };
  }

  return { kind: 'qrFound', requestId, text };
}
