import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';

/** The two directories of content-hashed build output, in a normalised path. */
const ASSET_PATH = /^\/(?:sandbox-)?assets\//;

/**
 * Whether a request asks for a file of the build, however the path to it is spelled.
 *
 * Judged on the path decoded and normalised, because that is what a proxy in front
 * chooses its `location` by while it passes the raw request line on: `/%61ssets/x.js`
 * and `//assets/x.js` are given the lifetime of `/assets/`. Decoded byte by byte, as
 * nginx does it: `decodeURIComponent` throws on a byte that is no UTF-8.
 */
function isAssetPath(rawPath: string): boolean {
  const decoded = rawPath.replace(/%([0-9a-f]{2})/gi, (_escape, byte: string) =>
    String.fromCharCode(Number.parseInt(byte, 16)),
  );
  return ASSET_PATH.test(path.posix.normalize(decoded));
}

/**
 * Answers a content-hashed file the build does not have with a 404 that nothing may
 * keep. Mounted straight after the static files, so a file that exists never gets here.
 *
 * Without it the application's fallback answered with the shell and 200. A host nginx
 * that serves this server directly gives every successful answer under `/assets/` a
 * lifetime of one year, so a browser that asked for a chunk of another release kept an
 * HTML document under that chunk's address.
 */
export function refuseMissingAsset(req: Request, res: Response, next: NextFunction): void {
  if (!isAssetPath(req.path)) {
    next();
    return;
  }
  res.status(404).set('Cache-Control', 'no-store').type('text/plain').send('Not Found');
}
