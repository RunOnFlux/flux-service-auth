/**
 * The SHA-256 of a request body, compared with the one the session key signed.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import type { Readable } from 'node:stream';

/** The SHA-256 of bytes held whole. */
export function sha256(bytes: Uint8Array): Uint8Array {
  return createHash('sha256').update(bytes).digest();
}

/**
 * The SHA-256 of a stream's bytes as they pass, without holding them: resolves once the
 * stream ends, rejects when it errors or is destroyed first. Attach it before anything
 * else reads the stream.
 */
export function hashStream(stream: Readable): Promise<Uint8Array> {
  const hash = createHash('sha256');
  return new Promise((resolve, reject) => {
    stream.on('data', (chunk: Buffer | string) => { hash.update(chunk); });
    stream.once('end', () => { resolve(hash.digest()); });
    stream.once('error', reject);
    stream.once('close', () => { reject(new Error('the body ended before it was complete')); });
  });
}

/**
 * Whether a body is the one the request signed: its SHA-256 equals the signed one, or,
 * for a request that signed no body, it is empty.
 */
export function bodyMatches(signed: Uint8Array | null, received: Uint8Array): boolean {
  const expected = Buffer.from(signed ?? sha256(new Uint8Array(0)));
  const actual = Buffer.from(received);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
