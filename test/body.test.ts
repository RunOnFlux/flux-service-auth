import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { bodyMatches, hashStream, sha256 } from '../src/body.ts';

const bytes = (text: string) => new TextEncoder().encode(text);

test('a body matches the SHA-256 its request signed, and no other', () => {
  assert.equal(bodyMatches(sha256(bytes('a')), sha256(bytes('a'))), true);
  assert.equal(bodyMatches(sha256(bytes('a')), sha256(bytes('b'))), false);
  assert.equal(bodyMatches(sha256(bytes('a')), new Uint8Array(31)), false);
});

test('a request that signed no body matches only an empty one', () => {
  assert.equal(bodyMatches(null, sha256(new Uint8Array(0))), true);
  assert.equal(bodyMatches(null, sha256(bytes('a'))), false);
});

test('hashes a stream as it passes, and fails one that ends early', async () => {
  assert.deepEqual(await hashStream(Readable.from([Buffer.from('ab'), Buffer.from('c')])), sha256(bytes('abc')));
  const broken = new Readable({ read() { this.destroy(); } });
  await assert.rejects(hashStream(broken));
});
