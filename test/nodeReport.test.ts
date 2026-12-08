import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SESSION_LIMITS, contentDigest } from '@runonflux/flux-spec';
import { buildNodeReport, signLine } from '@runonflux/flux-spec-crypto';
import { createNodeReportCheck } from '../src/nodeReport.ts';
import { memoryNonceStore } from '../src/nonces.ts';
import type { NetworkReader, NodeEntry } from '../src/network.ts';
import { wallet } from './helpers.ts';

const NOW = 1_800_000_000_000;
const OUTPOINT = `${'ab'.repeat(32)}:0`;
const nodeKey = wallet(31);
const otherKey = wallet(32);
const ENTRY: NodeEntry = { outpoint: OUTPOINT, publicKey: nodeKey.publicKeyHex, host: '203.0.113.7', apiUrl: 'http://203.0.113.7:16127' };
const body = new TextEncoder().encode('{"events":[{"zelid":"1x"}]}');

function report(options: { signer?: typeof nodeKey; node?: string; issued?: number; network?: 'mainnet' | 'testnet'; content?: Uint8Array } = {}) {
  const line = buildNodeReport({
    network: options.network ?? 'mainnet', node: options.node ?? OUTPOINT, now: options.issued ?? NOW, digest: contentDigest(options.content ?? body),
  });
  return { line, sig: signLine(line, options.signer ?? nodeKey) };
}

function check(nodes: Partial<NetworkReader> = {}, nonces = memoryNonceStore(() => NOW)) {
  const reader: NetworkReader = {
    nodes: () => Promise.resolve([ENTRY]),
    node: (o) => Promise.resolve(o === OUTPOINT ? ENTRY : null),
    revocationCutoff: () => Promise.resolve(null),
    teamIds: () => Promise.resolve([]),
    ...nodes,
  };
  return createNodeReportCheck({ network: 'mainnet', reader, nonces, now: () => NOW });
}

test('accepts a report the listed node signed, from its listed address', async () => {
  assert.deepEqual(await check().verify({ ...report(), body, sourceIp: '203.0.113.7' }),
    { ok: true, value: { outpoint: OUTPOINT, host: '203.0.113.7' } });
});

for (const [name, input, message] of [
  ['whose body is not the one signed', { ...report(), body: new TextEncoder().encode('{}'), sourceIp: '203.0.113.7' }, /not the one the node signed/],
  ['naming a collateral the agreed list does not hold', { ...report({ node: `${'cd'.repeat(32)}:1` }), body, sourceIp: '203.0.113.7' }, /No listed node/],
  ['from an address the node is not listed at', { ...report(), body, sourceIp: '198.51.100.9' }, /is listed at 203\.0\.113\.7/],
  ['signed by a key other than the listed node\'s', { ...report({ signer: otherKey }), body, sourceIp: '203.0.113.7' }, /^(?!The body)/],
  ['for another network', { ...report({ network: 'testnet' }), body, sourceIp: '203.0.113.7' }, /^(?!The body)/],
  ['signed outside the session window', { ...report({ issued: NOW - SESSION_LIMITS.window - 1_000 }), body, sourceIp: '203.0.113.7' }, /^(?!The body)/],
  ['that carries no line or signature', { line: undefined, sig: undefined, body, sourceIp: '203.0.113.7' }, /line and its signature/],
] as const) {
  test(`refuses a report ${name}`, async () => {
    const verdict = await check().verify(input);
    assert.equal(verdict.ok, false);
    assert.ok(!verdict.ok);
    assert.equal(verdict.status, 401);
    assert.match(verdict.message, message);
  });
}

test('refuses the same report a second time, and keeps its nonce for twice the window', async () => {
  const held: Date[] = [];
  const store = memoryNonceStore(() => NOW);
  const nonces = { recordOnce: (key: string, at: Date) => { held.push(at); return store.recordOnce(key, at); } };
  const verify = check({}, nonces);
  const signed = report();
  assert.equal((await verify.verify({ ...signed, body, sourceIp: '203.0.113.7' })).ok, true);
  const again = await verify.verify({ ...signed, body, sourceIp: '203.0.113.7' });
  assert.deepEqual(again.ok ? null : again.message, 'This report was already received');
  assert.equal(held[0]?.getTime(), NOW + 2 * SESSION_LIMITS.window);
});

test('refuses a report, as unavailable, while the node list cannot be agreed', async () => {
  const verdict = await check({ node: () => Promise.reject(new Error('sources disagree')) }).verify({ ...report(), body, sourceIp: '203.0.113.7' });
  assert.deepEqual(verdict.ok ? null : verdict.status, 503);
});
