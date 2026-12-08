import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SessionClient, buildDelegation, buildGrant, rawSessionSigner, signLine,
} from '@runonflux/flux-spec-crypto';
import { SESSION_LIMITS } from '@runonflux/flux-spec';
import { createServiceAuth } from '../src/serviceAuth.ts';
import { memoryNonceStore } from '../src/nonces.ts';
import type { NetworkReader } from '../src/network.ts';
import { wallet } from './helpers.ts';

const SERVICE = 'api.fluxdrive.runonflux.io';
const owner = wallet(21);
const signer = rawSessionSigner('Ed25519', new Uint8Array(32).fill(22));

function readerOf(overrides: Partial<NetworkReader> = {}): NetworkReader {
  return {
    nodes: () => Promise.resolve([]),
    node: () => Promise.resolve(null),
    revocationCutoff: () => Promise.resolve(null),
    teamIds: () => Promise.resolve(['1Team']),
    ...overrides,
  };
}

/** What the browser sends: the request as the service receives it. */
async function signed(path: string, options: {
  target?: string; method?: string; body?: string; now?: number; extra?: Record<string, string>;
} = {}) {
  const now = options.now ?? Date.now();
  const { line: grant } = buildGrant({ network: 'mainnet', fluxid: owner.address, keyid: signer.keyid, lifetimeMs: 3_600_000, now });
  let sent: { url: string; init: RequestInit } | undefined;
  const client = new SessionClient({
    signer,
    grant,
    sig: signLine(grant, owner),
    now: () => now,
    fetch: (url: string | URL | Request, init?: RequestInit) => { sent = { url: url instanceof Request ? url.url : url.toString(), init: init ?? {} }; return Promise.resolve(new Response('{}')); },
  });
  await client.fetch(`https://${SERVICE}${path}`, { method: options.method ?? 'GET', ...(options.body ? { body: options.body } : {}) },
    { target: options.target ?? SERVICE, ...(options.extra ? { delegation: options.extra as never } : {}) });
  if (!sent) throw new Error('nothing sent');
  const headers: Record<string, string> = {};
  new Headers(sent.init.headers).forEach((value, name) => { headers[name] = value; });
  const url = new URL(sent.url);
  return { method: options.method ?? 'GET', target: url.pathname + url.search, headers };
}

function auth(reader = readerOf()) {
  return createServiceAuth({ serviceName: SERVICE, network: 'mainnet', reader, nonces: memoryNonceStore() });
}

test('accepts a request the owner\'s session key signed for this service, as the owner', async () => {
  const verdict = await auth().verify(await signed('/api/v1/files?page=2'));
  assert.equal(verdict.ok, true);
  assert.ok(verdict.ok);
  assert.equal(verdict.value.fluxid, owner.address);
  assert.equal(verdict.value.team, false);
});

test('answers the SHA-256 of the body the request signed', async () => {
  const verdict = await auth().verify(await signed('/api/v1/upload', { method: 'POST', body: '{"a":1}' }));
  assert.ok(verdict.ok);
  assert.equal(Buffer.from(verdict.value.signedBody ?? []).toString('hex'),
    '015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862');
});

test('refuses a request signed for another service', async () => {
  const verdict = await auth().verify(await signed('/api/v1/files', { target: 'storage.runonflux.io' }));
  assert.deepEqual(verdict.ok ? null : verdict.status, 401);
});

test('refuses a request whose path or method is not the one signed', async () => {
  const request = await signed('/api/v1/files?page=2');
  assert.equal((await auth().verify({ ...request, target: '/api/v1/files?page=3' })).ok, false);
  assert.equal((await auth().verify({ ...request, method: 'DELETE' })).ok, false);
});

test('refuses the same request a second time', async () => {
  const check = auth();
  const request = await signed('/api/v1/files');
  assert.equal((await check.verify(request)).ok, true);
  const again = await check.verify(request);
  assert.deepEqual(again.ok ? null : again.message, 'This request was already received');
});

test('keeps a request\'s nonce until twice the window after the request was signed', async () => {
  const held: Date[] = [];
  const store = memoryNonceStore();
  const nonces = { recordOnce: (key: string, at: Date) => { held.push(at); return store.recordOnce(key, at); } };
  const signedAt = Date.now();
  const check = createServiceAuth({ serviceName: SERVICE, network: 'mainnet', reader: readerOf(), nonces });
  assert.equal((await check.verify(await signed('/api/v1/files', { now: signedAt }))).ok, true);
  assert.equal(held[0]?.getTime(), Math.floor(signedAt / 1000) * 1000 + 2 * SESSION_LIMITS.window);
});

test('refuses a grant issued before the Flux ID\'s revocation cutoff, and accepts one issued after it', async () => {
  const issued = Date.now() - 60_000;
  const revoked = auth(readerOf({ revocationCutoff: () => Promise.resolve(issued + 1) }));
  assert.equal((await revoked.verify(await signed('/api/v1/files', { now: issued }))).ok, false);
  const earlier = auth(readerOf({ revocationCutoff: () => Promise.resolve(issued - 1) }));
  assert.equal((await earlier.verify(await signed('/api/v1/files', { now: issued }))).ok, true);
});

test('refuses a grant, as unavailable, when the network cannot say whether it was revoked', async () => {
  const verdict = await auth(readerOf({ revocationCutoff: () => Promise.reject(new Error('too few nodes')) }))
    .verify(await signed('/api/v1/files'));
  assert.deepEqual(verdict.ok ? null : verdict.status, 503);
});

test('refuses a grant, as unavailable, while the flux team is unknown', async () => {
  const verdict = await auth(readerOf({ teamIds: () => Promise.reject(new Error('no majority')) }))
    .verify(await signed('/api/v1/files'));
  assert.deepEqual(verdict.ok ? null : verdict.status, 503);
});

test('refuses a request carrying a delegation: a service acts for the grant\'s own Flux ID', async () => {
  const appOwner = wallet(23);
  const { line } = buildDelegation({ network: 'mainnet', fluxid: appOwner.address, to: owner.address, app: 'web', scopes: ['control'], lifetimeMs: 86_400_000 });
  const verdict = await auth().verify(await signed('/api/v1/files', { extra: { delegation: line, 'delegation-sig': signLine(line, appOwner) } }));
  assert.deepEqual(verdict.ok ? null : verdict.status, 401);
});

test('refuses a credential that is not one without reading the network', async () => {
  let reads = 0;
  const counted = readerOf({ teamIds: () => { reads += 1; return Promise.resolve(['1Team']); } });
  const verdict = await auth(counted).verify({ method: 'GET', target: '/x', headers: { authorization: 'FluxGrant grant="x"' } });
  assert.deepEqual(verdict, { ok: false, status: 401, message: 'Authorization is not a FluxGrant credential' });
  assert.equal(reads, 0);
});

test('presents a grant only for a FluxGrant Authorization header', async () => {
  const check = auth();
  assert.equal(check.presentsGrant((await signed('/x')).headers), true);
  assert.equal(check.presentsGrant({ authorization: 'zelidauth zelid=1&signature=2' }), false);
  assert.equal(check.presentsGrant({}), false);
});

test('needs a lowercase host name for this service', () => {
  for (const serviceName of ['Api.FluxDrive.io', 'localhost', 'https://a.b', 'a..b']) {
    assert.throws(() => createServiceAuth({ serviceName, network: 'mainnet', reader: readerOf(), nonces: memoryNonceStore() }));
  }
});
