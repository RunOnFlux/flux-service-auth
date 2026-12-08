import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import formidable from 'formidable';
import { SessionClient, buildGrant, rawSessionSigner, signLine } from '@runonflux/flux-spec-crypto';
import { contentDigest } from '@runonflux/flux-spec';
import { createServiceAuth } from '../src/serviceAuth.ts';
import { memoryNonceStore } from '../src/nonces.ts';
import { fluxCaller, keepRawBody, requireCaller, signedBodyReceived } from '../src/express.ts';
import type { NetworkReader } from '../src/network.ts';
import { wallet } from './helpers.ts';

const SERVICE = 'api.fluxdrive.runonflux.io';
const owner = wallet(41);
const signer = rawSessionSigner('Ed25519', new Uint8Array(32).fill(42));
const reader: NetworkReader = {
  nodes: () => Promise.resolve([]),
  node: () => Promise.resolve(null),
  revocationCutoff: () => Promise.resolve(null),
  teamIds: () => Promise.resolve(['1Team']),
};
const auth = createServiceAuth({ serviceName: SERVICE, network: 'mainnet', reader, nonces: memoryNonceStore() });

let server: Server;
let base: string;
const uploads: { kept: boolean; text: string }[] = [];

before(async () => {
  const app = express();
  app.get('/files', requireCaller(auth), (req, res) => { res.json({ caller: fluxCaller(req) }); });
  app.post('/json', express.json({ verify: keepRawBody }), requireCaller(auth), (req, res) => {
    res.json({ caller: fluxCaller(req)?.fluxid, body: req.body as unknown });
  });
  app.post('/unkept', express.json(), requireCaller(auth), (_req, res) => { res.json({ reached: true }); });
  app.post('/legacy', express.json({ verify: keepRawBody }), requireCaller(auth, {
    legacy: (req) => Promise.resolve((req.headers['zelidauth'] as string | undefined)?.startsWith('zelid=1Legacy') ? '1Legacy' : null),
  }), (req, res) => { res.json({ caller: fluxCaller(req) }); });
  app.post('/upload', requireCaller(auth, { body: 'stream' }), (req, res) => {
    const form = formidable({});
    form.parse(req, (err, fields) => {
      void (async () => {
        if (err) { res.status(400).end(); return; }
        const kept = await signedBodyReceived(req);
        uploads.push({ kept, text: fields['text']?.[0] ?? '' });
        res.json({ kept });
      })();
    });
  });
  server = createServer(app);
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
});

after(() => { server.close(); });

/** A client that signs for SERVICE and sends to this test server. */
function client(transform: (init: RequestInit) => RequestInit = (i) => i) {
  const { line: grant } = buildGrant({ network: 'mainnet', fluxid: owner.address, keyid: signer.keyid, lifetimeMs: 3_600_000 });
  return new SessionClient({
    signer,
    grant,
    sig: signLine(grant, owner),
    fetch: (url: string | URL | Request, init?: RequestInit) => {
      const { pathname, search } = new URL(url instanceof Request ? url.url : url.toString());
      return fetch(`${base}${pathname}${search}`, transform(init ?? {}));
    },
  });
}

const send = (path: string, init: RequestInit = {}, transform?: (i: RequestInit) => RequestInit, options = {}) =>
  client(transform).fetch(`https://${SERVICE}${path}`, init, { target: SERVICE, ...options });

test('admits a grant-signed read as its Flux ID', async () => {
  const res = await send('/files');
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { caller: { fluxid: owner.address, via: 'grant', team: false } });
});

test('admits a JSON body that is the one the request signed', async () => {
  const res = await send('/json', { method: 'POST', body: '{"name":"a"}', headers: { 'content-type': 'application/json' } });
  assert.deepEqual(await res.json(), { caller: owner.address, body: { name: 'a' } });
});

test('refuses a JSON body other than the one the request signed', async () => {
  const res = await send('/json', { method: 'POST', body: '{"name":"a"}', headers: { 'content-type': 'application/json' } },
    (init) => ({ ...init, body: '{"name":"b"}' }));
  assert.equal(res.status, 401);
  assert.match(((await res.json()) as { message: string }).message, /not the one the request signed/);
});

test('refuses a body the route\'s parser did not keep for checking', async () => {
  const res = await send('/unkept', { method: 'POST', body: '{"name":"a"}', headers: { 'content-type': 'application/json' } });
  assert.equal(res.status, 401);
  assert.match(((await res.json()) as { message: string }).message, /not checked/);
});

test('admits a zelidauth caller through the service\'s own check, and refuses one it does not accept', async () => {
  const ok = await fetch(`${base}/legacy`, { method: 'POST', headers: { zelidauth: 'zelid=1Legacy&signature=s&loginPhrase=p', 'content-type': 'application/json' }, body: '{}' });
  assert.deepEqual(await ok.json(), { caller: { fluxid: '1Legacy', via: 'zelidauth', team: false } });
  const refused = await fetch(`${base}/legacy`, { method: 'POST', headers: { zelidauth: 'zelid=1Other', 'content-type': 'application/json' }, body: '{}' });
  assert.equal(refused.status, 401);
});

/** A multipart body built whole, so its bytes can be signed. */
function multipart(text: string) {
  const boundary = 'fluxtestboundary';
  const body = new TextEncoder().encode(
    `--${boundary}\r\nContent-Disposition: form-data; name="text"\r\n\r\n${text}\r\n`
    + `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\n${'x'.repeat(200_000)}\r\n--${boundary}--\r\n`,
  );
  return { body, type: `multipart/form-data; boundary=${boundary}` };
}

test('hands a streamed upload to the route whole, and confirms it is the body the request signed', async () => {
  const { body, type } = multipart('signed');
  const res = await send('/upload', { method: 'POST', body, headers: { 'content-type': type } });
  assert.deepEqual(await res.json(), { kept: true });
  assert.deepEqual(uploads.at(-1), { kept: true, text: 'signed' });
});

test('tells the route a streamed upload is not the body the request signed', async () => {
  const signedUpload = multipart('signed');
  const swapped = multipart('swappd');
  const res = await send('/upload', { method: 'POST', body: signedUpload.body, headers: { 'content-type': signedUpload.type } },
    (init) => ({ ...init, body: swapped.body }), { contentDigest: contentDigest(signedUpload.body) });
  assert.deepEqual(await res.json(), { kept: false });
  assert.deepEqual(uploads.at(-1), { kept: false, text: 'swappd' });
});

test('refuses a grant that does not verify even when the request also carries a zelidauth login the service accepts', async () => {
  const res = await send('/legacy', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json', zelidauth: 'zelid=1Legacy&signature=s&loginPhrase=p' } },
    undefined, { target: 'storage.runonflux.io' });
  assert.equal(res.status, 401);
});

test('takes a grant over a zelidauth login on a route that accepts both', async () => {
  const res = await send('/legacy', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json', zelidauth: 'zelid=1Legacy&signature=s&loginPhrase=p' } });
  assert.deepEqual(await res.json(), { caller: { fluxid: owner.address, via: 'grant', team: false } });
});

test('refuses a request with no credential', async () => {
  const res = await fetch(`${base}/files`);
  assert.equal(res.status, 401);
});
