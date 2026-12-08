import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildGrantRevocation, signLine } from '@runonflux/flux-spec-crypto';
import { createNetworkReader, nodeEntryOf, reconcileNodeLists, type NodeEntry } from '../src/network.ts';
import { fakeFetch, fakeNode, success, wallet, type FakeNode } from './helpers.ts';

const SOURCES = ['https://a.test', 'https://b.test'];
const owner = wallet(11);
const other = wallet(12);
const NODES = Array.from({ length: 8 }, (_, i) => fakeNode(i + 1));
const entries = (nodes: FakeNode[]) => nodes.map(nodeEntryOf).filter((e): e is NodeEntry => e !== null);

function revocation(signer = owner, now = 1_800_000_000_000, fluxid = signer.address) {
  const line = buildGrantRevocation({ network: 'mainnet', fluxid, now });
  return { line, sig: signLine(line, signer) };
}

/** A network of NODES whose node API answers `path` with `answer(node)`. */
function network(answer: (node: FakeNode, path: string) => unknown, lists: FakeNode[][] = [NODES, NODES]) {
  return fakeFetch((url) => {
    const source = SOURCES.indexOf(url.replace(/\/daemon\/.*$/, ''));
    if (source !== -1) return success(lists[source] ?? []);
    const node = NODES.find((n) => url.startsWith(`http://${n.ip}:16127/`));
    if (!node) return new Error(`no route for ${url}`);
    const result = answer(node, url.slice(`http://${node.ip}:16127`.length));
    return result instanceof Error ? result : success(result);
  });
}

const reader = (fetch: ReturnType<typeof network>, extra = {}) => createNetworkReader('mainnet', {
  bootstrapUrls: SOURCES, fetch, random: () => 0, now: () => 1_800_000_100_000, ...extra,
});

test('a node list row becomes an entry only in its one canonical form', () => {
  assert.deepEqual(nodeEntryOf({ txhash: 'AB'.repeat(32), outidx: 1, pubkey: `02${'CD'.repeat(32)}`, ip: '203.0.113.7:16137' }), {
    outpoint: `${'ab'.repeat(32)}:1`, publicKey: `02${'cd'.repeat(32)}`, host: '203.0.113.7', apiUrl: 'http://203.0.113.7:16137',
  });
  assert.equal(nodeEntryOf({ txhash: 'AB'.repeat(32), outidx: 1, pubkey: '02ab', ip: '203.0.113.7' }), null);
  assert.equal(nodeEntryOf({ txhash: 'zz', outidx: 1, pubkey: `02${'cd'.repeat(32)}`, ip: '203.0.113.7' }), null);
  assert.equal(nodeEntryOf({ txhash: 'AB'.repeat(32), outidx: 1, pubkey: `02${'cd'.repeat(32)}`, ip: 'evil.test:80' }), null);
  assert.equal(nodeEntryOf({ txhash: 'AB'.repeat(32), outidx: 1, pubkey: `02${'cd'.repeat(32)}`, ip: '203.0.113.7:99999' }), null);
});

test('a forged source can remove nodes from the agreed list, but not add one or change one\'s key or address', () => {
  const honest = entries(NODES);
  const forged = honest.map((e, i) => (i === 0 ? { ...e, publicKey: `03${'ee'.repeat(32)}` } : e))
    .concat([{ outpoint: `${'ff'.repeat(32)}:0`, publicKey: `02${'ff'.repeat(32)}`, host: '198.51.100.1', apiUrl: 'http://198.51.100.1:16127' }]);
  const agreed = reconcileNodeLists([honest, forged], 0.5);
  assert.deepEqual(agreed.map((e) => e.outpoint), honest.slice(1).map((e) => e.outpoint));
});

test('takes the one answering list whole, and refuses lists the sources disagree on or none answered', () => {
  const honest = entries(NODES);
  assert.deepEqual(reconcileNodeLists([honest, []], 0.8), honest);
  assert.deepEqual(reconcileNodeLists([honest], 0.8), honest);
  assert.throws(() => reconcileNodeLists([[], []], 0.8), /no node list source answered/);
  const halfDifferent = honest.slice(0, 4).concat(entries(Array.from({ length: 4 }, (_, i) => fakeNode(50 + i))));
  assert.throws(() => reconcileNodeLists([honest, halfDifferent], 0.8), /disagree/);
});

test('reads the node list from the round-robin address unless given sources', async () => {
  const asked: string[] = [];
  const fetch = ((url: string) => {
    asked.push(url);
    return Promise.resolve(Response.json({ status: 'success', data: url.includes('/daemon/') ? NODES : { fluxTeamFluxID: '1Team', fluxSupportTeamFluxID: [] } }));
  }) as typeof globalThis.fetch;
  assert.deepEqual(await createNetworkReader('mainnet', { fetch, random: () => 0 }).teamIds(), ['1Team']);
  assert.deepEqual(asked.filter((u) => u.includes('/daemon/')), ['https://api.runonflux.io/daemon/viewdeterministicfluxnodelist']);
  assert.throws(() => createNetworkReader('mainnet', { bootstrapUrls: [] }), /no node list source/);
});

test('takes the latest revocation any answering node holds, so nodes withholding one cannot hide it', async () => {
  const older = revocation(owner, 1_700_000_000_000);
  const newer = revocation(owner, 1_800_000_000_000);
  const fetch = network((node) => (node.ip.endsWith('.3') ? newer : node.ip.endsWith('.1') ? older : null));
  assert.equal(await reader(fetch).revocationCutoff(owner.address), 1_800_000_000_000);
});

test('ignores a node answering a revocation the Flux ID did not sign, or one naming another Flux ID', async () => {
  const fetch = network((node) => (node.ip.endsWith('.1') ? revocation(other, 1_800_000_000_000, owner.address)
    : node.ip.endsWith('.2') ? revocation(other) : null));
  assert.equal(await reader(fetch).revocationCutoff(owner.address), null);
});

test('refuses to answer a revocation when too few nodes answer', async () => {
  const fetch = network((node) => (Number(node.ip.split('.')[3]) <= 3 ? new Error('down') : null));
  await assert.rejects(reader(fetch).revocationCutoff(owner.address), /2 of 5 nodes answered, 3 needed/);
});

test('asks a fresh sample of the agreed nodes, and keeps a revocation answer for at most a minute', async () => {
  let clock = 1_800_000_100_000;
  const fetch = network(() => null);
  const read = reader(fetch, { now: () => clock });
  await read.revocationCutoff(owner.address);
  const asked = fetch.calls.filter((u) => u.includes('/session/revocation/')).length;
  assert.equal(asked, 5);
  clock += 59_000;
  await read.revocationCutoff(owner.address);
  assert.equal(fetch.calls.filter((u) => u.includes('/session/revocation/')).length, 5);
  clock += 1_000;
  await read.revocationCutoff(owner.address);
  assert.equal(fetch.calls.filter((u) => u.includes('/session/revocation/')).length, 10);
});

test('asks once for requests about one Flux ID that arrive together', async () => {
  const fetch = network(() => null);
  const read = reader(fetch);
  await Promise.all([read.revocationCutoff(owner.address), read.revocationCutoff(owner.address), read.revocationCutoff(owner.address)]);
  assert.equal(fetch.calls.filter((u) => u.includes('/session/revocation/')).length, 5);
});

test('takes the flux team a clear majority of answering nodes names', async () => {
  const team = { fluxTeamFluxID: '1Team', fluxSupportTeamFluxID: ['1Support'] };
  const fetch = network((node) => (node.ip.endsWith('.1') ? { fluxTeamFluxID: '1Forged', fluxSupportTeamFluxID: [] } : team));
  assert.deepEqual(await reader(fetch).teamIds(), ['1Support', '1Team']);
});

test('refuses a flux team the answering nodes split on', async () => {
  const fetch = network((node) => (Number(node.ip.split('.')[3]) % 2 === 0
    ? { fluxTeamFluxID: '1A', fluxSupportTeamFluxID: [] }
    : Number(node.ip.split('.')[3]) <= 3 ? { fluxTeamFluxID: '1B', fluxSupportTeamFluxID: [] } : new Error('down')));
  await assert.rejects(reader(fetch).teamIds(), /no clear flux team/);
});

test('after a failed node list read, refuses at once for thirty seconds before reading again', async () => {
  let clock = 1_800_000_100_000;
  let up = false;
  const fetch = fakeFetch((url) => (up ? (url.includes('/daemon/') ? success(NODES) : success(null)) : new Error('down')));
  const read = reader(fetch, { now: () => clock });
  await assert.rejects(read.nodes());
  const tried = fetch.calls.length;
  up = true;
  clock += 29_000;
  await assert.rejects(read.nodes());
  assert.equal(fetch.calls.length, tried);
  clock += 1_000;
  assert.equal((await read.nodes()).length, NODES.length);
});

test('after a failed flux team read, refuses at once for thirty seconds before reading again', async () => {
  let clock = 1_800_000_100_000;
  let split = true;
  const fetch = network((node) => ({ fluxTeamFluxID: split ? `1T${node.ip}` : '1Team', fluxSupportTeamFluxID: [] }));
  const read = reader(fetch, { now: () => clock });
  await assert.rejects(read.teamIds(), /no clear flux team/);
  const tried = fetch.calls.filter((u) => u.includes('/flux/fluxids')).length;
  split = false;
  clock += 29_000;
  await assert.rejects(read.teamIds(), /unknown/);
  assert.equal(fetch.calls.filter((u) => u.includes('/flux/fluxids')).length, tried);
  clock += 1_000;
  assert.deepEqual(await read.teamIds(), ['1Team']);
});

test('answers a node by its collateral from the agreed list only', async () => {
  const forgedSecond = NODES.slice(1).concat([fakeNode(99)]);
  const fetch = network(() => null, [NODES.concat([fakeNode(99)]), forgedSecond]);
  const read = reader(fetch, { minAgreeFraction: 0.5 });
  assert.equal(await read.node(`${(1).toString(16).padStart(64, '0')}:0`), null);
  assert.equal((await read.node(`${(2).toString(16).padStart(64, '0')}:0`))?.host, '203.0.113.2');
  assert.equal((await read.node(`${(99).toString(16).padStart(64, '0')}:0`))?.host, '203.0.113.99');
});
