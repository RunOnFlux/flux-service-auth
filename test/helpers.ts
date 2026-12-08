import { createPublicKey, createPrivateKey } from 'node:crypto';
import { p2pkhAddressOf } from '@runonflux/flux-spec-crypto';
import type { Fetch } from '../src/network.ts';

export interface Wallet {
  kind: 'btc';
  privateKey: Uint8Array;
  address: string;
  publicKeyHex: string;
}

/** The compressed secp256k1 public key of a 32-byte private key, as hex. */
function compressedPublicKey(privateKey: Uint8Array): string {
  const der = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'), Buffer.from(privateKey), Buffer.from('a00706052b8104000a', 'hex'),
  ]);
  const jwk = createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'sec1' })).export({ format: 'jwk' });
  const x = Buffer.from(jwk.x ?? '', 'base64url');
  const y = Buffer.from(jwk.y ?? '', 'base64url');
  const last = y[y.length - 1] ?? 0;
  return Buffer.concat([Buffer.from([last % 2 === 0 ? 2 : 3]), x]).toString('hex');
}

/** A secp256k1 wallet whose private key is 32 bytes of `fill`. */
export function wallet(fill: number): Wallet {
  const privateKey = new Uint8Array(32).fill(fill);
  return { kind: 'btc', privateKey, address: p2pkhAddressOf(privateKey), publicKeyHex: compressedPublicKey(privateKey) };
}

export interface FakeNode {
  txhash: string;
  outidx: number;
  pubkey: string;
  ip: string;
}

export function fakeNode(i: number, pubkey = '02'.padEnd(66, String(i % 10))): FakeNode {
  return { txhash: i.toString(16).padStart(64, '0'), outidx: 0, pubkey, ip: `203.0.113.${String(i)}` };
}

type Answer = { status?: number; body: unknown } | Error;

/**
 * A fetch answering each URL from `route`; a node's API is `http://<ip>:16127`. Every
 * call is recorded.
 */
export function fakeFetch(route: (url: string) => Answer | Promise<Answer>): Fetch & { calls: string[] } {
  const calls: string[] = [];
  const fn = async (input: string | URL | Request) => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push(url);
    const answer = await route(url);
    if (answer instanceof Error) throw answer;
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200 });
  };
  return Object.assign(fn, { calls });
}

export const success = (data: unknown) => ({ body: { status: 'success', data } });
