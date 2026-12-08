/**
 * What a service reads from the Flux network, read so that no single source decides it.
 *
 * - The node list comes from the bootstrap sources, `https://api.runonflux.io` unless
 *   others are given. With more than one, it holds only the entries every answering
 *   source agrees on: a forged source can remove nodes from it, never add its own or
 *   change a node's key or address.
 * - A fact is asked of a random sample of nodes from that list, freshly drawn for each
 *   read, and a read with too few answers fails.
 * - A grant revocation is the latest any answering node holds: it carries the wallet's
 *   own signature, so one honest node is enough and a node can only withhold one.
 * - The flux team's Flux IDs, which carry no signature, are what a clear majority of the
 *   answering nodes say.
 */

import { verifyGrantRevocation } from '@runonflux/flux-spec-backend';
import type { SessionNetwork } from '@runonflux/flux-spec';

export type Fetch = typeof globalThis.fetch;

/** A node of the network's node list. */
export interface NodeEntry {
  /** Its collateral outpoint, `txid:vout`, lowercase. */
  outpoint: string;
  /** The key it signs with, lowercase hex. */
  publicKey: string;
  /** The host it is listed at. */
  host: string;
  /** Its API, `http://host:port`. */
  apiUrl: string;
}

export interface NetworkReadOptions {
  /**
   * Node list sources: Flux node APIs or the round-robin address. Default
   * `[DEFAULT_BOOTSTRAP_URL]`; more than one are cross-checked.
   */
  bootstrapUrls?: string[];
  fetch?: Fetch;
  now?: () => number;
  /** Uniform in [0, 1), for the sample. */
  random?: () => number;
  /** Nodes asked for each read. */
  sampleSize?: number;
  /** Answers a read needs; fewer and it fails. */
  minResponders?: number;
  /** The share of the smallest source list the agreed list must keep, or the list is refused. */
  minAgreeFraction?: number;
}

/** InFlux's round-robin address, TLS-verified. */
export const DEFAULT_BOOTSTRAP_URL = 'https://api.runonflux.io';

const NODE_LIST_TTL_MS = 5 * 60_000;
const REVOCATION_TTL_MS = 60_000;
const TEAM_TTL_MS = 60 * 60_000;
const READ_TIMEOUT_MS = 4_000;
const NODE_LIST_TIMEOUT_MS = 20_000;
const MAX_CACHED_REVOCATIONS = 50_000;
const DEFAULT_API_PORT = 16127;
const RETRY_AFTER_FAILURE_MS = 30_000;

const OUTPOINT = /^[0-9a-f]{64}:\d{1,5}$/;
const HEX_KEY = /^(?:0[23][0-9a-f]{64}|04[0-9a-f]{128})$/;

async function getData(fetch: Fetch, url: string, timeoutMs: number): Promise<unknown> {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' });
  if (!res.ok) throw new Error(`${url}: HTTP ${String(res.status)}`);
  const json = (await res.json()) as { status?: unknown; data?: unknown } | null;
  if (json?.status !== 'success') throw new Error(`${url}: the node answered no success`);
  return json.data;
}

/** One deterministic node list row as a NodeEntry, or null when it is not one. */
export function nodeEntryOf(row: unknown): NodeEntry | null {
  if (typeof row !== 'object' || row === null) return null;
  const { txhash, outidx, pubkey, ip } = row as Record<string, unknown>;
  if (typeof txhash !== 'string' || typeof pubkey !== 'string' || typeof ip !== 'string') return null;
  const index = typeof outidx === 'number' ? outidx : Number(outidx);
  if (!Number.isInteger(index) || index < 0) return null;
  const outpoint = `${txhash.toLowerCase()}:${String(index)}`;
  const publicKey = pubkey.toLowerCase();
  if (!OUTPOINT.test(outpoint) || !HEX_KEY.test(publicKey)) return null;
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/.exec(ip);
  if (!match?.[1]) return null;
  const port = match[2] === undefined ? DEFAULT_API_PORT : Number(match[2]);
  if (port < 1 || port > 65535) return null;
  return { outpoint, publicKey, host: match[1], apiUrl: `http://${match[1]}:${String(port)}` };
}

/**
 * The entries every answering list holds unchanged; one answering list is taken whole.
 * Throws when no list answered, or when the agreement keeps less than `minAgreeFraction`
 * of the smallest list.
 */
export function reconcileNodeLists(lists: NodeEntry[][], minAgreeFraction: number): NodeEntry[] {
  const answered = lists.filter((list) => list.length > 0);
  const [first, ...rest] = answered;
  if (!first) throw new Error('no node list source answered');
  const same = (e: NodeEntry) => `${e.outpoint} ${e.publicKey} ${e.apiUrl}`;
  const others = rest.map((list) => new Set(list.map(same)));
  const agreed = first.filter((entry) => others.every((set) => set.has(same(entry))));
  const smallest = Math.min(...answered.map((list) => list.length));
  if (agreed.length < Math.ceil(minAgreeFraction * smallest)) {
    throw new Error(`the node list sources disagree: ${String(agreed.length)} agreed of at least ${String(smallest)}`);
  }
  return agreed;
}

/** Up to `n` distinct items, uniformly at random. */
export function sample<T>(items: readonly T[], n: number, random: () => number): T[] {
  const pool = items.slice();
  const take = Math.max(0, Math.min(n, pool.length));
  for (let i = 0; i < take; i += 1) {
    const j = i + Math.floor(random() * (pool.length - i));
    const a = pool[i];
    const b = pool[j];
    if (a === undefined || b === undefined) break;
    pool[i] = b;
    pool[j] = a;
  }
  return pool.slice(0, take);
}

function isSigned(value: unknown): value is { line: string; sig: string } {
  return typeof value === 'object' && value !== null
    && typeof (value as { line?: unknown }).line === 'string'
    && typeof (value as { sig?: unknown }).sig === 'string';
}

export interface NetworkReader {
  /** The agreed node list. Rejects when it cannot be agreed. */
  nodes(): Promise<NodeEntry[]>;
  /** The agreed entry for a collateral outpoint, or null when the agreed list has none. */
  node(outpoint: string): Promise<NodeEntry | null>;
  /**
   * The cutoff of the Flux ID's latest "log out everywhere", ms, or null when it signed
   * none. Rejects when too few nodes answer: a grant whose cutoff is unknown is refused.
   */
  revocationCutoff(fluxid: string): Promise<number | null>;
  /** The flux team's Flux IDs. Rejects until a clear majority has answered once. */
  teamIds(): Promise<string[]>;
}

export function createNetworkReader(network: SessionNetwork, options: NetworkReadOptions = {}): NetworkReader {
  const sources = [...new Set(options.bootstrapUrls ?? [DEFAULT_BOOTSTRAP_URL])];
  if (sources.length === 0) throw new TypeError('bootstrapUrls names no node list source');
  const fetch = options.fetch ?? globalThis.fetch;
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const sampleSize = options.sampleSize ?? 5;
  const minResponders = options.minResponders ?? 3;
  const minAgreeFraction = options.minAgreeFraction ?? 0.8;
  if (minResponders < 2 || minResponders > sampleSize) throw new TypeError('minResponders is at least 2 and at most sampleSize');

  let list: { entries: NodeEntry[]; byOutpoint: Map<string, NodeEntry>; readAt: number } | null = null;
  let listing: Promise<void> | null = null;
  let listFailedAt = -Infinity;

  async function readList(): Promise<void> {
    const settled = await Promise.allSettled(sources.map(
      (url) => getData(fetch, `${url}/daemon/viewdeterministicfluxnodelist`, NODE_LIST_TIMEOUT_MS),
    ));
    const lists = settled.map((r) => (r.status === 'fulfilled' && Array.isArray(r.value)
      ? r.value.map(nodeEntryOf).filter((e): e is NodeEntry => e !== null)
      : []));
    const entries = reconcileNodeLists(lists, minAgreeFraction);
    list = { entries, byOutpoint: new Map(entries.map((e) => [e.outpoint, e])), readAt: now() };
  }

  async function agreedList(): Promise<NonNullable<typeof list>> {
    // After a failed read the list is not read again for a while: a request meanwhile is
    // answered from the list held, or refused at once.
    if ((!list || now() - list.readAt >= NODE_LIST_TTL_MS) && now() - listFailedAt >= RETRY_AFTER_FAILURE_MS) {
      listing ??= readList()
        .catch((err: unknown) => { listFailedAt = now(); throw err; })
        .finally(() => { listing = null; });
      try {
        await listing;
      } catch (err) {
        if (!list) throw err;
      }
    }
    if (!list) throw new Error('the node list is unknown');
    return list;
  }

  /** Asks a fresh sample; resolves the answers of those that gave one, at least minResponders. */
  async function ask<T>(path: string, read: (data: unknown) => Promise<T> | T): Promise<T[]> {
    const { entries } = await agreedList();
    const chosen = sample(entries, sampleSize, random);
    const settled = await Promise.allSettled(chosen.map(
      async (node) => read(await getData(fetch, `${node.apiUrl}${path}`, READ_TIMEOUT_MS)),
    ));
    const answers = settled.flatMap((r) => (r.status === 'fulfilled' ? [r.value] : []));
    if (answers.length < minResponders) {
      throw new Error(`${path}: ${String(answers.length)} of ${String(chosen.length)} nodes answered, ${String(minResponders)} needed`);
    }
    return answers;
  }

  const revocations = new Map<string, { before: number | null; readAt: number }>();
  const revocationReads = new Map<string, Promise<number | null>>();

  async function readRevocation(fluxid: string): Promise<number | null> {
    const cutoffs = await ask(`/session/revocation/${encodeURIComponent(fluxid)}`, async (data) => {
      if (data === null) return null;
      if (!isSigned(data)) throw new Error('not a signed revocation');
      const verified = await verifyGrantRevocation(data.line, data.sig, { network, now: now() });
      if (!verified.ok) throw new Error(verified.message);
      if (verified.fluxid !== fluxid) throw new Error(`the revocation names ${verified.fluxid}`);
      return verified.before;
    });
    const held = cutoffs.filter((c): c is number => c !== null);
    return held.length === 0 ? null : Math.max(...held);
  }

  let team: { ids: string[]; readAt: number } | null = null;
  let teaming: Promise<void> | null = null;
  let teamFailedAt = -Infinity;

  async function readTeam(): Promise<void> {
    const answers = await ask('/flux/fluxids', (data) => {
      const { fluxTeamFluxID, fluxSupportTeamFluxID } = (data ?? {}) as Record<string, unknown>;
      const support = Array.isArray(fluxSupportTeamFluxID) ? fluxSupportTeamFluxID as unknown[] : [fluxSupportTeamFluxID];
      return [...new Set([fluxTeamFluxID, ...support].filter((id): id is string => typeof id === 'string' && id !== ''))].sort();
    });
    const votes = new Map<string, number>();
    for (const ids of answers) votes.set(JSON.stringify(ids), (votes.get(JSON.stringify(ids)) ?? 0) + 1);
    const ranked = [...votes.entries()].sort((a, b) => b[1] - a[1]);
    const [best, second] = ranked;
    if (!best || best[1] < 2 || (second !== undefined && second[1] >= best[1])) {
      throw new Error('the answering nodes name no clear flux team');
    }
    const ids = JSON.parse(best[0]) as string[];
    if (ids.length === 0) throw new Error('the answering nodes name no flux team Flux ID');
    team = { ids, readAt: now() };
  }

  return {
    async nodes() {
      return (await agreedList()).entries;
    },

    async node(outpoint) {
      return (await agreedList()).byOutpoint.get(outpoint) ?? null;
    },

    async revocationCutoff(fluxid) {
      const held = revocations.get(fluxid);
      if (held && now() - held.readAt < REVOCATION_TTL_MS) return held.before;
      // Requests for one Flux ID arriving together share one read.
      let reading = revocationReads.get(fluxid);
      if (!reading) {
        reading = readRevocation(fluxid).finally(() => revocationReads.delete(fluxid));
        revocationReads.set(fluxid, reading);
      }
      const before = await reading;
      if (revocations.size >= MAX_CACHED_REVOCATIONS) {
        for (const [id, entry] of revocations) if (now() - entry.readAt >= REVOCATION_TTL_MS) revocations.delete(id);
        if (revocations.size >= MAX_CACHED_REVOCATIONS) revocations.clear();
      }
      revocations.set(fluxid, { before, readAt: now() });
      return before;
    },

    async teamIds() {
      if ((!team || now() - team.readAt >= TEAM_TTL_MS) && now() - teamFailedAt >= RETRY_AFTER_FAILURE_MS) {
        teaming ??= readTeam()
          .catch((err: unknown) => { teamFailedAt = now(); throw err; })
          .finally(() => { teaming = null; });
        try {
          await teaming;
        } catch (err) {
          if (!team) throw err;
        }
      }
      if (!team) throw new Error('the flux team Flux IDs are unknown');
      return team.ids;
    },
  };
}
