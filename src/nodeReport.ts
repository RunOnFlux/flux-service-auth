/**
 * A node-signed report: a batch a Flux node sends a service under its own key.
 *
 * The node names its collateral outpoint in a flux-node-report line over the body. The
 * report is accepted when the agreed node list holds that collateral, it arrives from
 * the address the node is listed at, the listed key signed the line for this network
 * within the session window, the line's digest is the body received, and its nonce is
 * new.
 */

import { NODE_REPORT_LINE, SESSION_LIMITS, parseLine, type SessionNetwork } from '@runonflux/flux-spec';
import { verifyNodeReport } from '@runonflux/flux-spec-backend';
import { bodyMatches, sha256 } from './body.ts';
import type { NetworkReader } from './network.ts';
import type { NonceStore } from './nonces.ts';
import type { Verdict } from './serviceAuth.ts';

/** The headers a node sends its report in. */
export const NODE_REPORT_HEADER = 'flux-node-report';
export const NODE_REPORT_SIG_HEADER = 'flux-node-report-sig';

export interface ReportingNode {
  /** Its collateral outpoint, `txid:vout`. */
  outpoint: string;
  /** The host it is listed at. */
  host: string;
}

export interface NodeReportInput {
  line: unknown;
  sig: unknown;
  /** The body as received. */
  body: Uint8Array;
  /** The address the report came from. */
  sourceIp: string;
}

export interface NodeReportCheck {
  verify(input: NodeReportInput): Promise<Verdict<ReportingNode>>;
}

export function createNodeReportCheck(options: {
  network: SessionNetwork;
  reader: NetworkReader;
  nonces: NonceStore;
  now?: () => number;
}): NodeReportCheck {
  const { network, reader, nonces } = options;
  const now = options.now ?? Date.now;
  const refuse = (message: string) => ({ ok: false as const, status: 401 as const, message });

  return {
    async verify({ line, sig, body, sourceIp }) {
      if (typeof line !== 'string' || typeof sig !== 'string') return refuse('A node report is a line and its signature');
      const parsed = parseLine(line, NODE_REPORT_LINE);
      if (!parsed) return refuse('Not a node report line');
      const { node } = parsed.fields;
      let entry;
      try {
        entry = await reader.node(node);
      } catch {
        return { ok: false, status: 503, message: 'The node list is unknown' };
      }
      if (!entry) return refuse(`No listed node holds collateral ${node}`);
      if (entry.host !== sourceIp) return refuse(`Node ${node} is listed at ${entry.host}, not ${sourceIp}`);
      const verified = await verifyNodeReport(line, sig, { publicKey: entry.publicKey, network, now: now() });
      if (!verified.ok) return refuse(verified.message);
      if (!bodyMatches(verified.contentDigest, sha256(body))) return refuse('The body is not the one the node signed');
      const { nonce, issued } = verified.replayKey;
      if (!await nonces.recordOnce(`node ${node} ${nonce}`, new Date(issued + 2 * SESSION_LIMITS.window))) {
        return refuse('This report was already received');
      }
      return { ok: true, value: { outpoint: node, host: entry.host } };
    },
  };
}
