/**
 * A service's check of a grant-signed request.
 *
 * The browser's session key signed this request for this service (its host name is the
 * request's target), under a grant the caller's wallet signed. Accepted once per nonce,
 * and refused for a grant issued before the caller's latest "log out everywhere".
 * Services act for the grant's own Flux ID: a request carrying a delegation or a team
 * approval is refused.
 */

import { AUTH_SCHEME, SESSION_LIMITS, parseAuthorization, type SessionNetwork } from '@runonflux/flux-spec';
import { verifySessionRequest } from '@runonflux/flux-spec-backend';
import type { NonceStore } from './nonces.ts';
import type { NetworkReader } from './network.ts';

export interface GrantCaller {
  /** The Flux ID the grant is for. */
  fluxid: string;
  /** Whether that Flux ID is a flux team Flux ID. */
  team: boolean;
  /** The SHA-256 of the body the request signed, or null for a request that signed none. */
  signedBody: Uint8Array | null;
}

export type Verdict<T> =
  | { ok: true; value: T }
  | { ok: false; status: 401 | 503; message: string };

/** A request as it arrived: the method, the path and query exactly as received, and its headers. */
export interface SignedRequest {
  method: string;
  target: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface ServiceAuthOptions {
  /** This service's host name, as the browser names it in the request's `flux-target`. */
  serviceName: string;
  network: SessionNetwork;
  /** Where revocations and the flux team come from (createNetworkReader). */
  reader: NetworkReader;
  /** Where accepted nonces are kept; mongoNonceStore for a service with more than one process. */
  nonces: NonceStore;
  /** The start of the network's session log, ms: a grant issued before it is refused. */
  issuedFrom?: number;
  now?: () => number;
}

export interface ServiceAuth {
  /** Whether a request presents a session grant at all. */
  presentsGrant(headers: SignedRequest['headers']): boolean;
  /**
   * Checks the request's signature, grant, nonce and revocation: everything but the
   * body, which bodyMatches then compares with the caller's signedBody.
   */
  verify(request: SignedRequest): Promise<Verdict<GrantCaller>>;
}

const GRANT_HEADER = new RegExp(`^\\s*${AUTH_SCHEME}\\s`, 'i');

function header(headers: SignedRequest['headers'], name: string): string | undefined {
  const value = headers[name];
  return Array.isArray(value) ? value[0] : value;
}

export function createServiceAuth(options: ServiceAuthOptions): ServiceAuth {
  const { serviceName, network, reader, nonces } = options;
  const now = options.now ?? Date.now;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(serviceName)) {
    throw new TypeError('serviceName is a lowercase host name');
  }

  return {
    presentsGrant(headers) {
      return GRANT_HEADER.test(header(headers, 'authorization') ?? '');
    },

    async verify(request) {
      // A credential that is not one is refused before anything is read from the network.
      if (parseAuthorization(header(request.headers, 'authorization')) === null) {
        return { ok: false, status: 401, message: 'Authorization is not a FluxGrant credential' };
      }
      let teamIds: string[];
      try {
        teamIds = await reader.teamIds();
      } catch {
        return { ok: false, status: 503, message: 'The flux team Flux IDs are unknown' };
      }
      let result;
      try {
        result = await verifySessionRequest(
          { method: request.method.toUpperCase(), target: request.target, headers: request.headers },
          {
            now: now(),
            network,
            ownTarget: serviceName,
            teamIds,
            revocationCutoff: (fluxid: string) => reader.revocationCutoff(fluxid),
            ...(options.issuedFrom === undefined ? {} : { issuedFrom: options.issuedFrom }),
          },
        );
      } catch {
        return { ok: false, status: 503, message: 'The grant could not be checked against the network' };
      }
      if (!result.ok) return { ok: false, status: 401, message: result.message };
      if (result.approvalKey !== undefined) return { ok: false, status: 401, message: 'This service takes no team approval' };
      const { key, nonce, created } = result.replayKey;
      if (!await nonces.recordOnce(`grant ${key} ${nonce}`, new Date(created * 1000 + 2 * SESSION_LIMITS.window))) {
        return { ok: false, status: 401, message: 'This request was already received' };
      }
      return { ok: true, value: { fluxid: result.fluxid, team: result.team, signedBody: result.contentDigest ?? null } };
    },
  };
}
