/**
 * Express middleware: the caller of a request, from a session grant or, while services
 * still accept it, the service's own zelidauth check.
 *
 * A grant-signed request's body must be the one its session key signed:
 * - `body: 'parsed'` (the default) checks the bytes Express's body parser read, kept by
 *   `keepRawBody` (`express.json({ verify: keepRawBody })`). A request with a body the
 *   parser did not keep is refused.
 * - `body: 'stream'` is for a route that reads the request as it arrives (a multipart
 *   upload). The request stays paused while the grant is checked; the middleware then
 *   starts hashing it and hands it to the route in the same turn, so the route must
 *   start reading the body before it awaits anything. The route awaits
 *   `signedBodyReceived(req)` before it keeps anything the body carried.
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import { bodyMatches, hashStream, sha256 } from './body.ts';
import type { GrantCaller, ServiceAuth } from './serviceAuth.ts';

export interface FluxCaller {
  fluxid: string;
  /** How the caller proved it: a session grant, or a zelidauth login. */
  via: 'grant' | 'zelidauth';
  /** Whether a flux team Flux ID; false for a zelidauth login, whose team the service decides. */
  team: boolean;
}

interface CallerState {
  caller: FluxCaller;
  bodyReceived: Promise<boolean>;
}

const STATE = Symbol('fluxCaller');

/** The request as the middleware sees it: Node's request with what Express adds. */
export type Request = IncomingMessage & {
  originalUrl?: string;
  rawBody?: Buffer;
  [STATE]?: CallerState;
};
export type Response = ServerResponse;
export type Next = (err?: unknown) => void;

/** For a body parser's `verify` option: keeps the bytes it read on the request. */
export function keepRawBody(req: IncomingMessage, _res: ServerResponse, buf: Buffer): void {
  (req as Request).rawBody = buf;
}

/** The caller the middleware admitted, or undefined on a request it did not handle. */
export function fluxCaller(req: IncomingMessage): FluxCaller | undefined {
  return (req as Request)[STATE]?.caller;
}

/**
 * Whether the body a `body: 'stream'` route received is the one its request signed;
 * true for a zelidauth caller, whose request signs no body. Resolves once the body has
 * been read; false when it ended early.
 */
export function signedBodyReceived(req: IncomingMessage): Promise<boolean> {
  const state = (req as Request)[STATE];
  if (!state) return Promise.reject(new Error('requireCaller did not handle this request'));
  return state.bodyReceived;
}

export interface RequireCallerOptions {
  /** 'parsed' (default) or 'stream'; see the module comment. */
  body?: 'parsed' | 'stream';
  /**
   * The service's own check of a request without a grant: the Flux ID of the zelidauth
   * login it carries, or null. Absent, such a request is refused.
   */
  legacy?: (req: Request) => Promise<string | null>;
  /** Writes a refusal; by default `{ status: 'error', message }` with the status code. */
  refuse?: (res: Response, status: number, message: string) => void;
}

function defaultRefuse(res: Response, status: number, message: string): void {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ status: 'error', message }));
}

function carriesBody(req: IncomingMessage): boolean {
  const length = req.headers['content-length'];
  return req.headers['transfer-encoding'] !== undefined || (length !== undefined && length !== '0');
}

/** Middleware that admits a request's caller or answers the refusal itself. */
export function requireCaller(auth: ServiceAuth, options: RequireCallerOptions = {}) {
  const mode = options.body ?? 'parsed';
  const refuse = options.refuse ?? defaultRefuse;

  return async function requireFluxCaller(req: Request, res: Response, next: Next): Promise<void> {
    try {
      if (auth.presentsGrant(req.headers)) {
        const verdict = await auth.verify({ method: req.method ?? 'GET', target: req.originalUrl ?? req.url ?? '/', headers: req.headers });
        if (!verdict.ok) {
          refuse(res, verdict.status, verdict.message);
          return;
        }
        const caller: GrantCaller = verdict.value;
        let bodyReceived: Promise<boolean>;
        if (mode === 'stream') {
          // Nothing has read the body yet: the hash and the route's reader start together.
          bodyReceived = hashStream(req).then((received) => bodyMatches(caller.signedBody, received), () => false);
        } else {
          const raw = req.rawBody;
          if (raw === undefined && carriesBody(req)) {
            refuse(res, 401, 'The body of this request was not checked against its signature');
            return;
          }
          if (!bodyMatches(caller.signedBody, sha256(raw ?? new Uint8Array(0)))) {
            refuse(res, 401, 'The body is not the one the request signed');
            return;
          }
          bodyReceived = Promise.resolve(true);
        }
        req[STATE] = { caller: { fluxid: caller.fluxid, via: 'grant', team: caller.team }, bodyReceived };
        next();
        return;
      }

      const fluxid = options.legacy ? await options.legacy(req) : null;
      if (!fluxid) {
        refuse(res, 401, 'Sign in to call this');
        return;
      }
      req[STATE] = { caller: { fluxid, via: 'zelidauth', team: false }, bodyReceived: Promise.resolve(true) };
      next();
    } catch (err) {
      next(err);
    }
  };
}
