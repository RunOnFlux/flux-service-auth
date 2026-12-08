# @runonflux/flux-service-auth

Accept Flux session grants in a Node.js service.

A user signs in once: their wallet signs a grant naming a session key their browser holds.
Each request the browser then sends is signed by that key, for one service, once. This
package checks such a request in a service: the grant, the request signature, its body, its
one-time nonce, and whether the user has since signed "log out everywhere". It also checks
batches a Flux node signs with its own key (`flux-node-report`).

Formats and signature checks are `@runonflux/flux-spec`'s; this package adds what a service
needs around them: reading the network, keeping nonces, and Express middleware.

## Use

```js
import express from 'express';
import { MongoClient } from 'mongodb';
import {
  createNetworkReader, createServiceAuth, mongoNonceStore,
  requireCaller, keepRawBody, fluxCaller, signedBodyReceived,
} from '@runonflux/flux-service-auth';

const reader = createNetworkReader('mainnet', {
  // At least two node list sources; prefer one you operate beside the public one.
  bootstrapUrls: ['https://api.runonflux.io', 'https://node.example.com'],
});
const nonces = await mongoNonceStore(db.collection('session_nonces'));
const auth = createServiceAuth({
  serviceName: 'api.example.runonflux.io', // as the browser names this service
  network: 'mainnet',
  reader,
  nonces,
});

// A JSON route: the parser keeps the bytes, the middleware checks them.
app.post('/api/v1/files', express.json({ verify: keepRawBody }), requireCaller(auth, {
  legacy: async (req) => checkZelidauth(req), // the service's existing check, until grants replace it
}), (req, res) => {
  const { fluxid, via } = fluxCaller(req);
  // ...
});

// A streamed upload: the route starts reading the body at once, and keeps nothing
// until the body is confirmed to be the one the request signed.
app.post('/api/v1/upload', requireCaller(auth, { body: 'stream' }), (req, res) => {
  form.parse(req, async (err, fields, files) => {
    if (err || !(await signedBodyReceived(req))) return discard(files);
    // ...
  });
});
```

A node-signed batch:

```js
import { createNodeReportCheck, NODE_REPORT_HEADER, NODE_REPORT_SIG_HEADER } from '@runonflux/flux-service-auth';

const reports = createNodeReportCheck({ network: 'mainnet', reader, nonces });
const verdict = await reports.verify({
  line: req.headers[NODE_REPORT_HEADER],
  sig: req.headers[NODE_REPORT_SIG_HEADER],
  body: rawBody,
  sourceIp, // the address your proxy forwards, never a header the client sets
});
if (verdict.ok) store(events, verdict.value.outpoint);
```

## What a grant-signed request must be

- **For this service.** Its `flux-target` is `serviceName`.
- **Signed by the grant's key, over this method, path, query and body digest,** within five
  minutes of this service's clock.
- **New.** Its nonce is accepted once; the nonce store keeps it until a copy would be too old.
  Use `mongoNonceStore` when the service runs as more than one process.
- **Not revoked.** A grant issued before the Flux ID's latest "log out everywhere" is refused.
- **The grant's own.** A request carrying a delegation or a team approval is refused: a
  service acts for the grant's Flux ID.

A request presenting a grant is never passed to the `legacy` check, whatever it carries.

## How the network is read

No single source decides anything:

- **The node list** comes from every `bootstrapUrls` source (at least two) and holds only the
  entries all of them agree on, key and address included. A forged source can remove nodes,
  never add one or change one. The list is refused when the sources disagree materially.
- **Each read asks a fresh random sample of nodes** from that list (`sampleSize`, default 5)
  directly, and fails with fewer than `minResponders` answers (default 3).
- **A revocation** is the latest any answering node holds. It carries the wallet's signature,
  so one honest node is enough; a node can only withhold one.
- **The flux team's Flux IDs**, which carry no signature, are what a clear majority of the
  answering nodes say (at least two, and more than any other answer).

When the network cannot answer, a grant is refused with 503: a cutoff that cannot be read is
never taken as "not revoked".

## Requirements

- Node.js 24 or later.
- Rate-limit requests by caller address in front of these checks. Anyone can make a wallet and
  sign a valid grant, and a grant from a Flux ID not seen in the last minute costs one read of
  `sampleSize` nodes.
- `req.originalUrl` must be the path and query exactly as the browser sent them: a proxy in
  front of the service must not rewrite them.
- A `body: 'stream'` route must start reading the body before it awaits anything, and must
  keep nothing until `signedBodyReceived(req)` is true.

## Develop

```sh
npm ci
npm run verify                                    # typecheck, lint, tests, build
MONGO_URL=mongodb://127.0.0.1:27017 npm run test:mongo
```

## License

Blue Oak Model License 1.0.0.
