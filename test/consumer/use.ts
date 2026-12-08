// Compiled by CI's consume job against the packed package, as a strict TypeScript consumer.
import {
  createNetworkReader, createServiceAuth, memoryNonceStore, requireCaller, type FluxCaller,
} from '@runonflux/flux-service-auth';

const reader = createNetworkReader('mainnet', { bootstrapUrls: ['https://a.example', 'https://b.example'] });
const auth = createServiceAuth({ serviceName: 'api.example.com', network: 'mainnet', reader, nonces: memoryNonceStore() });
const middleware = requireCaller(auth, { body: 'stream' });
const caller: FluxCaller = { fluxid: '1x', via: 'grant', team: false };
// @ts-expect-error a network outside mainnet, testnet and labnet
createServiceAuth({ serviceName: 'api.example.com', network: 'devnet', reader, nonces: memoryNonceStore() });
void middleware;
void caller;
