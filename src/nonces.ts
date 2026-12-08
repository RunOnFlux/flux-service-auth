/**
 * The one-time nonces of accepted requests, each kept until a copy of its request is too
 * old to be accepted, so a request is accepted once.
 */

export interface NonceStore {
  /**
   * Records `key` until `expiresAt`. True the first time; false when it is already held,
   * including when two copies of a request arrive together.
   */
  recordOnce(key: string, expiresAt: Date): Promise<boolean>;
}

/** The part of a MongoDB collection the nonce store uses. */
export interface NonceCollection {
  createIndex(keys: Record<string, 1>, options: { expireAfterSeconds: number; name: string }): Promise<unknown>;
  insertOne(doc: { _id: string; expiresAt: Date }): Promise<unknown>;
}

const DUPLICATE_KEY = 11000;

function isDuplicateKey(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: unknown }).code === DUPLICATE_KEY;
}

/**
 * A nonce store in a MongoDB collection: one document per nonce, its key the `_id`, so
 * the insert itself decides which of two copies is first. MongoDB's TTL monitor deletes
 * a document once `expiresAt` has passed; a key is never accepted again before then.
 */
export async function mongoNonceStore(collection: NonceCollection): Promise<NonceStore> {
  await collection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: 'nonce_expiry' });
  return {
    async recordOnce(key, expiresAt) {
      try {
        await collection.insertOne({ _id: key, expiresAt });
        return true;
      } catch (err) {
        if (isDuplicateKey(err)) return false;
        throw err;
      }
    },
  };
}

/**
 * A nonce store in this process's memory. Only for a service that runs as one process:
 * a second process would accept a copy the first already accepted.
 */
export function memoryNonceStore(now: () => number = Date.now): NonceStore {
  const held = new Map<string, number>();
  return {
    recordOnce(key, expiresAt) {
      const at = now();
      if (held.size > 100_000) for (const [k, until] of held) if (until <= at) held.delete(k);
      const until = held.get(key);
      if (until !== undefined && until > at) return Promise.resolve(false);
      held.set(key, expiresAt.getTime());
      return Promise.resolve(true);
    },
  };
}
