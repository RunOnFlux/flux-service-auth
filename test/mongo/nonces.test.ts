import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { MongoClient } from 'mongodb';
import { mongoNonceStore } from '../../src/nonces.ts';

// Run with MONGO_URL pointing at a MongoDB this test may write to: `npm run test:mongo`.
const url = process.env['MONGO_URL'];
if (!url) throw new Error('MONGO_URL is required for the MongoDB tests');
const client = new MongoClient(url);
const collection = client.db(`flux_service_auth_test_${String(process.pid)}`).collection<{ _id: string; expiresAt: Date }>('nonces');

after(async () => {
  await collection.db.dropDatabase();
  await client.close();
});

test('records a key once, and refuses it again while it is held', async () => {
  const store = await mongoNonceStore(collection);
  const until = new Date(Date.now() + 60_000);
  assert.equal(await store.recordOnce('k1', until), true);
  assert.equal(await store.recordOnce('k1', until), false);
});

test('accepts exactly one of many copies arriving together', async () => {
  const store = await mongoNonceStore(collection);
  const until = new Date(Date.now() + 60_000);
  const results = await Promise.all(Array.from({ length: 20 }, () => store.recordOnce('k2', until)));
  assert.equal(results.filter(Boolean).length, 1);
});

test('expires a key through a TTL index on expiresAt', async () => {
  await mongoNonceStore(collection);
  const indexes = await collection.indexes();
  const ttl = indexes.find((i) => i.name === 'nonce_expiry');
  assert.ok(ttl);
  assert.deepEqual(ttl.key, { expiresAt: 1 });
  assert.equal(ttl.expireAfterSeconds, 0);
});
