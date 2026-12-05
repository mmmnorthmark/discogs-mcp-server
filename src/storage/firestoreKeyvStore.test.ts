/**
 * Document-compatibility tests for FirestoreKeyvStore against the retired
 * keyv-firestore@2.1.0 layout.
 *
 * Production OAuth clients and codes were written by keyv-firestore. If this
 * adapter derives a different path or field shape, every connected user must
 * sign in again. These tests pin the layout with an in-memory fake Firestore
 * that records raw document paths and data.
 *
 * Golden shapes come from two sources:
 * 1. keyv-firestore@2.1.0 index.js: doc path
 *    `{collection}/{namespace}/{namespace}/{key.slice(namespace.length + 1)}`,
 *    data `{ value }` where value is the string Keyv passes to `store.set`.
 * 2. Read-only inspection of the live dev collections (2026-12-04):
 *    codes docs hold `value` = JSON string with keys [value, expires(int)];
 *    client docs hold `value` = JSON string with keys [value] only.
 */

import Keyv from 'keyv';
import type { Firestore } from '@google-cloud/firestore';
import { describe, expect, it } from 'vitest';
import { FirestoreKeyvStore, isSafeDocumentId } from './firestoreKeyvStore.js';

type DocData = Record<string, unknown>;

/** Minimal fake of the Firestore surface the adapter uses. Keyed by full path. */
function createFakeFirestore(): { firestore: Firestore; docs: Map<string, DocData> } {
  const docs = new Map<string, DocData>();

  const docRef = (path: string) => ({
    path,
    collection: (name: string) => collectionRef(`${path}/${name}`),
    get: async () => ({
      exists: docs.has(path),
      get: (field: string) => docs.get(path)?.[field],
    }),
    set: async (data: DocData) => {
      docs.set(path, structuredClone(data));
    },
    delete: async () => {
      docs.delete(path);
    },
  });

  const collectionRef = (path: string) => ({
    doc: (id: string) => {
      if (!id || id.includes('/')) throw new Error(`invalid document id: ${id}`);
      return docRef(`${path}/${id}`);
    },
    limit: (n: number) => ({
      get: async () => {
        const matching = [...docs.keys()]
          .filter((p) => p.startsWith(`${path}/`) && !p.slice(path.length + 1).includes('/'))
          .slice(0, n)
          .map((p) => ({ ref: docRef(p) }));
        return { empty: matching.length === 0, size: matching.length, docs: matching };
      },
    }),
  });

  const firestore = {
    collection: (name: string) => collectionRef(name),
    batch: () => {
      const pending: string[] = [];
      return {
        delete: (ref: { path: string }) => pending.push(ref.path),
        commit: async () => pending.forEach((p) => docs.delete(p)),
      };
    },
  } as unknown as Firestore;

  return { firestore, docs };
}

/**
 * keyv-firestore@2.1.0's read path, transcribed verbatim from its index.js
 * (`_doc` + `get`). Used to prove documents we write are readable by the
 * old code, i.e. a rollback to the previous revision keeps working.
 */
async function readLikeKeyvFirestore(
  firestore: Firestore,
  collection: string,
  namespace: string,
  key: string,
): Promise<unknown> {
  const prefix = `${namespace}:`;
  const doc = await firestore
    .collection(collection)
    .doc(namespace)
    .collection(namespace)
    .doc(key.slice(prefix.length))
    .get();
  return doc.exists ? doc.get('value') : undefined;
}

const CODES_COLLECTION = 'discogs-oauth-codes';
const CODES_NAMESPACE = 'discogs-oauth-codes';
const CLIENTS_COLLECTION = 'discogs-oauth-clients';
const CLIENTS_NAMESPACE = 'discogs-oauth-clients';
const CODE_TTL_MS = 15 * 60 * 1000;

function makeKeyv<T>(firestore: Firestore, collection: string, namespace: string, ttl?: number) {
  const store = new FirestoreKeyvStore({ collection, firestore });
  return { keyv: new Keyv<T>({ store, namespace, ttl }), store };
}

describe('FirestoreKeyvStore — keyv-firestore@2.1.0 document compatibility', () => {
  it('reads an authorization code document written in the old format', async () => {
    const { firestore, docs } = createFakeFirestore();
    const codeKey = 'test-code-written-by-old-store';
    const payload = {
      clientId: 'client-abc',
      codeChallenge: 'challenge-xyz',
      redirectUri: 'https://example.com/callback',
      state: 'state-123',
      scopes: ['openid'],
    };
    // Exactly what keyv-firestore stored: one `value` field holding Keyv's JSON.
    docs.set(`${CODES_COLLECTION}/${CODES_NAMESPACE}/${CODES_NAMESPACE}/${codeKey}`, {
      value: JSON.stringify({ value: payload, expires: Date.now() + 60_000 }),
    });

    const { keyv } = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS);
    expect(await keyv.get(codeKey)).toEqual(payload);
  });

  it('reads an OAuth client document (no expires) written in the old format', async () => {
    const { firestore, docs } = createFakeFirestore();
    const clientId = 'a'.repeat(40);
    const client = {
      client_id: clientId,
      client_name: 'Example MCP client',
      redirect_uris: ['https://example.com/cb'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      client_id_issued_at: 1764806400,
    };
    docs.set(`${CLIENTS_COLLECTION}/${CLIENTS_NAMESPACE}/${CLIENTS_NAMESPACE}/${clientId}`, {
      value: JSON.stringify({ value: client }),
    });

    const { keyv } = makeKeyv(firestore, CLIENTS_COLLECTION, CLIENTS_NAMESPACE);
    expect(await keyv.get(clientId)).toEqual(client);
  });

  it('writes codes at the old path with the old field shape, readable by the old code', async () => {
    const { firestore, docs } = createFakeFirestore();
    const { keyv } = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS);
    const codeKey = 'test-code-written-by-new-store';
    const payload = { clientId: 'c', codeChallenge: 'x', redirectUri: 'https://e/cb' };

    const before = Date.now();
    await keyv.set(codeKey, payload);

    const path = `${CODES_COLLECTION}/${CODES_NAMESPACE}/${CODES_NAMESPACE}/${codeKey}`;
    expect([...docs.keys()]).toEqual([path]);
    const raw = docs.get(path)!;
    expect(Object.keys(raw)).toEqual(['value']);
    expect(typeof raw.value).toBe('string');
    const parsed = JSON.parse(raw.value as string);
    expect(Object.keys(parsed).sort()).toEqual(['expires', 'value']);
    expect(parsed.value).toEqual(payload);
    expect(Number.isInteger(parsed.expires)).toBe(true);
    expect(parsed.expires).toBeGreaterThanOrEqual(before + CODE_TTL_MS);

    // The previous revision (keyv-firestore + Keyv) can read what we wrote.
    const oldRaw = await readLikeKeyvFirestore(
      firestore,
      CODES_COLLECTION,
      CODES_NAMESPACE,
      `${CODES_NAMESPACE}:${codeKey}`,
    );
    expect(oldRaw).toBe(raw.value);
  });

  it('writes clients without an expires field, matching live dev documents', async () => {
    const { firestore, docs } = createFakeFirestore();
    const { keyv } = makeKeyv(firestore, CLIENTS_COLLECTION, CLIENTS_NAMESPACE);
    const clientId = 'b'.repeat(40);
    await keyv.set(clientId, { client_id: clientId, redirect_uris: ['https://e/cb'] });

    const raw = docs.get(
      `${CLIENTS_COLLECTION}/${CLIENTS_NAMESPACE}/${CLIENTS_NAMESPACE}/${clientId}`,
    )!;
    expect(Object.keys(JSON.parse(raw.value as string))).toEqual(['value']);
  });

  it('round-trips through a separate Keyv instance (cross-instance read)', async () => {
    const { firestore } = createFakeFirestore();
    const a = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS).keyv;
    const b = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS).keyv;
    await a.set('k1', { clientId: 'c' });
    expect(await b.get('k1')).toEqual({ clientId: 'c' });
  });
});

describe('FirestoreKeyvStore — expiry and deletion', () => {
  it('does not serve an expired code and deletes its document', async () => {
    const { firestore, docs } = createFakeFirestore();
    const path = `${CODES_COLLECTION}/${CODES_NAMESPACE}/${CODES_NAMESPACE}/expired-code`;
    docs.set(path, {
      value: JSON.stringify({ value: { clientId: 'c' }, expires: Date.now() - 1 }),
    });

    const { keyv } = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS);
    expect(await keyv.get('expired-code')).toBeUndefined();
    expect(docs.has(path)).toBe(false);
  });

  it('delete returns true for an existing key and false for a missing one', async () => {
    const { firestore, docs } = createFakeFirestore();
    const { keyv } = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS);
    await keyv.set('present', { clientId: 'c' });
    expect(await keyv.delete('present')).toBe(true);
    expect(await keyv.delete('present')).toBe(false);
    expect(docs.size).toBe(0);
  });

  it('clear removes only this namespace subcollection', async () => {
    const { firestore, docs } = createFakeFirestore();
    const codes = makeKeyv(firestore, CODES_COLLECTION, CODES_NAMESPACE, CODE_TTL_MS).keyv;
    const clients = makeKeyv(firestore, CLIENTS_COLLECTION, CLIENTS_NAMESPACE).keyv;
    for (let i = 0; i < 3; i++) await codes.set(`c${i}`, { clientId: 'c' });
    await clients.set('keep', { client_id: 'keep' });

    await codes.clear();
    expect([...docs.keys()]).toEqual([
      `${CLIENTS_COLLECTION}/${CLIENTS_NAMESPACE}/${CLIENTS_NAMESPACE}/keep`,
    ]);
  });
});

describe('FirestoreKeyvStore — guards', () => {
  it('rejects an empty collection name', () => {
    const { firestore } = createFakeFirestore();
    expect(() => new FirestoreKeyvStore({ collection: '', firestore })).toThrow(/collection/);
  });

  it('refuses to touch Firestore before Keyv sets a namespace', async () => {
    const { firestore } = createFakeFirestore();
    const store = new FirestoreKeyvStore({ collection: 'c', firestore });
    await expect(store.get('k')).rejects.toThrow(/namespace/);
  });

  it('strips the namespace prefix exactly as keyv-firestore did', () => {
    const { firestore } = createFakeFirestore();
    const store = new FirestoreKeyvStore({ collection: 'c', firestore });
    store.namespace = 'discogs-oauth-codes';
    expect(store.documentIdFor('discogs-oauth-codes:abc')).toBe('abc');
  });

  it('never reads a nested path for a caller-supplied key containing "/"', async () => {
    const { firestore, docs } = createFakeFirestore();
    // A document that a slash-containing client_id would otherwise address.
    docs.set(`${CLIENTS_COLLECTION}/${CLIENTS_NAMESPACE}/${CLIENTS_NAMESPACE}/a/b/c`, {
      value: JSON.stringify({ value: { client_id: 'planted' } }),
    });
    const { keyv } = makeKeyv(firestore, CLIENTS_COLLECTION, CLIENTS_NAMESPACE);
    expect(await keyv.get('a/b/c')).toBeUndefined();
    expect(await keyv.delete('a/b/c')).toBe(false);
    expect(await keyv.get('https://example.com/client.json')).toBeUndefined();
    expect(docs.size).toBe(1);
  });

  it('accepts the key shapes the app writes and rejects reserved ones', () => {
    expect(isSafeDocumentId('mcp-00000000-0000-4000-8000-000000000000')).toBe(true);
    expect(isSafeDocumentId('00000000-0000-4000-8000-000000000000')).toBe(true);
    for (const bad of ['', '.', '..', '__name__', 'a/b', 'x'.repeat(1501)]) {
      expect(isSafeDocumentId(bad)).toBe(false);
    }
  });
});
