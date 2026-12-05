/**
 * Minimal Keyv storage adapter for Google Cloud Firestore.
 *
 * Replaces the unmaintained `keyv-firestore@2.1.0` package, which pinned
 * `@google-cloud/firestore@6` (and through it vulnerable google-gax,
 * @grpc/grpc-js and protobufjs releases).
 *
 * INVARIANT — document compatibility with keyv-firestore@2.1.0. Production
 * OAuth client registrations and in-flight authorization codes were written
 * by that package; this adapter must read and write the exact same
 * documents or every connected user has to sign in again:
 *
 *   path:   {collection}/{namespace}/{namespace}/{key without "namespace:"}
 *   fields: { value: <string produced by Keyv's serializer> }
 *
 * The serialized string is Keyv's own `{"value":...,"expires":<ms>}` JSON.
 * Keyv (not this adapter) serializes, deserializes and enforces `expires`
 * on read, exactly as it did with keyv-firestore. The `ttl` argument to
 * `set` is ignored, as keyv-firestore ignored it; no Firestore TTL field is
 * written. Keyv always sets `namespace` on the store before first use.
 *
 * Only the methods Keyv requires (get, set, delete, clear) are implemented.
 * Values are never logged — they contain OAuth state and PKCE challenges.
 */

import {
  Firestore,
  type CollectionReference,
  type DocumentReference,
} from '@google-cloud/firestore';
import { EventEmitter } from 'node:events';
import { log } from '../utils.js';

export interface FirestoreKeyvStoreOptions {
  /** Top-level Firestore collection, e.g. "discogs-oauth-clients". */
  collection: string;
  /** GCP project ID. Ignored when `firestore` is supplied. */
  projectId?: string;
  /** Pre-built client (tests, emulator). Defaults to `new Firestore({ projectId })`. */
  firestore?: Firestore;
}

/**
 * Firestore document-ID rules: no '/', not '.' or '..', not __reserved__,
 * at most 1500 bytes. Keys can be caller-supplied (client_id on /authorize,
 * code on /token), and a key containing '/' would otherwise address a
 * deeper document path. All keys this app writes (UUIDs, `mcp-<uuid>`) pass.
 */
export function isSafeDocumentId(docId: string): boolean {
  return (
    docId.length > 0 &&
    !docId.includes('/') &&
    docId !== '.' &&
    docId !== '..' &&
    !/^__.*__$/.test(docId) &&
    Buffer.byteLength(docId, 'utf8') <= 1500
  );
}

/** Short, non-reversible label for a key so logs never carry full IDs. */
function keyLabel(docId: string): string {
  return `${docId.slice(0, 8)}...(${docId.length})`;
}

export class FirestoreKeyvStore extends EventEmitter {
  /** Set by Keyv from its `namespace` option before any read or write. */
  namespace?: string;
  /** Keyv reads `opts` on adapters; kept for parity with keyv-firestore. */
  readonly opts: { collection: string; projectId?: string };

  private readonly firestore: Firestore;
  private readonly collectionName: string;

  constructor(options: FirestoreKeyvStoreOptions) {
    super();
    if (typeof options.collection !== 'string' || options.collection.length === 0) {
      throw new Error('FirestoreKeyvStore: "collection" must be a non-empty string');
    }
    this.collectionName = options.collection;
    this.opts = { collection: options.collection, projectId: options.projectId };
    this.firestore = options.firestore ?? new Firestore({ projectId: options.projectId });
    log.info(`FirestoreKeyvStore: initialized for collection=${options.collection}`);
  }

  /** {collection}/{namespace}/{namespace} — same nesting as keyv-firestore. */
  private namespaceCollection(): CollectionReference {
    const namespace = this.requireNamespace();
    return this.firestore.collection(this.collectionName).doc(namespace).collection(namespace);
  }

  private requireNamespace(): string {
    if (!this.namespace) {
      throw new Error('FirestoreKeyvStore: namespace is not set (Keyv must set it before use)');
    }
    return this.namespace;
  }

  /**
   * Keyv passes keys as "namespace:key". keyv-firestore stripped that prefix
   * by length unconditionally; we strip it only when present, which gives
   * the identical document ID for every key Keyv actually sends.
   */
  documentIdFor(key: string): string {
    const prefix = `${this.requireNamespace()}:`;
    return key.startsWith(prefix) ? key.slice(prefix.length) : key;
  }

  private docRef(key: string): DocumentReference {
    return this.namespaceCollection().doc(this.documentIdFor(key));
  }

  async get(key: string): Promise<unknown> {
    const docId = this.documentIdFor(key);
    if (!isSafeDocumentId(docId)) {
      log.warn(
        `FirestoreKeyvStore.get rejected unsafe key ns=${this.namespace} len=${docId.length}`,
      );
      return undefined;
    }
    try {
      const snapshot = await this.docRef(key).get();
      const found = snapshot.exists;
      log.debug(
        `FirestoreKeyvStore.get ns=${this.namespace} key=${keyLabel(docId)} found=${found}`,
      );
      return found ? snapshot.get('value') : undefined;
    } catch (err) {
      log.error(
        `FirestoreKeyvStore.get failed ns=${this.namespace} key=${keyLabel(docId)}: ${(err as Error).message}`,
      );
      throw err;
    }
  }

  async set(key: string, value: unknown, _ttl?: number): Promise<boolean> {
    const docId = this.documentIdFor(key);
    if (!isSafeDocumentId(docId)) {
      throw new Error(`FirestoreKeyvStore.set: unsafe document id (len=${docId.length})`);
    }
    try {
      // Whole-document overwrite with a single `value` field, as keyv-firestore did.
      await this.docRef(key).set({ value });
      log.debug(`FirestoreKeyvStore.set ns=${this.namespace} key=${keyLabel(docId)}`);
      return true;
    } catch (err) {
      log.error(
        `FirestoreKeyvStore.set failed ns=${this.namespace} key=${keyLabel(docId)}: ${(err as Error).message}`,
      );
      throw err;
    }
  }

  async delete(key: string): Promise<boolean> {
    const docId = this.documentIdFor(key);
    if (!isSafeDocumentId(docId)) {
      log.warn(
        `FirestoreKeyvStore.delete rejected unsafe key ns=${this.namespace} len=${docId.length}`,
      );
      return false;
    }
    try {
      const ref = this.docRef(key);
      const snapshot = await ref.get();
      if (!snapshot.exists) {
        log.debug(
          `FirestoreKeyvStore.delete ns=${this.namespace} key=${keyLabel(docId)} existed=false`,
        );
        return false;
      }
      await ref.delete();
      log.debug(
        `FirestoreKeyvStore.delete ns=${this.namespace} key=${keyLabel(docId)} existed=true`,
      );
      return true;
    } catch (err) {
      log.error(
        `FirestoreKeyvStore.delete failed ns=${this.namespace} key=${keyLabel(docId)}: ${(err as Error).message}`,
      );
      throw err;
    }
  }

  /**
   * Deletes every document in this namespace's subcollection, 100 at a time.
   * Required by Keyv's adapter contract; the app never calls it.
   */
  async clear(): Promise<void> {
    const collection = this.namespaceCollection();
    let deleted = 0;
    for (;;) {
      const snapshot = await collection.limit(100).get();
      if (snapshot.empty) break;
      const batch = this.firestore.batch();
      for (const doc of snapshot.docs) batch.delete(doc.ref);
      await batch.commit();
      deleted += snapshot.size;
    }
    log.info(`FirestoreKeyvStore.clear ns=${this.namespace} deleted=${deleted}`);
  }
}
