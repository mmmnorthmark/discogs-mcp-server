/**
 * Lazy loader for the SQLite Keyv adapter (local development only).
 *
 * `@keyv/sqlite` is a devDependency: it pulls in sqlite3, node-gyp and tar,
 * none of which belong in the production image (Cloud Run uses Firestore).
 * It is marked external in tsup.config.ts so the build never bundles it, and
 * it is imported dynamically so memory/firestore deployments never load it.
 * A production install (`pnpm install --prod`) does not contain it, so
 * STORAGE_BACKEND=sqlite there fails loudly here instead of silently.
 */

import type KeyvSqliteType from '@keyv/sqlite';
import { log } from '../utils.js';

export async function loadKeyvSqlite(): Promise<typeof KeyvSqliteType> {
  try {
    return (await import('@keyv/sqlite')).default;
  } catch (err) {
    const message =
      'STORAGE_BACKEND=sqlite could not load @keyv/sqlite. It is a devDependency, so ' +
      'production installs (pnpm install --prod) do not contain it; locally, sqlite3 ' +
      'also needs its native binding built (allowBuilds.sqlite3 in pnpm-workspace.yaml). ' +
      `Use STORAGE_BACKEND=memory or firestore instead. Cause: ${(err as Error).message}`;
    log.error(message);
    throw new Error(message, { cause: err });
  }
}
