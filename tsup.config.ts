import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  target: 'node18',
  clean: true,
  sourcemap: true,
  dts: false,
  splitting: false,
  minify: false,
  shims: true,
  treeshake: true,
  outDir: 'dist',
  // devDependency used only by the local sqlite backend (src/storage/loadKeyvSqlite.ts).
  // tsup bundles devDependencies by default; keep it a runtime import instead.
  external: ['@keyv/sqlite'],
});
