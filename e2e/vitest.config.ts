import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');

export default defineConfig({
  resolve: {
    alias: {
      '@shared': path.resolve(projectRoot, 'src/shared'),
      '@main': path.resolve(projectRoot, 'src/main'),
      '@renderer': path.resolve(projectRoot, 'src/renderer'),
    },
  },
  test: {
    root: __dirname,
    environment: 'node',
    globals: false,
    clearMocks: true,
    fileParallelism: false,
    include: ['**/*.test.ts'],
    exclude: [
      'node_modules',
      '.sandbox',
      'dist',
      '../dist',
      '../dist-electron',
      '../dist-renderer',
      '../release',
    ],
    testTimeout: 60000,
    hookTimeout: 30000,
  },
});
