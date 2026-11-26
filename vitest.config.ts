import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@shared': path.resolve(__dirname, 'src/shared'),
      '@main': path.resolve(__dirname, 'src/main'),
      '@renderer': path.resolve(__dirname, 'src/renderer'),
    },
  },
  test: {
    environment: 'node',
    globals: false,
    clearMocks: true,
    include: ['tests/**/*.test.ts'],
    exclude: ['node_modules', 'dist', 'dist-electron', 'dist-renderer', 'release'],
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});
