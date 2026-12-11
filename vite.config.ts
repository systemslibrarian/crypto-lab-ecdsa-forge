import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-ecdsa-forge/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'ecdsa-forge-python-kit.zip', prefix: 'ecdsa-forge-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  server: { port: 4631 },
  preview: { port: 4631 },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'test/**/*.test.ts'],
    exclude: ['e2e/**'],
  },
});
