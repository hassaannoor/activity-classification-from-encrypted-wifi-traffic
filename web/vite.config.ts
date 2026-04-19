import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In dev, run Flask on port 8000 (the server.py default) and Vite on 5173.
// Override with VITE_API_TARGET=http://127.0.0.1:8765 npm run dev.
const apiTarget = process.env.VITE_API_TARGET ?? 'http://127.0.0.1:8000';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true },
    },
  },
});
