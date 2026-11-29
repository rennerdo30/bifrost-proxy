import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// Where `npm run dev` forwards API calls. The server's API (and the embedded
// dashboard) listen on :7082 by default (internal/config/server.go); set
// BIFROST_API_URL to point the dev server at another instance.
const DEFAULT_API_TARGET = 'http://localhost:7082'

export default defineConfig(({ mode }) => {
  const apiTarget = loadEnv(mode, '.', 'BIFROST_').BIFROST_API_URL || DEFAULT_API_TARGET

  return {
    plugins: [react()],
    // Relative base so the Web UI works behind reverse proxies that mount
    // it under a path prefix (Home Assistant Ingress, Traefik, Cloudflare
    // Tunnel, nginx subpath). Without this, generated asset URLs like
    // `<script src="/assets/..">` resolve to the proxy's root rather than
    // Bifrost's mount point and 404.
    base: './',
    build: {
      outDir: '../../internal/api/server/static',
      emptyOutDir: true,
    },
    server: {
      port: 5173,
      proxy: {
        '/api': {
          target: apiTarget,
          changeOrigin: true,
          // The dashboard's live updates use a WebSocket under /api/v1/ws.
          ws: true,
        },
        '/proxy.pac': {
          target: apiTarget,
          changeOrigin: true,
        },
        '/wpad.dat': {
          target: apiTarget,
          changeOrigin: true,
        },
      },
    },
  }
})
