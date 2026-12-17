/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    // IPv4 like `vuln-agent web`. Left to itself, Vite may listen on ::1 only, which VS Code port
    // forwarding to 127.0.0.1 cannot reach.
    host: '127.0.0.1',
    // `vuln-agent web` serves the API; the host name stays localhost so it is accepted.
    proxy: { '/api': 'http://127.0.0.1:8000' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
  },
})
