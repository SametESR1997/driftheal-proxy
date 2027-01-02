import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { fileURLToPath, URL } from 'node:url'

function stampServiceWorkerVersion(): Plugin {
  return {
    name: 'driftheal-sw-version',
    apply: 'build',
    closeBundle() {
      const swPath = fileURLToPath(new URL('./dist/public/sw.js', import.meta.url))
      if (!existsSync(swPath)) return
      const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('./package.json', import.meta.url)), 'utf8')) as { version: string }
      const raw = readFileSync(swPath, 'utf8')
      const hash = createHash('sha256').update(`${pkg.version}:${Date.now()}`).digest('hex').slice(0, 8)
      const stamped = raw.replace(
        /const SHELL_CACHE = '[^']+'/,
        `const SHELL_CACHE = 'driftheal-shell-${pkg.version}-${hash}'`,
      )
      writeFileSync(swPath, stamped, 'utf8')
    },
  }
}

export default defineConfig({
  root: 'web',
  plugins: [react(), tailwindcss(), stampServiceWorkerVersion()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./web/src', import.meta.url)),
    },
  },
  build: {
    outDir: '../dist/public',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:3000', changeOrigin: false },
      '/w': { target: 'http://127.0.0.1:3000', changeOrigin: false },
    },
  },
})
