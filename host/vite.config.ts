import { cpSync, existsSync, readFileSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

const MIME_TYPES: Record<string, string> = {
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2'
};

/**
 * Serves ../css and ../js under /desktop/{css,js}/* in dev/preview and copies them
 * into dist/desktop/{css,js} on production build so the Windows desktop shell runs
 * in the exact same origin and JS memory space with zero iframe or second dev server.
 */
function winlabDesktopAssetsPlugin(): Plugin {
  const repoRoot = resolve(__dirname, '..');
  const distDesktopRoot = resolve(__dirname, 'dist', 'desktop');

  const serveMiddleware = (req: { url?: string }, res: { statusCode: number; setHeader: (k: string, v: string) => void; end: (b: Buffer) => void }, next: () => void) => {
    const rawUrl = (req.url ?? '').split('?')[0];
    if (!rawUrl.startsWith('/desktop/css/') && !rawUrl.startsWith('/desktop/js/')) {
      next();
      return;
    }
    const relPath = rawUrl.replace(/^\/desktop\//, '');
    const fullPath = resolve(repoRoot, relPath);
    if (!fullPath.startsWith(repoRoot) || !existsSync(fullPath) || !statSync(fullPath).isFile()) {
      next();
      return;
    }
    const mime = MIME_TYPES[extname(fullPath).toLowerCase()] ?? 'application/octet-stream';
    res.statusCode = 200;
    res.setHeader('Content-Type', mime);
    res.end(readFileSync(fullPath));
  };

  return {
    name: 'winlab-desktop-assets',
    configureServer(server) {
      server.middlewares.use(serveMiddleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(serveMiddleware);
    },
    closeBundle() {
      for (const dir of ['css', 'js']) {
        const src = resolve(repoRoot, dir);
        if (existsSync(src)) {
          cpSync(src, resolve(distDesktopRoot, dir), { recursive: true });
        }
      }
    }
  };
}

export default defineConfig({
  plugins: [react(), winlabDesktopAssetsPlugin()],
  build: {
    outDir: 'dist',
    emptyOutDir: true
  }
});
