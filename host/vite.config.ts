import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { DESKTOP_SCRIPTS, DESKTOP_STYLESHEETS } from './src/kvm/DesktopAssets';

function winlabDesktop(): Plugin {
  const moduleId = 'virtual:winlab-desktop';
  const resolvedId = '\0' + moduleId;
  const root = resolve(__dirname, '..');
  return {
    name: 'winlab-machine-desktop',
    resolveId(id) { return id === moduleId ? resolvedId : undefined; },
    load(id) {
      if (id !== resolvedId) return;
      const read = (name: string) => {
        const path = resolve(root, name);
        this.addWatchFile(path);
        return readFileSync(path, 'utf8');
      };
      const source = DESKTOP_SCRIPTS.map(read).join('\n; yield;\n');
      const css = DESKTOP_STYLESHEETS.map(read).join('\n')
        .replaceAll(':root', '.desktop-scope')
        .replace('html, body {', '.desktop-scope {')
        .replace(/^body(?=[.\s])/gm, '.desktop-scope')
        + '\n.desktop-scope { position: absolute; inset: 0; contain: layout paint; }\n#screen { position: absolute; }';
      return `
        export const styleText = ${JSON.stringify(css)};
        export function* initialize({ window, document, setTimeout, clearTimeout, setInterval, clearInterval }) {
          ${source}
        }
      `;
    }
  };
}

/** Desktop icons live in <repo>/assets/icons and are referenced as assets/icons/<key>-32.png.
 * Emit them into dist on build and serve them in dev/preview so the same relative path works. */
function winlabIcons(): Plugin {
  const dir = resolve(__dirname, '..', 'assets', 'icons');
  const serve = (server: { middlewares: { use: (fn: (req: { url?: string }, res: { setHeader: (k: string, v: string) => void; end: (b: Buffer) => void }, next: () => void) => void) => void } }) => {
    server.middlewares.use((req, res, next) => {
      const match = /^\/assets\/icons\/([\w-]+\.png)$/.exec(req.url || '');
      if (!match) return next();
      const file = join(dir, match[1]);
      if (!existsSync(file)) return next();
      res.setHeader('Content-Type', 'image/png');
      res.end(readFileSync(file));
    });
  };
  return {
    name: 'winlab-icons',
    configureServer: serve,
    configurePreviewServer: serve,
    generateBundle() {
      for (const name of readdirSync(dir).filter(name => name.endsWith('.png'))) {
        this.emitFile({ type: 'asset', fileName: 'assets/icons/' + name, source: readFileSync(join(dir, name)) });
      }
    }
  };
}

export default defineConfig({
  plugins: [react(), winlabDesktop(), winlabIcons()],
  build: { outDir: 'dist', emptyOutDir: true }
});
