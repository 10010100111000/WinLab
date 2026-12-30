import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
      const source = DESKTOP_SCRIPTS.map(read).join('\n;\n');
      const css = DESKTOP_STYLESHEETS.map(read).join('\n')
        .replaceAll(':root', '.desktop-scope')
        .replace('html, body {', '.desktop-scope {')
        .replace(/^body(?=[.\s])/gm, '.desktop-scope')
        + '\n.desktop-scope { position: absolute; inset: 0; contain: layout paint; }\n#screen { position: absolute; }';
      return `
        export const styleText = ${JSON.stringify(css)};
        export function initialize({ window, document, setTimeout, clearTimeout, setInterval, clearInterval }) {
          ${source}
        }
      `;
    }
  };
}

export default defineConfig({
  plugins: [react(), winlabDesktop()],
  build: { outDir: 'dist', emptyOutDir: true }
});
