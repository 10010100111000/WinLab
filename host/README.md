# AD Lab Host

The Host is a small React application for mounting and switching between independent WinLab Runtime instances. It is deliberately not a course platform or a full topology editor.

## Local development

Run the static WinLab Runtime from the repository root:

~~~bash
python -m http.server 4173
~~~

In a second terminal:

~~~bash
cd host
cp .env.example .env.local
npm install
npm run dev
~~~

In another terminal, run the browser integration test:

~~~bash
npx playwright install chromium
npm run test:e2e
~~~

Open the Vite URL shown in the terminal (normally \`http://localhost:5173\`). The Runtime deployment configuration already allows the two local Vite origins:

- \`http://localhost:5173\`
- \`http://127.0.0.1:5173\`

If you use a different Host origin, add it to \`js/core/runtime-config.js\` before starting the Runtime server.

## Static deployment with Cloudflare Pages

Use two separate Pages projects / origins:

### Host

- Root directory: \`host\`
- Build command: \`npm install && npm run build\`
- Build output directory: \`dist\`
- Environment variable: \`VITE_WINLAB_RUNTIME_URL=https://<runtime-origin>/index.html\`

### WinLab Runtime

- Root directory: repository root
- Publish the existing static WinLab files.
- Before deployment, edit \`js/core/runtime-config.js\` and set \`hostOrigins\` to the exact Host origin, for example \`https://ad-lab.pages.dev\`.

The two origins communicate only through the versioned \`MessageChannel\` protocol. No application backend is required for this browser-local phase.

## Current scope

- Two independent Windows Server Runtime instances (\`SERVER01\`, \`SERVER02\`).
- Host-owned Lab and Provider Snapshot persistence in IndexedDB.
- Save, lock, switch, restore and per-Machine lifecycle state.
- Strict Runtime / Machine identity checks and Zod validation of protocol messages.

This phase uses \`legacy-isolated\` WinLab Provider Snapshots. Machines do not yet share a Network Engine, Active Directory directory, DNS, Kerberos or SMB services. The Host returns \`NotSupported\` for shared Engine requests rather than pretending cross-machine communication works.

