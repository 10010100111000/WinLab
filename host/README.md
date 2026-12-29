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

Open the Vite URL shown in the terminal (normally `http://localhost:5173`). The Runtime deployment configuration already allows the two local Vite origins:

- `http://localhost:5173`
- `http://127.0.0.1:5173`

If you use a different Host origin, add it to `js/core/runtime-config.js` before starting the Runtime server.

## Static deployment with Cloudflare Pages

Use two separate Pages projects / origins:

### Host

- Root directory: `host`
- Build command: `npm install && npm run build`
- Build output directory: `dist`
- Environment variable: `VITE_WINLAB_RUNTIME_URL=https://<runtime-origin>/index.html`

### WinLab Runtime

- Root directory: repository root
- Publish the existing static WinLab files.
- Before deployment, edit `js/core/runtime-config.js` and set `hostOrigins` to the exact Host origin, for example `https://ad-lab.pages.dev`.

The two origins communicate only through the versioned `MessageChannel` protocol. No application backend is required for this browser-local phase.

## Current scope

- `SERVER01` and `SERVER02` each run an independent Windows Server desktop. The Host simulates a shared lab network, DNS, and a single-domain directory across them.
- Lab state and per-machine Runtime snapshots are saved in the Host origin's IndexedDB. Machine switching does not transfer a signed-in desktop session.
- The supported cross-machine flow is a simulated domain membership and sign-in. Real Windows clients, real domain controllers, and a server-side backend are not part of this setup.

## 第一课：从工作组加入域

使用 Hosted 页面上的两台 Windows Server。这里用第二台 Server 扮演域成员，不把它描述成 Windows 11。请用虚构的实验密码。

1. 在 `SERVER01` 安装 AD DS，并连同 DNS 将它提升为新林的第一台域控。例如域名用 `classroom.example.test`。按提示重启。
2. 切换到刚启动的 `SERVER02`，先在「系统属性 → 计算机名」确认它仍在 `WORKGROUP`。此时客户端没有配置 DNS，直接加入域会失败，机器应仍留在原工作组。
3. 把 `SERVER02` 的 Ethernet DNS 指向 `SERVER01` 的实验地址 `192.168.10.10`。先查询该域的 DC 定位 SRV 记录，再回到「系统属性」重试。能找到域控和已经加入域是两个不同的结果。如果表格把目标主机名截断，可以在查询后加上 `| Select-Object -ExpandProperty NameTarget` 查看完整名称。
4. 看到加入域的欢迎提示后，关闭「系统属性」并点「Restart Now」，用模拟域账号登录。刷新同一个 Host 地址，再切回 `SERVER02` 核对成员关系仍在。换了 Host 地址就换了浏览器存储空间，不会自动带过去。
