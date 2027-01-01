/* Remote Desktop Connection (mstsc) — WinLab loopback model.
 * Connecting authenticates against the local SAM and checks the
 * RemoteInteractive logon right, creating a real type 10 logon
 * context and terminal session on WS01. It is not cross-machine RDP
 * protocol traffic. Close/Disconnect keeps the session; Log off ends
 * it. The password is passed only to the auth engine. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const ICON = WS.icons.monitor || WS.icons.gear;

  function launch() {
    const win = WS.wm.create({ app: 'mstsc',
      title: 'Remote Desktop Connection', icon: ICON, width: 560, height: 520 });
    const computer = h('input', { value: 'WS01', style: { padding: '6px', width: '260px' } });
    const user = h('input', { value: 'WS01\\alice', style: { padding: '6px', width: '260px' } });
    const pass = h('input', { type: 'password', placeholder: 'password',
      style: { padding: '6px', width: '260px' } });
    const status = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = (extra) => {
      const sessions = WS.sec.rdpSessions ? WS.sec.rdpSessions() : [];
      const lines = [
        'WinLab loopback Remote Desktop session on WS01 (not cross-machine RDP).',
        '',
        ...(sessions.length ? sessions.map(s =>
          `${s.userName}  ${s.sessionName}  ID=${s.sessionId}  State=${s.state}  LogonTime=${s.logonTime}`)
          : ['No Remote Desktop session.']),
        ...(extra ? ['', extra] : [])
      ];
      // One bound node per line so status sentences translate (and switch
      // back) instead of a direct textContent write staying English.
      status.replaceChildren(...lines.map(line =>
        h('div', { style: { minHeight: '1em' } }, line)));
      if (WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
    };
    const connect = async () => {
      const r = await WS.sec.connectRdp({ computer: computer.value.trim(),
        username: user.value.trim(), password: pass.value, caller: WS.session });
      pass.value = '';
      render(r.ok
        ? (r.reconnected ? `Reconnected to session ${r.session.sessionId} (same logon session).`
          : `Connected: ${r.session.userName} session ${r.session.sessionId} (RemoteInteractive, type 10).`)
        : `Connection failed: ${r.code === 'LogonTypeDenied' || r.code === 'LogonTypeNotAllowed'
          ? 'The requested logon type is not granted (0xC000015B).'
          : 'The user name or password is incorrect.'}`);
    };
    const disconnect = () => {
      const name = user.value.trim().replace(/^.*\\/, '');
      const r = WS.sec.disconnectRdp({ username: name, caller: WS.session });
      render(r.ok ? 'Disconnected. The session and its programs remain; this is not logoff.'
        : 'No active session to disconnect.');
    };
    const logoff = () => {
      const name = user.value.trim().replace(/^.*\\/, '');
      const r = WS.sec.logoffRdp({ username: name, caller: WS.session });
      render(r.ok ? 'Logged off. The Remote Desktop session has ended.'
        : 'No session to log off.');
    };
    const row = (label, input) => h('div', { style: { padding: '6px 12px' } },
      h('label', { style: { display: 'inline-block', width: '90px' } }, label), input);
    const bar = h('div', { style: { padding: '8px 12px' } },
      h('button', { style: { padding: '6px 16px', marginRight: '8px' }, onclick: connect }, 'Connect'),
      h('button', { style: { padding: '6px 16px', marginRight: '8px' }, onclick: disconnect }, 'Disconnect'),
      h('button', { style: { padding: '6px 16px' }, onclick: logoff }, 'Log off'));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      h('div', { style: { padding: '12px', fontWeight: '600' } }, 'Remote Desktop Connection'),
      row('Computer:', computer), row('User name:', user), row('Password:', pass), bar, status));
    return win;
  }

  WS.apps.register({ id: 'mstsc', name: 'Remote Desktop Connection', icon: ICON, launch,
    keywords: ['mstsc', 'remote desktop', 'rdp'] });
})();
