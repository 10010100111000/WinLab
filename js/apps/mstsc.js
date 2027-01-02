/* Remote Desktop Connection (mstsc).
 *
 * Peer target (Labs 29/33): the host protocol handler checks resolution,
 * TCP 3389, firewall, TermService and RDP configuration, then the
 * target machine's guest authenticates against its SAM, checks the
 * RemoteInteractive logon right and creates a real type 10 logon
 * session + token on the target. The remote console below runs
 * commands in that session on the target machine; it is a teaching
 * rendering of the remote desktop, not RDP protocol traffic.
 *
 * Loopback target (Lab 22): connecting to this computer keeps the
 * original local model. Close/Disconnect keeps the session; Log off
 * ends it. The password is passed only to the auth engine. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const ICON = WS.icons.monitor || WS.icons.gear;

  function launch(args) {
    const peerLab = WS.context && ['windows-rdp', 'windows-logon-audit'].includes(WS.context.labId);
    const win = WS.wm.create({ app: 'mstsc',
      title: 'Remote Desktop Connection', icon: ICON, width: 640, height: 620 });
    const computer = h('input', { value: peerLab ? 'SERVER01' : WS.sys.name,
      style: { padding: '6px', width: '260px' } });
    const user = h('input', { value: peerLab ? 'SERVER01\\Alice' : WS.sys.name + '\\alice',
      style: { padding: '6px', width: '260px' } });
    const pass = h('input', { type: 'password', placeholder: 'password',
      style: { padding: '6px', width: '260px' } });
    const driveT = h('input', { type: 'checkbox', checked: true });
    const clipboard = h('input', { type: 'checkbox', checked: true });
    const status = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const consoleOut = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap', background: '#0c0c0c', color: '#e8e8e8',
      minHeight: '140px', maxHeight: '220px', overflow: 'auto' } });
    const consoleIn = h('input', { placeholder: 'hostname',
      style: { padding: '6px', width: '420px', fontFamily: 'Consolas, monospace' } });
    let peer = null; // { target, sessionId, userName }

    const lines = extra => {
      const out = [];
      if (peer) {
        out.push(`Connected to ${peer.target} as ${peer.userName} `
          + `(session ${peer.terminalSessionId}, RemoteInteractive type 10, NLA ${peer.nla ? 'required' : 'not required'}).`);
        out.push('Commands below run on ' + peer.target + ', not on ' + WS.sys.name + '.');
      } else if (!peerLab) {
        const sessions = WS.sec.rdpSessions ? WS.sec.rdpSessions() : [];
        out.push('WinLab loopback Remote Desktop session on ' + WS.sys.name
          + ' (not cross-machine RDP).', '');
        out.push(...(sessions.length ? sessions.map(s =>
          `${s.userName}  ${s.sessionName}  ID=${s.sessionId}  State=${s.state}  LogonTime=${s.logonTime}`)
          : ['No Remote Desktop session.']));
      } else {
        out.push('Not connected. Enter the target computer, user name and password, then Connect.');
      }
      if (extra) out.push('', extra);
      return out;
    };
    const render = extra => {
      status.replaceChildren(...lines(extra).map(line =>
        h('div', { style: { minHeight: '1em' } }, line)));
      if (WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
      if (WS.remote) WS.remote.publish();
    };
    const print = text => {
      consoleOut.append(h('div', {}, text));
      consoleOut.scrollTop = consoleOut.scrollHeight;
    };
    const isSelf = target => !target
      || target.toLowerCase() === WS.sys.name.toLowerCase()
      || target.toLowerCase() === 'localhost';

    const connect = async () => {
      const target = computer.value.trim();
      if (isSelf(target)) {
        const r = await WS.sec.connectRdp({ computer: target,
          username: user.value.trim(), password: pass.value, caller: WS.session });
        pass.value = '';
        render(r.ok
          ? (r.reconnected ? `Reconnected to session ${r.session.sessionId} (same logon session).`
            : `Connected: ${r.session.userName} session ${r.session.sessionId} (RemoteInteractive, type 10).`)
          : `Connection failed: ${r.code === 'LogonTypeDenied' || r.code === 'LogonTypeNotAllowed'
            ? 'The requested logon type is not granted (0xC000015B).'
            : 'The user name or password is incorrect.'}`);
        return;
      }
      const r = await WS.remote.client.request({ kind: 'rdp-connect', target,
        username: user.value.trim(), password: pass.value,
        redirection: { clipboard: clipboard.checked,
          drives: driveT.checked ? ['T'] : [] } });
      pass.value = '';
      if (WS.remote) WS.remote.record('mstsc-connect', target + '\\'
        + user.value.trim().replace(/^.*\\/, ''), !!r.ok, WS.session,
        { code: r.code || null, stage: r.stage || null,
          sessionId: r.session ? r.session.sessionId : null,
          reconnected: !!r.reconnected });
      if (!r.ok) { peer = null; render('Connection failed: ' + (r.message || r.code)); return; }
      peer = { target, sessionId: r.session.id, userName: r.session.userName,
        nla: r.nla, terminalSessionId: r.session.sessionId };
      print(`[${target}] session ${r.session.sessionId} `
        + `(${r.reconnected ? 'reconnected to the existing session' : 'new logon session'})`);
      render(r.reconnected
        ? `Reconnected to session ${r.session.sessionId} (same logon session, programs retained).`
        : `Connected: ${r.session.userName} session ${r.session.sessionId} (RemoteInteractive, type 10).`);
    };
    const peerAction = async (kind, extra = {}) => {
      if (!peer) { render('Not connected.'); return null; }
      const r = await WS.remote.client.request(
        { kind, target: peer.target, sessionId: peer.sessionId, ...extra });
      if (WS.remote) WS.remote.record('mstsc-' + kind.replace('rdp-', ''),
        peer.target, !!r.ok, WS.session, { code: r.code || null });
      return r;
    };
    const disconnect = async () => {
      if (!peer) {
        const name = user.value.trim().replace(/^.*\\/, '');
        const r = WS.sec.disconnectRdp({ username: name, caller: WS.session });
        render(r.ok ? 'Disconnected. The session and its programs remain; this is not logoff.'
          : 'No active session to disconnect.');
        return;
      }
      const r = await peerAction('rdp-disconnect');
      if (r && r.ok) {
        print(`[${peer.target}] disconnected; session and programs remain on the target.`);
        peer = null;
        render('Disconnected. The session and its programs remain; this is not logoff.');
      } else render('Disconnect failed: ' + ((r && r.message) || 'unknown error'));
    };
    const logoff = async () => {
      if (!peer) {
        const name = user.value.trim().replace(/^.*\\/, '');
        const r = WS.sec.logoffRdp({ username: name, caller: WS.session });
        render(r.ok ? 'Logged off. The Remote Desktop session has ended.'
          : 'No session to log off.');
        return;
      }
      const r = await peerAction('rdp-logoff');
      if (r && r.ok) {
        print(`[${peer.target}] logged off; the session processes have ended.`);
        peer = null;
        render('Logged off. The Remote Desktop session has ended.');
      } else render('Logoff failed: ' + ((r && r.message) || 'unknown error'));
    };
    const lock = async () => {
      const r = await peerAction('rdp-lock');
      render(r && r.ok
        ? 'Session locked. Locking is neither disconnect nor logoff; reconnect and sign in to unlock.'
        : 'Lock failed: ' + ((r && r.message) || 'not connected'));
    };
    const notepad = async () => {
      const r = await peerAction('rdp-notepad', { text: 'WinLab Lab 29 teaching note' });
      if (r && r.ok) print(`[${peer.target}] notepad.exe started, PID ${r.pid}, session ${peer.terminalSessionId}.`);
      render(r && r.ok ? `Notepad is running on ${peer.target} (PID ${r.pid}).`
        : 'Notepad failed: ' + ((r && r.message) || 'not connected'));
    };
    const copyRedirected = async () => {
      if (!peer) { render('Not connected.'); return; }
      let content = null;
      try { content = WS.fs.readFile('C:\\WinLab-Redirect\\hello.txt'); } catch (e) { /* missing */ }
      if (content == null) {
        render('Local redirected file C:\\WinLab-Redirect\\hello.txt was not found on this computer.');
        return;
      }
      const r = await peerAction('rdp-redirect-copy',
        { drive: 'T', file: 'hello.txt', content });
      if (r && r.ok) print(`[\\\\tsclient\\T] hello.txt copied to ${r.dest} on ${peer.target}.`);
      render(r && r.ok
        ? `Redirected drive T: hello.txt copied to ${r.dest} on ${peer.target}.`
        : 'Redirection copy failed: ' + ((r && r.message) || 'unknown error'));
    };
    const runRemote = async () => {
      const line = consoleIn.value.trim();
      if (!line) return;
      consoleIn.value = '';
      if (!peer) { print('Not connected.'); return; }
      print(`${peer.target} PS> ${line}`);
      const r = await peerAction('rdp-exec', { script: line });
      if (!r || !r.ok) { print('Error: ' + ((r && r.message) || 'request failed')); return; }
      for (const item of r.output || [])
        print(typeof item === 'string' ? item : JSON.stringify(item && item.props ? item.props : item));
      if (r.text) print(r.text.replace(/\n$/, ''));
      for (const e of r.errors || []) print('Error: ' + e.message);
    };
    consoleIn.addEventListener('keydown', e => { if (e.key === 'Enter') runRemote(); });

    const row = (label, input) => h('div', { style: { padding: '6px 12px' } },
      h('label', { style: { display: 'inline-block', width: '110px' } }, label), input);
    const btn = (label, fn) => h('button',
      { style: { padding: '6px 14px', marginRight: '8px', marginBottom: '6px' }, onclick: fn }, label);
    const bar = h('div', { style: { padding: '8px 12px' } },
      btn('Connect', connect), btn('Disconnect', disconnect), btn('Log off', logoff),
      btn('Lock session', lock), btn('Start Notepad on target', notepad),
      btn('Copy \\\\tsclient\\T\\hello.txt', copyRedirected));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      h('div', { style: { padding: '12px', fontWeight: '600' } }, 'Remote Desktop Connection'),
      row('Computer:', computer), row('User name:', user), row('Password:', pass),
      h('div', { style: { padding: '6px 12px' } },
        h('label', {}, driveT, ' Redirect local drive T: (C:\\WinLab-Redirect)'),
        h('label', { style: { marginLeft: '16px' } }, clipboard, ' Redirect clipboard')),
      bar, status,
      h('div', { style: { padding: '4px 12px', fontWeight: '600' } },
        'Remote session console (commands run on the target)'),
      consoleOut,
      h('div', { style: { padding: '8px 12px' } }, consoleIn,
        btn('Run on target', runRemote))));
    if (args && args.target) computer.value = args.target;
    return win;
  }

  WS.apps.register({ id: 'mstsc', name: 'Remote Desktop Connection', icon: ICON, launch,
    keywords: ['mstsc', 'remote desktop', 'rdp'] });
})();
