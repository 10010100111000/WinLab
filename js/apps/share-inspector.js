/* SMB Permission Observer (WinLab teaching tool, not a Windows
 * program): share DACL vs NTFS DACL, SMB sessions and the layer that
 * decided each real file access. All operations go through the same
 * UNC path, share check and NTFS check as Explorer/PowerShell. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  let handle = null;
  let tempSeq = 0;

  function launch() {
    if (WS.smbLab) WS.smbLab.record('share-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'shareinspector',
      title: 'SMB Permission Observer (WinLab teaching tool)', icon: ICON, width: 1080, height: 760 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = extra => {
      const st = WS.smbLab.state();
      const lines = [
        t('Shares (share DACL):'),
        ...WS.smb.shares().map(s => `  ${s.name} -> ${s.path || '(no path)'}${s.special ? ' [special]' : ''}`
          + (s.access && s.access.length
            ? '\n' + s.access.map(a => `    ${a.account} ${a.type} ${a.right}`).join('\n') : '')),
        '',
        t('SMB sessions (server-side identity):'),
        ...(st.sessions.length ? st.sessions.map(c =>
          `  ${c.sessionId} ${c.userName} share=${c.shareName} shareRight=${c.shareRight || '-'} opens=${c.numOpens}`)
          : ['  (none)']),
        '',
        t('Open files:'),
        ...(st.openFiles.filter(f => f.smb).length
          ? st.openFiles.filter(f => f.smb).map(f =>
            `  FileId=${f.id} SessionId=${f.smb.sessionId} ${f.path} by ${f.smb.userName} access=${f.access}`)
          : ['  (none)']),
        '',
        t('Recent accesses (layer that decided):'),
        ...st.accesses.slice(-14).map(a =>
          `  ${a.ok ? 'ALLOWED' : 'DENIED'} layer=${a.layer} right=${a.right} identity=${a.identityName || '-'} shareRight=${a.shareRight || '-'} ${a.path}`),
        '',
        t('NTFS DACL (Reports directory):'),
        (() => {
          try {
            const sec = WS.fs.getSecurity('C:\\WinLab\\ShareLab\\Reports', null, { quiet: true });
            return (sec.aces || []).map(a =>
              `  ${WS.fs.sidName(a.sid)} ${a.type} ${a.rights}${a.inherited ? ' (inherited)' : ''}`).join('\n');
          } catch (e) { return '  (unavailable: ' + e.message + ')'; }
        })()
      ];
      if (extra) lines.push('', extra);
      out.textContent = lines.join('\n');
      if (WS.smbLab) WS.smbLab.publish();
    };
    const unc = name => '\\\\' + WS.sys.name + '\\Reports' + (name ? '\\' + name : '');
    const attempt = (label, fn) => {
      try { const r = fn(); render(label + ': ALLOWED' + (typeof r === 'string' ? '\n' + r : '')); }
      catch (e) { render(label + ': DENIED layer=' + (e.layer || 'ntfs') + ' ' + e.message); }
    };
    const connect = async user => {
      const password = await WS.ui.inputBox({ title: 'Connect to ' + unc(),
        prompt: `Password for ${WS.sys.name}\\${user}:`, password: true });
      if (password == null) return;
      const r = await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports',
        username: user, password });
      render(r.ok ? `Connected as ${r.connection.userName} shareRight=${r.connection.shareRight} session=${r.connection.sessionId}${r.reused ? ' (reused)' : ''}`
        : `Connect failed: ${r.error} (${r.code})`);
    };
    const btn = (label, fn) => h('button',
      { style: { margin: '4px 4px 4px 0', padding: '6px 10px' },
        onclick: async () => { await fn(); } }, t(label));
    const bar = h('div', { style: { padding: '8px 12px 0' } },
      btn('Connect as alice', () => connect('alice')),
      btn('Connect as bob', () => connect('bob')),
      btn('Disconnect Reports', () => {
        const r = WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
        render('Disconnect: closed=' + r.closed);
      }),
      btn('Read notice.txt (UNC)', () => attempt('Read notice.txt', () => WS.fs.readFile(unc('notice.txt')))),
      btn('Create temp file (UNC)', () => attempt('Create temp file', () => {
        const name = 'temp-' + (++tempSeq) + '.txt';
        WS.fs.writeFile(unc(name), 'WinLab Lab 27 temp file.\r\n');
        return name;
      })),
      btn('Create local-test.txt (local disk)', () => attempt('Local create', () => {
        WS.fs.writeFile('C:\\WinLab\\ShareLab\\Reports\\local-test.txt', 'local\r\n');
        return 'C:\\WinLab\\ShareLab\\Reports\\local-test.txt';
      })),
      btn('Open notice handle (UNC)', () => attempt('Open handle', () => {
        handle = WS.fs.openHandle(unc('notice.txt'), null, { access: 'read', share: 'Read' });
        if (WS.smbLab) WS.smbLab.record('handle-open', handle.path, true, WS.session, { fileId: handle.id });
        return 'FileId=' + handle.id;
      })),
      btn('Read open handle', () => attempt('Read handle', () => {
        if (!handle) throw new Error('No handle is open.');
        const byte = WS.fs.readHandleByte(handle, 0);
        if (WS.smbLab) WS.smbLab.record('handle-read', handle.path, byte >= 0, WS.session, { fileId: handle.id });
        return 'byte=' + byte;
      })),
      btn('Close handle', () => {
        if (handle && WS.smbLab) WS.smbLab.record('handle-close', handle.path, true, WS.session, { fileId: handle.id });
        if (handle) WS.fs.closeHandle(handle);
        handle = null; render('Handle closed.');
      }),
      btn('Probe CaseA/CaseB/CaseC', () => {
        const lines = [];
        for (const c of ['CaseA', 'CaseB', 'CaseC']) {
          const base = '\\\\' + WS.sys.name + '\\' + c;
          const target = c === 'CaseC' ? 'restricted.txt' : 'target.txt';
          try { WS.fs.readFile(base + '\\' + target); lines.push(c + ' read ' + target + ': ALLOWED'); }
          catch (e) { lines.push(c + ' read ' + target + ': DENIED layer=' + (e.layer || 'ntfs')); }
          try {
            WS.fs.writeFile(base + '\\probe-' + (++tempSeq) + '.txt', 'probe\r\n');
            lines.push(c + ' create: ALLOWED');
          } catch (e) { lines.push(c + ' create: DENIED layer=' + (e.layer || 'ntfs')); }
          try {
            WS.fs.writeFile(base + '\\' + target, 'probe overwrite\r\n');
            lines.push(c + ' write ' + target + ': ALLOWED');
          } catch (e) { lines.push(c + ' write ' + target + ': DENIED layer=' + (e.layer || 'ntfs')); }
        }
        if (WS.smbLab) WS.smbLab.record('case-probe', 'CaseA,CaseB,CaseC', true, WS.session);
        render(lines.join('\n'));
      }),
      btn('Restore share baseline', () => {
        WS.smbLab.restoreBaseline(WS.session);
        render('Share DACLs restored to the lesson baseline.');
      }),
      btn('Refresh', () => render()));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }
  WS.apps.register({ id: 'shareinspector', name: 'SMB Permission Observer', icon: ICON, launch,
    keywords: ['share-inspector', 'smb permission observer', 'share permissions'] });
})();
