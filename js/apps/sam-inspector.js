/* SAM Inspector (WinLab teaching tool, not a Windows program):
 * shows the local account records the account APIs expose — name,
 * SID/RID, enabled state, password-last-set and whether credential
 * material is present. It never shows a password, hash or verifier,
 * and offers no account modification. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;

  function launch() {
    if (WS.sam && WS.sam.note) WS.sam.note('sam-inspector', 'open', true);
    const win = WS.wm.create({ app: 'saminspector',
      title: 'SAM Inspector (WinLab teaching tool)', icon: ICON, width: 920, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = async () => {
      try { await WS.sam.refresh(); } catch (e) { /* show cached view */ }
      const lines = [
        t('Local account records (real SAM state, credential material never shown):'),
        'Name'.padEnd(18) + 'RID'.padEnd(8) + 'Enabled'.padEnd(10)
          + 'CredentialPresent'.padEnd(20) + 'PasswordLastSet / SID'
      ];
      for (const u of WS.sam.users()) {
        const rid = u.sid.split('-').pop();
        lines.push(String(u.name).padEnd(18) + String(rid).padEnd(8)
          + String(!!u.enabled).padEnd(10)
          + String(!!u.hasPassword).padEnd(20)
          + (u.passwordLastSet || t('(never)')) + '  ' + u.sid
          + (u.fullName ? '  FullName=' + u.fullName : ''));
      }
      lines.push('', t('Administrators (S-1-5-32-544) direct members:'));
      const admins = WS.sam.group('S-1-5-32-544');
      lines.push(admins ? admins.members.join(', ') : t('(unavailable)'));
      out.textContent = lines.join('\n');
    };
    const bar = h('div', { style: { padding: '4px 12px' } },
      h('button', { style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
        onclick: render }, 'Refresh accounts'));
    render();
    if (WS.i18n && WS.i18n.rerenderOnChange) WS.i18n.rerenderOnChange(out, render);
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'saminspector', name: 'SAM Inspector', icon: ICON, launch,
    keywords: ['sam-inspector', 'sam inspector', 'security accounts manager'] });
})();
