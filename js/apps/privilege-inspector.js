/* Privilege Inspector (WinLab teaching tool, not a Windows program):
 * shows the desktop session token's TokenPrivileges (name, display
 * name, LUID, attributes) from the same captured logon token whoami
 * reads, plus the controlled Lab 14 demos: AdjustTokenPrivileges on a
 * token copy, SeChangeNotifyPrivilege traverse, backup/restore intent
 * and preset service contexts. Demos use isolated test tokens built
 * from real SAM membership; no arbitrary process/token access. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;

  function launch(args) {
    const identity = (args && args.identity) || WS.session;
    if (WS.sec && WS.sec.recordPrivilegeQuery)
      WS.sec.recordPrivilegeQuery('privilege-inspector', 'open', identity);
    const f = WS.sec.tokenFacts(identity);
    const win = WS.wm.create({ app: 'privilegeinspector',
      title: 'Privilege Inspector (WinLab teaching tool)', icon: ICON, width: 880, height: 620 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const head = h('div', { style: { padding: '8px 12px', fontSize: '13px' } },
      t('User: {name}  {sid}   Integrity: {integrity}   Elevation: {elevation}')
        .replace('{name}', f.principalName).replace('{sid}', f.principalSid)
        .replace('{integrity}', f.integrityLevel).replace('{elevation}', f.elevationType));
    const table = h('table', { style: { borderCollapse: 'collapse', width: '100%', fontSize: '13px' } },
      h('tr', null, ['Name', 'DisplayName', 'LUID', 'Attributes', 'State'].map(c =>
        h('th', { style: { textAlign: 'left', padding: '5px 10px', borderBottom: '2px solid #ccc' } }, c))),
      f.privileges.map(p => h('tr', null,
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee', fontFamily: 'Consolas, monospace' } }, p.name),
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee' } },
          p.description || ''),
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee', fontFamily: 'Consolas, monospace' } },
          '{0,' + p.luid + '}'),
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee', fontFamily: 'Consolas, monospace' } },
          '0x' + p.attributes.toString(16)),
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee' } },
          p.enabled ? 'Enabled' : 'Disabled'))));
    const btn = (label, fn) => h('button', {
      style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
      onclick: async () => { out.textContent = await fn(); }
    }, label);
    const yn = v => t(v ? 'allowed' : 'denied');
    const bar = h('div', { style: { padding: '4px 12px' } },
      btn('Adjust demo', () => {
        const r = WS.sec.runAdjustDemo(identity);
        return r.ok ? r.lines.join('\n') : t('Demo failed: {error}').replace('{error}', r.error);
      }),
      btn('Traverse demo', async () => {
        const r = await WS.sec.runTraverseDemo();
        if (!r.ok) return t('Demo failed: {error}').replace('{error}', r.error);
        return [
          t('alice test token, SeChangeNotifyPrivilege Enabled:'),
          '  dir C:\\WinLab-Privileges\\Traverse = ' + yn(r.listEnabled),
          '  type ...\\Traverse\\Known\\note.txt = ' + yn(r.readEnabled),
          t('SeChangeNotifyPrivilege Disabled:'),
          '  type ...\\Traverse\\Known\\note.txt = ' + yn(r.readDisabled),
          t('Re-enabled: type note.txt = {result}').replace('{result}', yn(r.readRestored))
        ].join('\n');
      }),
      btn('Backup demo', async () => {
        const r = await WS.sec.runBackupDemo();
        if (!r.ok) return t('Demo failed: {error}').replace('{error}', r.error);
        if (!r.held) return t('bob token does not hold SeBackupPrivilege. Add bob to Backup Operators (elevated) and run again.');
        const line = (key, v) => t(key).replace('{result}', yn(v));
        return [
          t('bob test token (Backup Operators), BackupDemo.txt DACL: SYSTEM/Administrators only'),
          line('  ordinary read, privilege Disabled = {result}', r.normalDisabled),
          line('  backup-intent read, privilege Disabled = {result}', r.backupDisabled),
          line('  ordinary read, privilege Enabled = {result}', r.normalEnabled),
          line('  backup-intent read, privilege Enabled = {result}', r.backupEnabled),
          line('  ordinary write RestoreDemo.txt, Enabled = {result}', r.restoreNormal),
          line('  restore-intent write, Enabled = {result}', r.restoreIntent)
        ].join('\n');
      }),
      btn('Service contexts', () => {
        const contexts = WS.sec.servicePrivilegeContexts();
        return contexts.map(c => c.name + ' (' + c.sid + ')\n  '
          + c.privileges.map(p => p.name + ' ' + (p.enabled ? 'Enabled' : 'Disabled')).join('\n  '))
          .join('\n');
      }));
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      head, bar, table, out));
    return win;
  }

  WS.apps.register({ id: 'privilegeinspector', name: 'Privilege Inspector', icon: ICON, launch,
    keywords: ['privilege-inspector', 'privilege inspector', '特权'] });
})();
