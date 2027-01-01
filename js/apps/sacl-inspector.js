/* Audit Observer (WinLab teaching tool, not a Windows program):
 * shows the effective File System audit subcategory, the fixture
 * SACLs and the real 4656/4663/4670 events the audit engine wrote,
 * so learners can see policy + ACE + operation as three separate
 * conditions. Reading a SACL still requires SeSecurityPrivilege;
 * without it the tool says so instead of inventing an empty SACL. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const setting = mode => mode === 3 ? 'Success and Failure'
    : mode === 1 ? 'Success' : mode === 2 ? 'Failure' : 'No Auditing';

  function launch(args) {
    if (WS.fs.recordSacl) WS.fs.recordSacl('inspector', 'open', true, {},
      (args && args.identity) || WS.session);
    const win = WS.wm.create({ app: 'saclinspector',
      title: 'Audit Observer (WinLab teaching tool)', icon: ICON, width: 920, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = () => {
      const lines = [];
      const mode = WS.evt.auditSubcategoryMode('File System');
      lines.push(t('Advanced audit policy — Object Access > File System: {setting}  {guid}')
        .replace('{setting}', t(setting(mode)))
        .replace('{guid}', '{0CCE921D-69AE-11D9-BED3-505054503030}'));
      lines.push('');
      for (const name of ['report.txt', 'quiet.txt', 'practice.txt']) {
        const path = 'C:\\WinLab-Audit\\' + name;
        lines.push(path);
        try {
          const sec = WS.fs.getSecurity(path, null, { audit: true, quiet: true });
          const sacl = sec.sacl || [];
          if (!sacl.length) lines.push(t('  SACL: (no audit ACEs)'));
          for (const ace of sacl)
            lines.push('  AU ' + ace.type + ' ' + WS.fs.sidName(ace.sid)
              + ' rights=' + ace.rights + (ace.inherited ? ' (inherited)' : ''));
          lines.push('  SDDL: ' + WS.fs.sddl(path));
        } catch (e) {
          lines.push(t('  SACL: cannot read ({error}) — ACCESS_SYSTEM_SECURITY / SeSecurityPrivilege required').replace('{error}', e.message));
        }
      }
      lines.push('');
      lines.push(t('Security events 4656/4663/4670 (newest first):'));
      const events = (WS.evt.list('Security') || [])
        .filter(e => [4656, 4663, 4670].includes(e.id)).slice(0, 30);
      if (!events.length) lines.push('  (none)');
      for (const e of events) {
        const d = e.data || {};
        lines.push('  #' + e.record + ' ' + e.id + ' ' + e.level
          + ' ' + (d.SubjectUserName || '-') + ' ' + (d.ObjectName || '-')
          + ' mask=' + (d.AccessMask || '-'));
      }
      out.textContent = lines.join('\n');
    };
    const bar = h('div', { style: { padding: '4px 12px' } },
      h('button', { style: { margin: '8px 8px 8px 0', padding: '6px 14px' }, onclick: render }, 'Refresh'));
    render();
    if (WS.i18n && WS.i18n.rerenderOnChange) WS.i18n.rerenderOnChange(out, render);
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'saclinspector', name: 'Audit Observer', icon: ICON, launch,
    keywords: ['sacl-inspector', 'audit observer', 'sacl', '审计'] });
})();
