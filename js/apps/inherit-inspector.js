/* Inheritance Observer (WinLab teaching tool, not a Windows
 * program): shows the real descriptors of C:\WinLab-Inherit with
 * each ACE's flags, and runs the Task 3 explicit-allow vs
 * inherited-deny experiment through the sequential access-check
 * engine. Nothing here is a stored answer. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const flags = ace => [ace.oi ? 'OI' : '', ace.ci ? 'CI' : '', ace.np ? 'NP' : '',
    ace.io ? 'IO' : '', ace.inherited ? 'I' : ''].filter(Boolean).join(' ') || '-';

  function launch(args) {
    if (WS.fs.recordInherit) WS.fs.recordInherit('inspector', 'open', true, {},
      (args && args.identity) || WS.session);
    const win = WS.wm.create({ app: 'inheritinspector',
      title: 'Inheritance Observer (WinLab teaching tool)', icon: ICON, width: 920, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = () => {
      const lines = [];
      try {
        const demo = WS.fs.inheritDemo();
        lines.push(t('Task 3 experiment: explicit Allow Alice READ (0x1) stored before'));
        lines.push(t('inherited Deny WinLabReaders READ (0x1), alice token (readers member).'));
        lines.push('  request READ        -> ' + (demo.read.granted ? 'GRANTED' : 'DENIED')
          + ' (remaining 0x' + demo.read.remaining.toString(16) + ')');
        lines.push('  request READ|WRITE  -> ' + (demo.readWrite.granted ? 'GRANTED' : 'DENIED')
          + ' (remaining 0x' + demo.readWrite.remaining.toString(16) + ')');
        lines.push(t('  deny stored first   -> {result}').replace('{result}', demo.denyFirst.granted ? 'GRANTED' : 'DENIED'));
        lines.push(t('AccessCheck walks the stored order and stops once the request'));
        lines.push(t('is satisfied; it does not collect all denies first.'));
      } catch (e) { lines.push(t('Demo unavailable: {error}').replace('{error}', e.message)); }
      lines.push('');
      const walk = path => {
        let sec;
        try { sec = WS.fs.getSecurity(path, null, { audit: true, quiet: true }); }
        catch (e) {
          try { sec = WS.fs.getSecurity(path, null, { quiet: true }); } catch (e2) { lines.push(path + t('  (cannot read descriptor)')); return; }
        }
        lines.push(path + '  owner=' + WS.fs.sidName(sec.owner)
          + ' DACL' + (sec.protected ? ' protected' : ' inheriting')
          + ' SACL' + (sec.saclProtected ? ' protected' : ' inheriting'));
        for (const ace of sec.aces || [])
          lines.push('  ' + ace.type + ' ' + WS.fs.sidName(ace.sid) + ' ' + ace.rights + ' [' + flags(ace) + ']');
        for (const ace of sec.sacl || [])
          lines.push('  audit-' + ace.type + ' ' + WS.fs.sidName(ace.sid) + ' ' + ace.rights + ' [' + flags(ace) + ']');
        let entries = [];
        try { entries = WS.fs.list(path); } catch (e) { return; }
        for (const entry of entries) walk(path + '\\' + entry.name);
      };
      walk('C:\\WinLab-Inherit');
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

  WS.apps.register({ id: 'inheritinspector', name: 'Inheritance Observer', icon: ICON, launch,
    keywords: ['inherit-inspector', 'inheritance observer', 'inheritance', '继承'] });
})();
