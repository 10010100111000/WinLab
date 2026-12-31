/* Security Descriptor Inspector (WinLab teaching tool, not a Windows
 * program): shows the real descriptor of the Lab 15 fixture files
 * (owner/group/DACL/SACL/control flags/SDDL from WS.fs, the same state
 * Get-Acl and Explorer read), the absent/NULL/empty DACL virtual
 * objects, and SDDL parse + self-relative binary round-trip demos. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;

  function launch(args) {
    if (WS.fs.recordSd) WS.fs.recordSd('inspector', 'open', true, {},
      (args && args.identity) || WS.session);
    const win = WS.wm.create({ app: 'sdinspector',
      title: 'Security Descriptor Inspector (WinLab teaching tool)', icon: ICON, width: 900, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const showFiles = () => {
      const lines = [];
      for (const name of ['report.txt', 'private.txt', 'audit.txt', 'owner-test.txt', 'inherit-test.txt']) {
        const path = 'C:\\WinLab-SD\\' + name;
        try {
          let sec, saclNote = null;
          try { sec = WS.fs.getSecurity(path, null, { audit: true, quiet: true }); }
          catch (e) {
            // SACL needs SeSecurityPrivilege: show the DACL and mark
            // the SACL as not fetched, never as empty.
            sec = WS.fs.getSecurity(path, null, { quiet: true });
            saclNote = t('  SACL: not fetched (SeSecurityPrivilege required)');
          }
          lines.push(path,
            '  Owner: ' + WS.fs.sidName(sec.owner) + ' (' + sec.owner + ')',
            '  Group: ' + WS.fs.sidName(sec.group || 'S-1-5-32-544'),
            '  DACL protected: ' + !!sec.protected + '  ACEs: ' + sec.aces.length,
            ...sec.aces.map(a => '    ' + a.type + ' ' + WS.fs.sidName(a.sid) + ' ' + a.rights
              + (a.inherited ? ' (inherited)' : '')),
            ...(saclNote ? [saclNote] : ['  SACL ACEs: ' + (sec.sacl || []).length,
              ...(sec.sacl || []).map(a => '    audit-' + a.type + ' ' + WS.fs.sidName(a.sid) + ' ' + a.rights)]),
            '  SDDL: ' + WS.fs.sddl(path));
        } catch (e) {
          lines.push(path, t('  (descriptor not readable by this token: {error})').replace('{error}', e.message));
        }
      }
      return lines.join('\n');
    };
    const btn = (label, fn) => h('button', {
      style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
      onclick: () => { out.textContent = fn(); }
    }, label);
    const bar = h('div', { style: { padding: '4px 12px' } },
      btn('Fixture descriptors', showFiles),
      btn('DACL three states', () => {
        const r = WS.fs.sdVirtualDemo();
        return [t('Subject: bob ({sid}), request FILE_READ_DATA, non-owner').replace('{sid}', r.subject),
          ...r.objects.map(o => o.name + ': DACL_PRESENT=' + o.daclPresent
            + ' pointer=' + o.daclPointer + ' ACEs=' + (o.aceCount == null ? 'n/a' : o.aceCount)
            + ' -> DACL check ' + (o.readAllowed ? 'passed' : 'failed'))].join('\n');
      }),
      btn('SDDL + binary demo', () => {
        const r = WS.fs.sdSddlDemo();
        return ['SDDL: ' + r.parsed.sddl,
          'Owner: ' + r.parsed.owner + '  Group: ' + r.parsed.group,
          'ControlFlags: 0x' + r.parsed.controlFlags.toString(16) + ' (SelfRelative, DACL present+protected)',
          'DACL ACEs: ' + r.parsed.dacl.aces.map(a =>
            a.aceType + ' mask=0x' + a.accessMask.toString(16) + ' sid=' + a.sid).join('; '),
          'Invalid SDDL rejected: ' + r.invalidRejected,
          'BinaryLength: ' + r.bytes.length + '  Revision: ' + r.round.revision,
          'Offsets owner/group/sacl/dacl: ' + r.round.offsets.owner + '/' + r.round.offsets.group
            + '/' + r.round.offsets.sacl + '/' + r.round.offsets.dacl,
          'Round-trip owner/group/ACEs: ' + r.round.owner + ' / ' + r.round.group
            + ' / ' + (r.round.dacl ? r.round.dacl.aces.length : 0)].join('\n');
      }));
    out.textContent = showFiles();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'sdinspector', name: 'Security Descriptor Inspector', icon: ICON, launch,
    keywords: ['sd-inspector', 'security descriptor', 'sddl', '安全描述符'] });
})();
