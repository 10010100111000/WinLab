/* Access Check Observer (WinLab teaching tool, not a Windows
 * program): runs the real sequential DACL access-check engine
 * (WS.fs.accessCheck via WS.fs.daclDemo) over ACE lists built from
 * the fixture descriptors and SAM SIDs, and renders the per-ACE
 * trace: match, remaining access before/after, outcome. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const hex = n => '0x' + (n >>> 0).toString(16).padStart(8, '0');

  function traceLines(label, r) {
    const lines = [label + ': ' + (r.granted ? 'GRANTED' : 'DENIED')
      + ' grantedMask=' + hex(r.grantedMask) + ' remaining=' + hex(r.remaining)];
    for (const t of r.trace)
      lines.push('  ACE ' + (t.index + 1) + ' ' + t.type + ' ' + WS.fs.sidName(t.sid)
        + ' mask=' + hex(t.mask) + ' matched=' + t.matched
        + (t.remainingBefore != null
          ? ' remaining ' + hex(t.remainingBefore) + ' -> ' + hex(t.remainingAfter) : '')
        + ' ' + t.outcome);
    return lines;
  }

  function launch(args) {
    if (WS.fs.recordDacl) WS.fs.recordDacl('inspector', 'open', true, {},
      (args && args.identity) || WS.session);
    const win = WS.wm.create({ app: 'daclinpector',
      title: 'Access Check Observer (WinLab teaching tool)', icon: ICON, width: 920, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const show = fn => () => { try { out.textContent = fn().join('\n'); } catch (e) { out.textContent = e.message; } };
    const btn = (label, fn) => h('button', {
      style: { margin: '8px 8px 8px 0', padding: '6px 14px' }, onclick: show(fn)
    }, label);
    const bar = h('div', { style: { padding: '4px 12px' } },
      btn('Access mask', () => {
        const r = WS.fs.daclDemo('mask');
        return ['FILE_READ_DATA | FILE_WRITE_DATA = ' + hex(r.combined),
          ...traceLines('narrow.txt alice request 0x1', r.readOnly),
          ...traceLines('narrow.txt alice request 0x3', r.readWrite)];
      }),
      btn('Generic mapping', () => {
        const r = WS.fs.daclDemo('generic');
        return ['file GENERIC_READ -> ' + hex(r.mapping.file.read)
          + '  GENERIC_WRITE -> ' + hex(r.mapping.file.write)
          + '  GENERIC_EXECUTE -> ' + hex(r.mapping.file.execute)
          + '  GENERIC_ALL -> ' + hex(r.mapping.file.all),
          'registry GENERIC_READ -> ' + hex(r.mapping.registry.read)
          + '  service GENERIC_READ -> ' + hex(r.mapping.service.read),
          ...traceLines('narrow.txt alice request 0x1', r.narrowReadData),
          ...traceLines('narrow.txt alice request GENERIC_READ', r.narrowGenericRead),
          ...traceLines('report.txt alice request GENERIC_READ', r.reportGenericRead)];
      }),
      btn('Manual derivation', () => {
        const r = WS.fs.daclDemo('manual');
        return [...traceLines('two allows request 0x3', r.twoAllows),
          ...traceLines('second ACE deny request 0x3', r.denySecond),
          ...traceLines('second ACE wrong bit request 0x3', r.wrongBit),
          ...traceLines('deny write, request 0x1 only', r.readOnly)];
      }),
      btn('ACE order', () => {
        const r = WS.fs.daclDemo('order');
        return ['report.txt DACL canonical: ' + r.reportCanonical,
          ...traceLines('order-a (deny first) request 0x1', r.orderA.r1),
          ...traceLines('order-a request 0x2', r.orderA.r2),
          ...traceLines('order-a request 0x3', r.orderA.r3),
          ...traceLines('order-b (allow first) request 0x1', r.orderB.r1),
          ...traceLines('order-b request 0x2', r.orderB.r2),
          ...traceLines('order-b request 0x3', r.orderB.r3)];
      }),
      btn('Group attributes', () => {
        const r = WS.fs.daclDemo('group-attr');
        const lines = [];
        for (const attrs of ['enabled', 'disabled', 'denyOnly'])
          lines.push(...traceLines(attrs + ' group-allow only', r[attrs].allowOnly),
            ...traceLines(attrs + ' group-deny then user-allow', r[attrs].denyThenAllow));
        return lines;
      }),
      btn('MAXIMUM_ALLOWED', () => {
        const r = WS.fs.daclDemo('maximum');
        return [...traceLines('narrow.txt alice explicit request 0x3', r.explicit),
          ...traceLines('narrow.txt alice MAXIMUM_ALLOWED', r.maximum)];
      }),
      btn('Object types', () => {
        const r = WS.fs.daclDemo('types');
        return ['mask 0x2 means: file=' + r.semantics.file
          + ' registry=' + r.semantics.registry + ' service=' + r.semantics.service,
          'GENERIC_ALL: file=' + hex(r.mapping.file.all)
          + ' registry=' + hex(r.mapping.registry.all)
          + ' service=' + hex(r.mapping.service.all)];
      }),
      btn('Review', () => {
        const r = WS.fs.daclDemo('review');
        return [...traceLines('review.txt alice read', r.alice.read),
          ...traceLines('review.txt alice write', r.alice.write),
          ...traceLines('review.txt alice read+write', r.alice.readWrite),
          ...traceLines('review.txt bob read', r.bob.read),
          ...traceLines('review.txt bob write', r.bob.write),
          ...traceLines('review.txt bob read+write', r.bob.readWrite)];
      }));
    out.textContent = t('Choose a scenario. Every result is computed by the access-check engine from the fixture DACLs and SAM SIDs.');
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'daclinpector', name: 'Access Check Observer', icon: ICON, launch,
    keywords: ['dacl-inspector', 'access check', 'dacl', '访问检查'] });
})();
