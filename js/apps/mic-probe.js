/* MIC Probe (WinLab teaching tool, not a Windows program): runs
 * real file read/append under teaching identities whose tokens
 * carry a stated integrity level (alice Low; bob High only as an
 * observer contrast), through the same access-check engine normal
 * I/O uses. Also shows each fixture's real DACL + mandatory label
 * and the NW/NX execute-access and UIPI boundary demos. It offers
 * no arbitrary program launch or token acquisition. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const FILES = ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt',
    'denied-low.txt', 'report-a.txt', 'report-b.txt', 'report-c.txt'];

  function launch() {
    if (WS.fs.recordMic) WS.fs.recordMic('mic-probe', 'open', true);
    const win = WS.wm.create({ app: 'micprobe',
      title: 'MIC Probe (WinLab teaching tool)', icon: ICON, width: 920, height: 640 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const table = () => {
      const lines = [t('C:\\WinLab-MIC descriptors (real engine state):')];
      for (const name of FILES) {
        const path = 'C:\\WinLab-MIC\\' + name;
        try {
          const sec = WS.fs.getSecurity(path);
          const policy = sec.integrityPolicy == null ? 1 : sec.integrityPolicy;
          const policyText = [policy & 1 ? 'NW' : '', policy & 2 ? 'NR' : '', policy & 4 ? 'NX' : '']
            .filter(Boolean).join('+') || 'none';
          const label = sec.integrity
            ? sec.integrity + ' (' + policyText + ') S:(ML;;' + policyText.replace(/\+/g, '') + ';;;'
              + ({ Low: 'LW', Medium: 'ME', High: 'HI', System: 'SI' }[sec.integrity]) + ')'
            : t('no explicit label (effective Medium, NW)');
          const dacl = (sec.aces || []).map(a =>
            (a.type === 'deny' ? 'deny ' : '') + WS.fs.sidName(a.sid) + ':' + a.rights).join('  ');
          lines.push(name.padEnd(16) + ' label=' + label);
          lines.push(' '.repeat(16) + ' DACL ' + dacl);
        } catch (e) { lines.push(name.padEnd(16) + t('  (cannot read descriptor)')); }
      }
      return lines;
    };
    const run = async kind => {
      try {
        const lines = await WS.fs.micProbe(kind);
        out.textContent = [...lines, '', ...table()].join('\n');
      } catch (e) { out.textContent = t('Probe unavailable: {error}').replace('{error}', e.message); }
    };
    const btn = (label, kind) => h('button', {
      style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
      onclick: () => run(kind)
    }, label);
    const bar = h('div', { style: { padding: '4px 12px' } },
      btn('Run alice Low probe', 'low'),
      btn('Run execute demo', 'execute'),
      btn('Run bob High probe', 'bob-high'),
      btn('Show tokens / UIPI', 'tokens'),
      h('button', { style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
        onclick: () => { out.textContent = table().join('\n'); } }, 'Refresh descriptors'));
    out.textContent = table().join('\n');
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'micprobe', name: 'MIC Probe', icon: ICON, launch,
    keywords: ['mic-probe', 'mic probe', 'mandatory integrity', '完整性'] });
})();
