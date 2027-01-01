/* System Information (msinfo32.exe): System Summary projection of
 * WS.sys.info() — the same state systeminfo / Get-ComputerInfo / CIM
 * read, so GUI and commands cannot disagree. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const ICON = WS.icons.computer || WS.icons.gear;

  function launch() {
    const inf = WS.sys.info();
    if (WS.sys.recordQuery) WS.sys.recordQuery('msinfo32', inf.caption, WS.session);
    if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('msinfo32', inf.caption, true, WS.session);
    const win = WS.wm.create({ app: 'msinfo32', title: 'System Information', icon: ICON, width: 860, height: 560 });
    // Third element: the value itself is interface text (composed or a
    // fixed label) and translates; other values are system data.
    const rows = [
      ['OS Name', inf.caption],
      ['Version', inf.version + ' Build ' + inf.buildNumber, true],
      ['OS Build', inf.fullBuild],
      ['OS Manufacturer', 'Microsoft Corporation'],
      ['System Name', inf.computerName],
      ['System Manufacturer', inf.manufacturer],
      ['System Model', inf.model],
      ['System Type', 'x64-based PC', true],
      ['Processor', inf.processorCaption + ' ~' + inf.maxClockSpeed + ' Mhz, ' + inf.cores + ' Core(s), ' + inf.logicalProcessors + ' Logical Processor(s)', true],
      ['BIOS Version/Date', inf.biosManufacturer + ' ' + inf.biosVersion],
      ['Windows Directory', 'C:\\Windows'],
      ['System Directory', 'C:\\Windows\\system32'],
      ['Time Zone', inf.timeZone],
      ['Installed Physical Memory (RAM)', (inf.totalPhysicalMemory / 1073741824).toFixed(2) + ' GB'],
      ['Domain', inf.partOfDomain ? inf.domain : inf.workgroup],
      ['Hypervisor Present', inf.hypervisorPresent ? 'Yes' : 'No', true]
    ];
    const tree = h('div', { style: { width: '220px', borderRight: '1px solid #d4d4d4', padding: '8px', overflow: 'auto' } },
      h('div', { style: { fontWeight: '600', padding: '4px 6px', background: '#e5f1fb' } }, 'System Summary'),
      ['Hardware Resources', 'Components', 'Software Environment'].map(x =>
        h('div', { style: { padding: '4px 6px 4px 22px', color: '#444' } }, x)));
    const table = h('table', { style: { borderCollapse: 'collapse', width: '100%', fontSize: '13px' } },
      h('tr', null,
        h('th', { style: { textAlign: 'left', padding: '6px 10px', borderBottom: '1px solid #d4d4d4', width: '38%' } }, 'Item'),
        h('th', { style: { textAlign: 'left', padding: '6px 10px', borderBottom: '1px solid #d4d4d4' } }, 'Value')),
      rows.map(([k, v, translateValue]) => {
        const valueCell = h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee' },
          ...(translateValue ? {} : { 'data-i18n-exclude': '' }) },
          translateValue ? String(v) : null);
        if (!translateValue) valueCell.textContent = String(v);
        return h('tr', null,
          h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee' } }, k),
          valueCell);
      }));
    win.body.append(h('div', { style: { display: 'flex', height: '100%', background: '#fff', color: '#111' } },
      tree, h('div', { style: { flex: '1', overflow: 'auto' } }, table)));
    return win;
  }

  WS.apps.register({ id: 'msinfo32', name: 'System Information', icon: ICON, launch,
    keywords: ['msinfo32', 'system information', '系统信息'] });
})();
