/* RPC Observer (WinLab teaching tool, not a Windows program):
 * interface registry, endpoint mapper results, binding stages and
 * per-operation authorization. The WinLabReport interface is the
 * lesson's fictional teaching interface; svcctl/epm carry their real
 * UUIDs. Every call walks the real stage machine in smb-rpc.js. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const TEACHING = '9f1e0001-1234-4567-89ab-0123456789ab';
  let aliceIdentity = null;
  let cimSession = null;

  function launch() {
    if (WS.rpcLab) WS.rpcLab.record('rpc-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'rpcinspector',
      title: 'RPC Observer (WinLab teaching tool)', icon: ICON, width: 1080, height: 760 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = extra => {
      const st = WS.rpcLab.state();
      const lines = [
        t('Registered interfaces (server side):'),
        ...st.interfaces.map(i => `  ${i.name}\n    UUID=${i.uuid} Version=${i.version}`
          + i.transports.map(tr => `\n    ${tr.protocol}:${WS.sys.name}[${tr.endpoint}]`).join('')
          + `\n    Operations: ${Object.keys(i.operations).join(', ')}`),
        '',
        t('Listening TCP endpoints:'),
        ...st.listening.map(r => `  ${r.localAddress}:${r.localPort} ${r.state} PID=${r.owningProcess} ${r.service}`),
        '',
        `Network state: endpointBlocked=${st.netState.endpointBlocked} nameBroken=${st.netState.nameBroken} scenario=${st.netState.scenario || '-'}`,
        '',
        t('Recent RPC calls (stage trace):'),
        ...st.calls.slice(-12).map(c =>
          `  #${c.id} ${c.ok ? 'OK' : 'FAILED ' + c.code + ' at ' + c.failedStage} caller=${c.caller} ${c.protocol} ${c.operation} uuid=${c.uuid} v=${c.version} endpoint=${c.endpoint || '-'} stages=${JSON.stringify(c.stages)}`)
      ];
      if (extra) lines.push('', extra);
      out.textContent = lines.join('\n');
      if (WS.rpcLab) WS.rpcLab.publish();
    };
    const call = (label, opts) => {
      const r = WS.rpcLab.call({ target: WS.sys.name, uuid: TEACHING, version: '1.0',
        protocol: 'ncacn_ip_tcp', operation: 'QueryReportStatus',
        identity: WS.session, ...opts });
      render(label + ': ' + (r.ok ? 'OK ' + JSON.stringify(r.result)
        : `FAILED code=${r.code} stage=${r.stage} ${r.message}`));
      return r;
    };
    const ensureAlice = async () => {
      if (aliceIdentity) return aliceIdentity;
      const password = await WS.ui.inputBox({ title: 'RPC authentication',
        prompt: `Password for ${WS.sys.name}\\alice:`, password: true });
      if (password == null) return null;
      const r = await WS.rpcLab.authenticate('alice', password, WS.session);
      if (!r.ok) { render('Alice authentication failed: ' + r.error); return null; }
      aliceIdentity = r.identity;
      return aliceIdentity;
    };
    const btn = (label, fn) => h('button',
      { style: { margin: '4px 4px 4px 0', padding: '6px 10px' },
        onclick: async () => { await fn(); } }, t(label));
    const bar = h('div', { style: { padding: '8px 12px 0' } },
      btn('Endpoint mapper query', () => call('Mapper', {
        uuid: 'e1af8308-5d1f-11c9-91a4-08002b14a0fa', version: '3.0', operation: 'Map' })),
      btn('QueryReportStatus (TCP, v1.0)', () => call('QueryReportStatus TCP', {})),
      btn('QueryReportStatus (named pipe)', () => call('QueryReportStatus pipe', { protocol: 'ncacn_np' })),
      btn('Unsupported version 2.0', () => call('Version 2.0', { version: '2.0' })),
      btn('Unregistered UUID', () => call('Unregistered UUID', {
        uuid: '9f1e0002-1234-4567-89ab-0123456789ab' })),
      btn('Diagnostics as LabAdmin', () => call('Diagnostics (admin)', {
        operation: 'QueryServiceDiagnostics' })),
      btn('Diagnostics with auth None', () => call('Diagnostics auth None', {
        operation: 'QueryServiceDiagnostics', authLevel: 'None' })),
      btn('Alice: QueryReportStatus', async () => {
        const id = await ensureAlice();
        if (id) call('Alice status', { identity: id });
      }),
      btn('Alice: QueryServiceDiagnostics', async () => {
        const id = await ensureAlice();
        if (id) call('Alice diagnostics', { identity: id, operation: 'QueryServiceDiagnostics' });
      }),
      btn('Network state A (endpoint allowed)', () => {
        WS.rpcLab.setNetState({ endpointBlocked: false, nameBroken: false, scenario: null }, WS.session);
        render('Network state A.');
      }),
      btn('Network state B (endpoint blocked)', () => {
        WS.rpcLab.setNetState({ endpointBlocked: true, scenario: null }, WS.session);
        render('Network state B: mapper reachable, dynamic endpoint blocked.');
      }),
      btn('Scenario: name resolution', () => { WS.rpcLab.setScenario('name-resolution', WS.session); render('Scenario applied. Investigate with the calls above.'); }),
      btn('Scenario: endpoint blocked', () => { WS.rpcLab.setScenario('endpoint-blocked', WS.session); render('Scenario applied. Investigate with the calls above.'); }),
      btn('Scenario: version mismatch', () => {
        WS.rpcLab.setScenario('version-mismatch', WS.session);
        call('Scenario version call', { version: '2.0' });
      }),
      btn('Scenario: permission denied', async () => {
        WS.rpcLab.setScenario('permission-denied', WS.session);
        const id = await ensureAlice();
        if (id) call('Scenario permission call', { identity: id, operation: 'QueryServiceDiagnostics' });
      }),
      btn('CIM session (DCOM)', () => {
        const r = WS.rpcLab.cim.newSession({ computer: WS.sys.name, protocol: 'Dcom', identity: WS.session });
        cimSession = r.ok ? r.session : null;
        render(r.ok ? 'CIM session Id=' + r.session.id + ' protocol=Dcom' : 'CIM session failed: ' + r.message);
      }),
      btn('CIM query + remove session', () => {
        if (!cimSession) { render('No CIM session. Create one first.'); return; }
        const q = WS.rpcLab.cim.query(cimSession.id, WS.session);
        const rm = WS.rpcLab.cim.removeSession(cimSession.id, WS.session);
        const again = WS.rpcLab.cim.query(cimSession.id, WS.session);
        render(`Query: ${q.ok ? JSON.stringify(q.result) : q.message}\nRemoved: ${rm.ok}\nQuery after remove: ${again.ok ? 'OK' : 'FAILED ' + again.message}`);
        cimSession = null;
      }),
      btn('Restore network state', () => {
        WS.rpcLab.setScenario(null, WS.session);
        render('Network state restored.');
      }),
      btn('Refresh', () => render()));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }
  WS.apps.register({ id: 'rpcinspector', name: 'RPC Observer', icon: ICON, launch,
    keywords: ['rpc-inspector', 'rpc observer', 'endpoint mapper'] });
})();
