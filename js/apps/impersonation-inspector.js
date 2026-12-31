/* Impersonation Inspector (WinLab teaching tool, not a Windows
 * program): WinLabDocService process primary token vs per-thread
 * impersonation tokens, fixed report requests in service/client
 * identity, impersonation levels, privilege and duplicate-token
 * observations. All results come from WS.sec impersonation model. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const ICON = WS.icons.shield || WS.icons.gear;
  const luid = id => id ? '0x' + (id.highPart >>> 0).toString(16) + ':0x' + (id.lowPart >>> 0).toString(16) : '(none)';

  function launch() {
    if (WS.sec.ensureImpersonationLab) WS.sec.ensureImpersonationLab();
    if (WS.sec.recordImpersonation) WS.sec.recordImpersonation('impersonation-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'impersonationinspector',
      title: 'Impersonation Inspector (WinLab teaching tool)', icon: ICON, width: 1080, height: 760 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = extra => {
      const st = WS.sec.impersonationState();
      const lines = [
        'WinLabDocService: ' + (st.service
          ? `PID=${st.service.processId} StartName=${st.service.startName} State=${st.service.status} ProcessUser=${st.service.processUser}` : '(not running)'),
        'Process primary token: ' + (st.service && st.service.primaryToken
          ? `${st.service.primaryToken.principalName} SID=${st.service.primaryToken.principalSid} TokenType=Primary AuthenticationId=${luid(st.service.primaryToken.authenticationId)} TokenId=${luid(st.service.primaryToken.tokenIdLuid)}` : '(none)'),
        ...st.threads.map(t => `Thread ${t.id} TID=${t.tid} effective=${t.effectiveName} threadToken=${t.token
          ? t.token.principalName + ' SID=' + t.token.principalSid + ' TokenType=Impersonation Level=' + t.token.impersonationLevel
          : '(none, ERROR_NO_TOKEN; uses process token)'}`),
        '',
        'Requests (fixed report only):',
        ...st.requests.slice(-12).map(r =>
          `  #${r.id} client=${r.client} mode=${r.mode} level=${r.level || '-'} authenticated=${r.authenticated} result=${r.ok ? 'ALLOWED' : 'DENIED'} effective=${r.effectiveName || '-'} SID=${r.effectiveSid || '-'} process=${r.processName} reverted=${r.reverted} handleClosed=${r.handleClosed}${r.code ? ' code=' + r.code : ''}`),
        '',
        'Levels: ' + (st.levels.length ? st.levels.map(l =>
          `${l.level}: identify=${l.identifyOk ? l.identifyName : 'no'} localRead=${l.localReadOk} remote=${l.remoteOk}${l.code ? ' code=' + l.code : ''}`).join(' | ') : '(not run)'),
        'Privileges (DocService): ' + (st.privileges ? JSON.stringify(st.privileges.service) : '(not run)'),
        'Duplicate: ' + (st.duplicate ? JSON.stringify(st.duplicate) : '(not run)'),
        'Investigate: ' + (st.investigate ? JSON.stringify(st.investigate) : '(not run)'),
        `OpenHandles=${st.openHandles} RequestsClosed=${st.requestsClosed} AuditPolicy(File System)=${st.auditPolicy}`,
        '',
        'Recent 4656/4663 on report:',
        ...st.events.filter(e => /WinLab-Impersonation/.test(e.data.ObjectName || '')).slice(-10).map(e =>
          `  #${e.record} ${e.id} Subject=${e.data.SubjectUserName} LogonId=${e.data.SubjectLogonId || '-'} Process=${e.data.ProcessName} Mask=${e.data.AccessMask}`)
      ];
      if (extra) lines.push('', extra);
      out.textContent = lines.join('\n');
      if (WS.sec.publishImpersonationLab) WS.sec.publishImpersonationLab();
    };
    const btn = (label, fn) => h('button',
      { style: { margin: '4px 4px 4px 0', padding: '6px 10px' },
        onclick: async () => { const r = await fn(); render(r && r.lines ? r.lines.join('\n') : ''); } }, label);
    const bar = h('div', { style: { padding: '8px 12px 0' } },
      btn('Service identity: alice', () => WS.sec.runImpersonationRequest({ client: 'alice', mode: 'service' })),
      btn('Service identity: bob', () => WS.sec.runImpersonationRequest({ client: 'bob', mode: 'service' })),
      btn('Client identity: alice', () => WS.sec.runImpersonationRequest({ client: 'alice', mode: 'client' })),
      btn('Client identity: bob', () => WS.sec.runImpersonationRequest({ client: 'bob', mode: 'client' })),
      btn('Unauthenticated username: alice', () => WS.sec.runImpersonationRequest({ client: 'alice', mode: 'client', authenticated: false })),
      btn('Levels', () => WS.sec.runImpersonationLevels()),
      btn('Privileges', () => WS.sec.runImpersonationPrivileges()),
      btn('Duplicate token', () => WS.sec.runImpersonationDuplicate()),
      btn('Investigate A/B/C + handle', () => WS.sec.runImpersonationInvestigate()),
      btn('Close requests', () => WS.sec.closeImpersonationRequests()),
      btn('Refresh', () => ({ lines: [] })));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }
  WS.apps.register({ id: 'impersonationinspector', name: 'Impersonation Inspector', icon: ICON, launch,
    keywords: ['impersonation-inspector', 'impersonation inspector', 'impersonation'] });
})();
