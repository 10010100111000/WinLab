/* Logon Inspector (WinLab teaching tool, not a Windows program):
 * shows the logon-type table, the real logon contexts this lab created
 * (Interactive/Network/Batch/Service/NewCredentials/RemoteInteractive),
 * SMB connections/sessions and RDP sessions. Types 0/8/11/12/13 are
 * concept rows only; nothing is fabricated for them and no password
 * or credential material is displayed. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;

  function launch() {
    if (WS.sec.recordLogonType) WS.sec.recordLogonType('logon-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'logoninspector',
      title: 'Logon Inspector (WinLab teaching tool)', icon: ICON, width: 1020, height: 700 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = () => {
      const st = WS.sec.logonTypesState();
      const lines = [
        t('WinLab loopback model: SMB/RDP below run against WS01 itself.'),
        t('They are not cross-machine SERVER01 protocol traffic.'),
        '',
        t('Logon types (observed = a real context exists in this lab):'),
        ...st.rows.map(r => `  ${String(r.type).padStart(2)} ${r.name.padEnd(24)} desktop=${r.desktop ? 'yes' : 'no '} observed=${r.observed ? 'yes' : 'concept-only'}  ${r.source}`),
        '',
        t('Credential boundaries:'),
        ...st.rows.map(r => `  ${r.name}: ${r.credentialBoundary}`),
        '',
        t('Logon contexts (real state):'),
        ...(st.contexts.length ? st.contexts.map(c =>
          `  [${c.state}] ${c.userName} SID=${c.userSid} Type=${c.logonType} (${c.logonTypeName}) AuthenticationId=${c.authenticationId.highPart}:${c.authenticationId.lowPart} LogonSid=${c.logonSid} TargetLogonId=${c.targetLogonId} SessionId=${c.sessionId} TokenType=${c.tokenType} Desktop=${c.desktop} Package=${c.authenticationPackage}${c.outboundUserName ? ' OutboundUser=' + c.outboundUserName : ''} Source=${c.source}`)
          : ['  (none yet)']),
        '',
        t('SMB connections (client) / sessions (server):'),
        ...(st.smbConnections.length ? st.smbConnections.map(c =>
          `  [${c.state}] \\\\${c.serverName}\\${c.shareName} User=${c.userName} Dialect=${c.dialect} SmbSessionId=${c.sessionId} TargetLogonId=${c.targetLogonId} NumOpens=${c.numOpens}`)
          : ['  (none)']),
        '',
        t('Remote Desktop sessions:'),
        ...(st.rdpSessions.length ? st.rdpSessions.map(s =>
          `  [${s.state}] ${s.userName} ${s.sessionName} ID=${s.sessionId} TargetLogonId=${s.targetLogonId} LogonTime=${s.logonTime}`)
          : ['  (none)']),
        '',
        t('Effective logon rights:'),
        ...['SeInteractiveLogonRight', 'SeNetworkLogonRight', 'SeBatchLogonRight',
          'SeServiceLogonRight', 'SeRemoteInteractiveLogonRight',
          'SeDenyBatchLogonRight'].map(k =>
          `  ${k} = ${(st.userRights[k] || []).map(x => '*' + x).join(',') || '(none)'}`),
        '',
        `BatchReport task: ${st.task ? st.task.principal.userId + ' LogonType=' + st.task.principal.logonType + ' State=' + st.task.state + ' LastResult=' + st.task.lastTaskResult : '(missing)'}`,
        `WinLabReport service: ${st.service ? st.service.status + ' / ' + st.service.startType + ' / ' + st.service.logon : '(missing)'}`,
        '',
        t('Recent 4624/4625 events:'),
        ...st.events.slice(-10).map(e =>
          `  #${e.record} ${e.id} ${e.data.TargetUserName || '-'} LogonType=${e.data.LogonType || '-'} Package=${e.data.AuthenticationPackageName || '-'} TargetLogonId=${e.data.TargetLogonId || '-'} Status=${e.data.Status || '-'}`)
      ];
      out.textContent = lines.join('\n');
      if (WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
    };
    const bar = h('div', { style: { padding: '4px 0' } },
      h('button', { style: { margin: '8px 6px 8px 12px', padding: '6px 14px' }, onclick: render }, 'Refresh'));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'logoninspector', name: 'Logon Inspector', icon: ICON, launch,
    keywords: ['logon-inspector', 'logon inspector', 'logon types'] });
})();
