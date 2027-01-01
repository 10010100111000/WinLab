/* Session Inspector (WinLab teaching tool, not a Windows program):
 * logon sessions (AuthenticationId LUID, Logon SID, type, state,
 * process references) and the primary-token statistics of the
 * processes that reference them, from the same registry CIM,
 * whoami and the security events read. No credential material. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  const luid = id => id ? '0x' + (id.highPart >>> 0).toString(16) + ':0x' + (id.lowPart >>> 0).toString(16) : '(none)';

  function launch() {
    if (WS.sec.recordLogonSession) WS.sec.recordLogonSession('session-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'sessioninspector',
      title: 'Session Inspector (WinLab teaching tool)', icon: ICON, width: 1040, height: 720 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const render = () => {
      const st = WS.sec.logonSessionState();
      const lines = [
        t('Logon sessions (LSA AuthenticationId is a local LUID, unique only on this machine since boot):'),
        ...st.contexts.map(c =>
          `  [${c.state}] ${c.userName} SID=${c.userSid} Type=${c.logonType} (${c.logonTypeName}) AuthenticationId=${luid(c.authenticationId)} LogonSid=${c.logonSid} TargetLogonId=${c.targetLogonId} SessionId=${c.sessionId} Package=${c.authenticationPackage || '-'}${c.outboundUserName ? ' OutboundUser=' + c.outboundUserName : ''} ProcessRefs=${(c.processRefs || []).join(',') || '(none)'} Source=${c.source || '-'}`),
        '',
        t('Processes and primary-token statistics (TOKEN_STATISTICS):'),
        ...st.processes.filter(p => p.token && p.token.authenticationId).map(p =>
          `  PID=${p.pid} PPID=${p.ppid} ${p.image} User=${p.token.principalName} SID=${p.token.principalSid} SessionId=${p.session} TokenId=${luid(p.token.tokenIdLuid)} AuthenticationId=${luid(p.token.authenticationId)} ModifiedId=${luid(p.token.modifiedId)} TokenType=${p.token.tokenType} ImpersonationLevel=${p.token.impersonationLevel || '-'} GroupCount=${p.token.groupCount} PrivilegeCount=${p.token.privilegeCount} LogonSid=${p.token.logonSid || '-'} Title=${p.title || '-'}`),
        '',
        t('Scope objects:'),
        `  UserScope.txt ACEs: ${st.userScope ? st.userScope.aces.map(a => a.sid + ':' + a.rights).join('  ') : '(missing)'}`,
        `  LogonScope.txt ACEs: ${st.logonScope ? st.logonScope.aces.map(a => a.sid + ':' + a.rights).join('  ') : '(missing)'}`,
        '',
        `Audit policy: Logon mode=${st.auditPolicy ? st.auditPolicy.logon : '-'} Logoff mode=${st.auditPolicy ? st.auditPolicy.logoff : '-'} (1=Success, 2=Failure, 3=both)`,
        '',
        t('Recent 4624/4625/4634/4647 events:'),
        ...st.events.slice(-14).map(e =>
          `  #${e.record} ${e.id} ${e.data.TargetUserName || '-'} LogonType=${e.data.LogonType || '(none)'} TargetLogonId=${e.data.TargetLogonId || '-'} Package=${e.data.AuthenticationPackageName || '-'}`)
      ];
      out.textContent = lines.join('\n');
      if (WS.sec.publishLogonSessionLab) WS.sec.publishLogonSessionLab();
    };
    const bar = h('div', { style: { padding: '4px 0' } },
      h('button', { style: { margin: '8px 6px 8px 12px', padding: '6px 14px' }, onclick: render }, 'Refresh'));
    render();
    if (WS.i18n && WS.i18n.rerenderOnChange) WS.i18n.rerenderOnChange(out, render);
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'sessioninspector', name: 'Session Inspector', icon: ICON, launch,
    keywords: ['session-inspector', 'session inspector', 'logon session'] });
})();
