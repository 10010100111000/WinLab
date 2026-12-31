/* LSA Inspector (WinLab teaching tool, not a Windows program):
 * shows LSASS process, current token/logon session, effective user
 * rights, configured vs runtime packages, logon events and protection
 * evidence. Logon demo calls the real auth engine + logon-right check;
 * it never displays passwords or credential material, and offers no
 * LSASS memory access. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;
  let lastIdentity = null;

  function launch() {
    if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('lsa-inspector', 'open', true, WS.session);
    const win = WS.wm.create({ app: 'lsainspector',
      title: 'LSA Inspector (WinLab teaching tool)', icon: ICON, width: 980, height: 680 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace',
      fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const userInput = h('input', { value: 'alice', style: { margin: '8px 6px 8px 12px', padding: '6px' } });
    const passInput = h('input', { type: 'password', placeholder: 'password',
      style: { margin: '8px 6px', padding: '6px' } });
    const render = () => {
      const st = WS.sec.lsaState();
      const d = st.desktop || {};
      const lines = [
        t('LSA (logical authority) hosted by lsass.exe (process):'),
        st.lsass ? `  lsass.exe PID=${st.lsass.pid} User=${st.lsass.user} SessionId=${st.lsass.sessionId} Path=${st.lsass.path || '(empty: protected/query limits)'}`
          : t('  lsass.exe not found'),
        '',
        t('Current desktop token / logon session:'),
        `  TokenUser=${d.principalName} SID=${d.principalSid}`,
        `  LogonSid=${d.logonSid} AuthenticationId=${d.authenticationId ? d.authenticationId.highPart + ':' + d.authenticationId.lowPart : '(none)'}`,
        `  TokenType=${d.elevationType || 'Primary'} Integrity=${d.integrityLevel} Elevated=${d.isElevated}`,
        `  TokenGroups=${(d.tokenSids || []).join(', ')}`,
        '',
        t('Effective user rights (logon rights are not TokenPrivileges):'),
        ...['SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', 'SeServiceLogonRight']
          .map(k => `  ${k} = ${(st.userRights[k] || []).map(x => '*' + x).join(',') || '(none)'}`),
        '',
        t('Configured packages (registry Control\\Lsa; not a runtime inventory):'),
        `  Authentication Packages = ${JSON.stringify(st.registryConfig.authenticationPackages)}`,
        `  Security Packages = ${JSON.stringify(st.registryConfig.securityPackages)}`,
        `  Notification Packages = ${JSON.stringify(st.registryConfig.notificationPackages)}`,
        t('Simulated runtime registrations:'),
        ...st.runtimePackages.map(x => `  ${x.name} — ${x.kind} [${x.source}]`),
        '',
        `Secondary Logon (seclogon): ${st.seclogon ? st.seclogon.status + ' / ' + st.seclogon.startType : '(unknown)'}`,
        '',
        t('Protection evidence (configured != running):'),
        `  RunAsPPL configured=${st.protection.runAsPplConfigured} LSA Protection running=${st.protection.lsaProtectionRunning}`,
        `  Credential Guard configured=${JSON.stringify(st.protection.credentialGuardConfigured)} running=${JSON.stringify(st.protection.credentialGuardRunning)} VBS=${st.protection.virtualizationBasedSecurityStatus}`,
        '  ' + st.protection.note,
        '',
        t('Recent 4624/4625 events:'),
        ...(st.events.slice(-8).map(e => `  #${e.record} ${e.id} ${e.data.TargetUserName || '-'} LogonType=${e.data.LogonType || '-'} Package=${e.data.AuthenticationPackageName || '-'} TargetLogonId=${e.data.TargetLogonId || '-'}`)),
        '',
        t('LsaLogonUser boundary: authentication + token issuance here; process creation is separate.')
      ];
      out.textContent = lines.join('\n');
      if (WS.sec.publishLsaLab) WS.sec.publishLsaLab();
    };
    const logon = async extra => {
      const r = await WS.sec.lsaLogon({ username: userInput.value.trim(),
        password: passInput.value, caller: WS.session, ...(extra || {}) });
      passInput.value = '';
      lastIdentity = r.ok ? r.identity : null;
      render();
      out.textContent += '\n\n' + t('Logon result: {result}').replace('{result}', r.ok
        ? `SUCCESS TokenUser=${r.facts.principalName} SID=${r.facts.principalSid} LogonSid=${r.facts.logonSid} AuthenticationId=${r.facts.authenticationId.highPart}:${r.facts.authenticationId.lowPart} TokenIssued=true ProcessLaunched=false`
        : `FAILURE Code=${r.code} TokenIssued=false (${r.error})`);
    };
    const bar = h('div', { style: { padding: '4px 0' } },
      userInput, passInput,
      h('button', { style: { margin: '8px 6px', padding: '6px 14px' },
        onclick: () => logon() }, 'LsaLogonUser demo'),
      h('button', { style: { margin: '8px 6px', padding: '6px 14px' },
        onclick: () => logon({ localGroups: ['S-1-5-32-544'] }) }, 'Untrusted + LocalGroups'),
      h('button', { style: { margin: '8px 6px', padding: '6px 14px' },
        onclick: () => { const r = WS.sec.lsaLaunch(lastIdentity, 'missing-winlab-program.exe');
          render(); out.textContent += '\n\n' + t('Process launch result: {result}').replace('{result}', r.ok ? 'SUCCESS' : `FAILURE Code=${r.code} AuthenticationSucceeded=${!!lastIdentity}`); } },
        'Launch missing program'),
      h('button', { style: { margin: '8px 6px', padding: '6px 14px' }, onclick: render }, 'Refresh'));
    render();
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } },
      bar, out));
    return win;
  }

  WS.apps.register({ id: 'lsainspector', name: 'LSA Inspector', icon: ICON, launch,
    keywords: ['lsa-inspector', 'lsa inspector', 'lsass'] });
})();
