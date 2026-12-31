/* Token Inspector (WinLab teaching tool, not a Windows program):
 * shows the desktop session's primary token fields from the same
 * captured logon token whoami reads, plus the controlled privilege
 * adjust and thread-impersonation demos for Lab 13. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);
  const ICON = WS.icons.shield || WS.icons.gear;

  function launch(args) {
    // The inspector process carries the launching window's token:
    // runas alice / elevated labadmin see their own captured token.
    const identity = (args && args.identity) || WS.session;
    if (WS.sec && WS.sec.recordTokenQuery) WS.sec.recordTokenQuery('token-inspector', 'open', identity);
    if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('token-inspector', 'open', true, identity);
    if (WS.fs && WS.fs.recordMic) WS.fs.recordMic('token-inspector', 'open', true);
    const f = WS.sec.tokenFacts(identity);
    const win = WS.wm.create({ app: 'tokeninspector', title: 'Token Inspector (WinLab teaching tool)', icon: ICON, width: 860, height: 600 });
    const out = h('div', { style: { padding: '8px 12px', fontFamily: 'Consolas, monospace', fontSize: '13px', whiteSpace: 'pre-wrap' } });
    const rows = [
      ['User', f.principalName + '  ' + f.principalSid],
      ['TokenType', 'Primary'],
      ['TokenId', f.tokenId],
      ['AuthenticationId', f.authenticationId ? '0x' + (f.authenticationId.highPart >>> 0).toString(16) + ':0x' + (f.authenticationId.lowPart >>> 0).toString(16) : ''],
      ['ModifiedId', f.modifiedId ? '0x' + (f.modifiedId.highPart >>> 0).toString(16) + ':0x' + (f.modifiedId.lowPart >>> 0).toString(16) : ''],
      ['GroupCount', f.groupCount],
      ['PrivilegeCount', f.privilegeCount],
      ['ImpersonationLevel', f.impersonationLevel || '-'],
      ['LogonSid', f.logonSid],
      ['SessionId', '1'],
      ['IntegrityLevel', f.integrityLevel],
      ['TokenIntegrityLevel', f.integritySid + ' (SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED)'],
      ['TokenMandatoryPolicy', f.mandatoryPolicy == null ? '' : '0x' + f.mandatoryPolicy.toString(16) + ' (TOKEN_MANDATORY_POLICY_NO_WRITE_UP)'],
      ['ElevationType', f.elevationType],
      ['Owner', f.ownerSid],
      ['PrimaryGroup', f.primaryGroupSid],
      ['DefaultDacl', (f.defaultDacl || []).map(a => a.sid + ':' + a.rights).join('  ')],
      ['Groups', f.tokenSids.join('\n  ')],
      ['DenyOnly', f.denyOnlySids.join(', ') || '(none)'],
      ['Privileges', f.privileges.map(p => p.name + ' ' + (p.enabled ? 'Enabled' : 'Disabled')).join('\n  ')]
    ];
    const table = h('table', { style: { borderCollapse: 'collapse', width: '100%', fontSize: '13px' } },
      rows.map(([k, v]) => h('tr', null,
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee', width: '22%', fontWeight: '600' } }, k),
        h('td', { style: { padding: '5px 10px', borderBottom: '1px solid #eee', whiteSpace: 'pre-wrap', fontFamily: 'Consolas, monospace' } }, String(v == null ? '' : v)))));
    const btn = (label, fn) => h('button', {
      style: { margin: '8px 8px 8px 0', padding: '6px 14px' },
      onclick: async () => { out.textContent = await fn(); }
    }, label);
    const bar = h('div', { style: { padding: '4px 12px' } },
      btn('Privilege adjust demo', () => {
        const lines = [];
        let r = WS.sec.adjustOwnPrivilege(identity, 'SeChangeNotifyPrivilege', false);
        lines.push('SeChangeNotifyPrivilege disable: ' + (r.ok ? 'ok, now Disabled' : r.code));
        r = WS.sec.adjustOwnPrivilege(identity, 'SeChangeNotifyPrivilege', true);
        lines.push('SeChangeNotifyPrivilege enable: ' + (r.ok ? 'ok, now Enabled' : r.code));
        r = WS.sec.adjustOwnPrivilege(identity, 'SeDebugPrivilege', true);
        lines.push('SeDebugPrivilege enable: ' + (r.ok ? 'ok' : 'ERROR_NOT_ALL_ASSIGNED (1300) (not held by this token; AdjustTokenPrivileges cannot add it)'));
        return lines.join('\n');
      }),
      btn('Impersonation demo', async () => {
        const r = await WS.sec.runImpersonationDemo();
        if (!r.ok) return t('Demo failed: {error}').replace('{error}', r.error);
        const yn = v => t(v ? 'allowed' : 'denied');
        return [
          t('Process primary token: alice'),
          t('Thread A impersonating bob (Impersonation): read client-report.txt = {result}').replace('{result}', yn(r.threadARead)),
          t('Thread B (alice): read = {result}').replace('{result}', yn(r.threadBRead)),
          t('Identification level access: {result}').replace('{result}', r.identificationRefused ? t('refused (BadImpersonationLevel)') : yn(true)),
          t('Thread A after revert (alice): read = {result}').replace('{result}', yn(r.afterRevertRead))
        ].join('\n');
      }));
    win.body.append(h('div', { style: { height: '100%', overflow: 'auto', background: '#fff', color: '#111' } }, bar, table, out));
    return win;
  }

  WS.apps.register({ id: 'tokeninspector', name: 'Token Inspector', icon: ICON, launch,
    keywords: ['token-inspector', 'token inspector', '令牌'] });
})();
