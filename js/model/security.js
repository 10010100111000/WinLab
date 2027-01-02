/* Account policy, logon tokens and Windows Firewall for one machine. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;

  // Account policy and User Rights Assignment are owned by the host
  // SECURITY container (WS.context.securityPolicy). The guest
  // os.security slice keeps only lab-fixture flags; it is not policy
  // authority and writing policy/userRights into it changes nothing.

  const ieq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

  function policy() {
    // Frozen read-only projection of the SECURITY account policy.
    return WS.context.securityPolicy.accountPolicy();
  }
  function userRights() {
    // Frozen User Rights Assignment overrides from SECURITY (absent
    // rights use the host defaults; see effectiveUserRights()).
    return WS.context.securityPolicy.userRights();
  }
  function recordUserRightsChange(update) {
    // Lab 14: the policy change itself is audit evidence, so the
    // checker can order old-token / new-logon queries around the
    // assignment change instead of trusting record order alone.
    if (!WS.context || WS.context.labId !== 'windows-privileges') return;
    try {
      recordPrivilegeQuery('user-rights-change',
        JSON.stringify(update || {}), WS.session, true);
    } catch (e) { /* audit best-effort during seeding */ }
  }
  function replaceUserRights(rights) {
    const result = WS.context.securityPolicy.replaceUserRights(rights || {});
    WS.store.changed('security');
    recordUserRightsChange(rights);
    return result;
  }
  function updateUserRights(update) {
    const result = WS.context.securityPolicy.updateUserRights(update || {});
    WS.store.changed('security');
    recordUserRightsChange(update);
    return result;
  }
  function checkPassword(pw, ctx = {}) {
    const p = policy();
    return U.checkPassword(pw, { minLength: p.minLength, complexity: p.complexity, sam: ctx.sam, displayName: ctx.displayName, message: ctx.message });
  }

  const BUILTIN_ADMINISTRATORS_SID = 'S-1-5-32-544';
  const SE_PRIVILEGE_ENABLED = 0x2;
  const SE_PRIVILEGE_REMOVED = 0x4;
  const WELL_KNOWN_PRIVILEGE_SIDS = Object.freeze({
    everyone: 'S-1-1-0',
    'nt authority\\authenticated users': 'S-1-5-11',
    'nt authority\\service': 'S-1-5-6',
    'nt authority\\local service': 'S-1-5-19',
    'nt authority\\network service': 'S-1-5-20',
    'nt authority\\system': 'S-1-5-18',
    'builtin\\administrators': 'S-1-5-32-544',
    'builtin\\users': 'S-1-5-32-545',
    'builtin\\print operators': 'S-1-5-32-550',
    'builtin\\backup operators': 'S-1-5-32-551',
    'builtin\\server operators': 'S-1-5-32-549',
    'builtin\\pre-windows 2000 compatible access': 'S-1-5-32-554'
  });
  function normalizePrivilegeSid(value) {
    const raw = String(value || '').replace(/^\*/, '').trim();
    if (/^S-1-(?:\d+-)*\d+$/i.test(raw)) return raw.toUpperCase();
    return WELL_KNOWN_PRIVILEGE_SIDS[raw.toLowerCase()] || '';
  }
  // SECURITY_LOGON_TYPE values from the Windows LSA contract. Account
  // authority (local SAM vs Domain) is represented separately by accountAuthority.
  const LOGON_TYPES = Object.freeze({
    Interactive: 2,
    Network: 3,
    Batch: 4,
    Service: 5,
    Proxy: 6,
    Unlock: 7,
    NetworkCleartext: 8,
    NewCredentials: 9,
    RemoteInteractive: 10,
    CachedInteractive: 11,
    CachedRemoteInteractive: 12,
    CachedUnlock: 13
  });
  function logonTypeName(value) {
    if (Number.isSafeInteger(value)) {
      return Object.keys(LOGON_TYPES).find(name => LOGON_TYPES[name] === value) || null;
    }
    const normalized = String(value || '').replace(/[-_\s]/g, '').toLowerCase();
    return Object.keys(LOGON_TYPES).find(name => name.toLowerCase() === normalized) || null;
  }
  /** UAC policy and elevation decisions are host authority (AppInfo):
   *  the host reads HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\
   *  Policies\\System, distinguishes configured vs boot-effective
   *  EnableLUA, and owns the elevation audit. The desktop only draws
   *  the consent/credential dialog (a simulated secure desktop). */
  function uacPolicy() {
    return WS.context.accessTokens.uacPolicy();
  }
  function elevationAudit() {
    return WS.context.accessTokens.elevationAudit();
  }
  const tokenAudit = [];
  let impersonationDemo = null;
  function createUacTokenPair(identity = {}) {
    const access = WS.context.accessTokens;
    return identity.tokenTicket ? access.secondary(identity.tokenTicket)
      : identity.logonId ? access.interactive(identity.logonId) : null;
  }
  function accessToken(identity) {
    return WS.context.accessTokens.getIssued(identity?.uac?.currentToken);
  }
  /* Host SRM (M6): the single access-check entry for file, registry,
   * service and process objects. The desktop translates descriptors
   * to ACE masks; DACL/MIC/privilege semantics and UsedForAccess
   * marking are the host's. An identity without a host-issued token
   * view is denied by the host, never evaluated from claimed SIDs. */
  function srmAccessCheck(identity, descriptor, requestedMask, options) {
    return WS.context.accessTokens.accessCheck(
      identity?.uac?.currentToken, descriptor, requestedMask, options);
  }
  function srmAccessCheckToken(token, descriptor, requestedMask, options) {
    return WS.context.accessTokens.accessCheck(token, descriptor, requestedMask, options);
  }
  /** Hypothetical subject (effective access, observer demos): no
   *  token exists, so nothing is marked. */
  function srmAccessCheckSubject(subject, descriptor, requestedMask, options) {
    return WS.context.accessTokens.accessCheckSubject(
      subject, descriptor, requestedMask, options);
  }
  function srmGenericMappings() {
    return WS.context.accessTokens.genericMappings();
  }
  function srmMapGenericMask(mask, objectType) {
    return WS.context.accessTokens.mapGenericMask(mask, objectType);
  }
  function privilegeState(identity, name) {
    return WS.context.accessTokens.privilegeState(identity?.uac?.currentToken, name);
  }
  function usePrivilege(identity, name, options) {
    return WS.context.accessTokens.usePrivilege(identity?.uac?.currentToken, name, options);
  }
  function adjustTokenPrivileges(token, requests) {
    return WS.context.accessTokens.adjustPrivileges(token, requests);
  }
  function adjustTokenPrivilege(token, name, enabled = true) {
    const result = adjustTokenPrivileges(token, [{ name, attributes: enabled ? SE_PRIVILEGE_ENABLED : 0 }]);
    if (!result.ok) return result;
    if (result.lastError) return { ok: false, code: 'PrivilegeNotHeld',
      error: 'The token does not hold the requested privilege.' };
    return { ok: true, name, enabled };
  }
  function effectiveUserRights() {
    return WS.context.accessTokens.effectiveUserRights();
  }
  function systemIdentity() {
    const currentToken = WS.context.accessTokens.wellKnown('SYSTEM');
    return { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM', principalSid: currentToken.principalSid,
      accountAuthority: 'wellknown', tokenSids: currentToken.tokenSids, authenticationId: currentToken.authenticationId,
      logonType: 5, logonTypeName: 'Service', uac: { currentToken, linkedToken: null } };
  }

  const IMPERSONATION_LEVELS = Object.freeze({ Anonymous: 1, Identification: 2, Impersonation: 3, Delegation: 4 });
  function authorizeImpersonatedLocalAccess(token, allowedSids) {
    if (!token || token.tokenType !== 'Impersonation') return { ok: false, code: 'InvalidImpersonationToken' };
    if ((IMPERSONATION_LEVELS[token.impersonationLevel] || 0) < IMPERSONATION_LEVELS.Impersonation)
      return { ok: false, code: 'BadImpersonationLevel' };
    const decision = srmAccessCheckToken(token, {
      ownerSid: null,
      dacl: allowedSids.map(sid => ({ sid, type: 'allow', mask: 0x1 }))
    }, 0x1, { ownerImplicitMask: 0, skipMandatoryCheck: true });
    return decision.granted ? { ok: true } : { ok: false, code: 'AccessDenied' };
  }
  /** Identity view whose access checks run under a thread
   *  impersonation token instead of the process primary token. The
   *  principal facts stay the client's; only the token view swaps. */
  function impersonatingIdentity(identity, token) {
    return { ...identity, uac: { ...(identity.uac || {}), currentToken: token } };
  }

  // A Windows access token carries an AuthenticationId (LUID) that points
  // to the logon session created by LSA. It is local to this Runtime boot,
  // monotonically allocated within the boot, and never persisted as a credential.
  let logonIdHighPart = null;


  const CACHE_MAX = 50;
  function cachedLogonLimit() {
    // Computer-side Group Policy overrides the existing local security policy.
    const managed = WS.gpo && WS.gpo.effective
      ? WS.gpo.effective('computer', 'CachedLogonsCount') : undefined;
    const configured = Number(managed !== undefined ? managed : policy().cachedLogonsCount ?? 10);
    return Number.isFinite(configured) ? Math.max(0, Math.min(CACHE_MAX, Math.trunc(configured))) : 10;
  }
  function enforceCachedLogonLimit(limit = cachedLogonLimit()) {
    // LSA owns the only cached-verifier store inside HKLM\SECURITY.
    // The desktop never gets a copy of the verifier or salt.
    return WS.context.lsaCache.trim(limit);
  }
  async function cacheDomainLogon(identity, password) {
    const count = cachedLogonLimit();
    enforceCachedLogonLimit(count);
    if (!count || !identity || identity.accountAuthority !== 'domain' ||
      !identity.domain || !identity.principalSid || !password) {
      return { ok: true, cached: false };
    }
    const cached = await WS.context.lsaCache.record({
      domain: String(identity.domain), principalSid: identity.principalSid
    }, password, count);
    return { ok: true, cached };
  }
  async function verifyCachedDomainLogon(username, password, domainDnsName, resumeLogonId) {
    if (!username || !password || !domainDnsName || enforceCachedLogonLimit() === 0) return null;
    const response = await WS.runtime.requestEngine({ engine: 'security', operation: 'lsass.cached-logon',
      arguments: { username, password, ...(resumeLogonId ? { resumeLogonId } : {}) } });
    if (!response.ok) {
      if (response.error.code === 'CACHED_LOGON_UNAVAILABLE') return null;
      throw Object.assign(new Error(response.error.message), { code: response.error.code });
    }
    return { ...response.result, authenticationType: 'cached-interactive', accountAuthority: 'domain',
      logonType: LOGON_TYPES.CachedInteractive, logonTypeName: 'CachedInteractive', isCachedLogon: true };
  }

  /**
   * UAC elevation for one process/action. An administrator in Admin
   * Approval Mode consents and gets an identity carrying the linked
   * (full) token; the desktop session itself stays filtered. A
   * standard user must supply an administrator's credentials, verified
   * through the real logon engine, and the elevated identity is that
   * administrator. Returns null when elevation is refused/cancelled.
   */
  /** The consent / credential prompt as Windows draws it on the secure
   *  desktop: acrylic-dimmed screen, shield-badged app, publisher and
   *  origin lines, Yes/No bar. credentials=true adds the admin user name
   *  and password fields; verify(user, pass) -> error string or null. */
  function uacPrompt(appName, credentials, verify) {
    const h = WS.util.h, I = WS.icons || {};
    const appIcons = { 'File Explorer': I.explorer, 'Windows PowerShell': I.powershell,
      'PowerShell': I.powershell, 'Registry Editor': I.gear };
    const shield = '<svg viewBox="0 0 24 24"><path d="M12 1.8l8.2 2.9v6.1c0 5.2-3.5 9.4-8.2 11.4C7.3 20.2 3.8 16 3.8 10.8V4.7z" fill="#1f6fc4" stroke="#0d3f86" stroke-width="1"/><path d="M12 1.8l8.2 2.9v6.1c0 5.2-3.5 9.4-8.2 11.4z" fill="#f9c74f" opacity=".92"/><path d="M8.2 12.2l2.6 2.6 4.8-5.4" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    const frame = WS.ui.modal({ title: 'User Account Control', width: 452,
      className: 'uac-dlg', closeValue: false });
    const userIn = h('input.inp', { placeholder: 'User name', spellcheck: false, autocomplete: 'off' });
    // A real password box, as the secure desktop draws it (h() would
    // turn it into masked text; build the element directly).
    const passIn = document.createElement('input');
    passIn.className = 'inp'; passIn.type = 'password';
    passIn.placeholder = WS.i18n ? WS.i18n.t('Password') : 'Password';
    passIn.autocomplete = 'off'; passIn.spellcheck = false;
    const error = h('div.uac-error');
    frame.body.appendChild(h('div',
      h('div.uac-q', 'Do you want to allow this app to make changes to your device?'),
      h('div.uac-app',
        h('span.ic', { html: appIcons[appName] || I.gear || '' },
          h('span.shield', { html: shield })),
        h('div.uac-name', appName || 'Windows')),
      h('div.uac-meta',
        h('div', h('b', 'Verified publisher: '), 'Microsoft Windows'),
        h('div', h('b', 'File origin: '), 'Hard drive on this computer')),
      credentials ? h('div',
        h('div.uac-cred-note', 'To continue, enter an admin user name and password.'),
        h('div.uac-field', userIn),
        h('div.uac-field', passIn),
        error) : null));
    const yes = h('button.btn.primary', 'Yes');
    const no = h('button.btn', 'No');
    frame.footer.append(yes, no);
    const syncYes = () => { yes.disabled = credentials && !(userIn.value.trim() && passIn.value); };
    if (credentials) {
      userIn.addEventListener('input', syncYes);
      passIn.addEventListener('input', syncYes);
      syncYes();
    }
    let busy = false;
    const submit = async () => {
      if (busy || yes.disabled) return;
      if (!credentials) { frame.close(true); return; }
      busy = true; yes.disabled = true; error.textContent = '';
      const problem = await verify(userIn.value.trim(), passIn.value);
      busy = false;
      if (!problem) { frame.close(true); return; }
      error.textContent = WS.i18n ? WS.i18n.t(problem) : problem;
      passIn.value = '';
      syncYes();
      passIn.focus();
    };
    yes.addEventListener('click', submit);
    no.addEventListener('click', () => frame.close(false));
    frame.onEscape = () => frame.close(false);
    frame.onEnter = submit;
    setTimeout(() => (credentials ? userIn : yes).focus(), 30);
    return frame.promise;
  }

  async function requestElevation(appName, options = {}) {
    const session = WS.session;
    if (!session || !session.principalSid) return null;
    const current = session.uac && session.uac.currentToken;
    if (!current) return null;
    const access = WS.context.accessTokens;
    const begin = access.beginElevation(current, {
      appName, executionLevel: options.executionLevel || 'requireAdministrator'
    });
    const identityFrom = result => {
      if (result.principal) {
        const p = result.principal;
        return { loggedIn: true, user: p.name, principalName: p.name,
          principalSid: p.sid, accountAuthority: 'local', domain: p.domain,
          authenticationId: result.uac.currentToken.authenticationId,
          tokenSids: result.uac.currentToken.tokenSids, uac: result.uac };
      }
      return { ...session, uac: result.uac,
        authenticationId: result.uac.currentToken.authenticationId,
        tokenSids: result.uac.currentToken.tokenSids };
    };
    if (!begin.ok) {
      await WS.ui.msgbox({ title: 'User Account Control', icon: 'error',
        message: 'The requested operation requires elevation.' });
      return null;
    }
    if (begin.status !== 'prompt-required') return identityFrom(begin);
    if (begin.prompt === 'consent') {
      const yes = await uacPrompt(appName, false);
      const result = await access.completeElevation(begin.requestId,
        { decision: yes ? 'approve' : 'cancel' });
      return result.ok && result.status === 'approved' ? identityFrom(result) : null;
    }
    // Credential prompt: the host verifies through SAM and issues the
    // administrator identity; a wrong password keeps the request
    // pending so the dialog can retry, cancelling closes it.
    let completed = null;
    const ok = await uacPrompt(appName, true, async (username, password) => {
      const result = await access.completeElevation(begin.requestId,
        { decision: 'approve', username, password });
      if (result.ok && result.status === 'approved') { completed = result; return null; }
      return 'The user name or password is incorrect.';
    });
    if (!ok || !completed) {
      if (!completed)
        await access.completeElevation(begin.requestId, { decision: 'cancel' });
      return null;
    }
    return identityFrom(completed);
  }

  /** Lab 13: record a real token query (whoami / WindowsIdentity /
   *  Token Inspector) with the caller's captured token facts, and
   *  publish the checker snapshot. Group membership is read from SAM
   *  at publish time; token SIDs in audit entries are the captured
   *  logon token, so old-token vs new-logon differences are visible. */
  function tokenFacts(identity) {
    const cur = accessToken(identity);
    return {
      principalName: (identity && (identity.principalName || identity.user)) || null,
      principalSid: (identity && identity.principalSid) || null,
      tokenSids: cur ? cur.tokenSids.slice() : [],
      denyOnlySids: cur ? (cur.denyOnlySids || []).slice() : [],
      integrityLevel: cur ? cur.integrityLevel : null,
      integritySid: cur?.integritySid || null,
      mandatoryPolicy: cur && cur.mandatoryPolicy != null ? cur.mandatoryPolicy : null,
      isElevated: !!(cur && cur.isElevated),
      elevationType: cur ? cur.elevationType : null,
      tokenId: cur ? cur.tokenId || null : null,
      tokenIdLuid: cur ? cur.tokenIdLuid || null : null,
      modifiedId: cur ? cur.modifiedId || null : null,
      tokenType: cur ? (cur.tokenType === 'Impersonation' ? 'Impersonation' : 'Primary') : null,
      impersonationLevel: cur ? cur.impersonationLevel || null : null,
      groupCount: cur ? cur.tokenSids.length : 0,
      privilegeCount: cur ? (cur.privileges || []).length : 0,
      sessionId: cur && cur.sessionId != null ? cur.sessionId : 1,
      ownerSid: cur ? cur.ownerSid || null : null,
      primaryGroupSid: cur ? cur.primaryGroupSid || null : null,
      defaultDacl: cur ? (cur.defaultDacl || []) : [],
      logonSid: cur ? cur.logonSid || null : null,
      authenticationId: cur?.authenticationId || null,
      privileges: cur ? (cur.privileges || []).map(x => ({ name: x.name, enabled: !!x.enabled,
        luid: x.luid?.lowPart || 0, description: x.description,
        attributes: x.attributes })) : []
    };
  }
  function publishTokenLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-token') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid,
        members: (g.members || []).map(x => typeof x === 'string' ? x : x.name || x.sid)
      })) : [];
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      let report = null, clientReport = null;
      try { report = WS.fs.getSecurity('C:\\WinLab-Token\\report.txt', null, { quiet: true }); } catch (e) { report = { error: String(e && e.message || e) }; }
      try { clientReport = WS.fs.getSecurity('C:\\WinLab-Token\\client-report.txt', null, { quiet: true }); } catch (e) { clientReport = { error: String(e && e.message || e) }; }
      let demoFile = null;
      try { demoFile = WS.fs.readFile('C:\\Users\\alice\\AppData\\Local\\Temp\\WinLab-token-demo.txt', null, { quiet: true }); } catch (e) {}
      m.setVolatile('lab.token', {
        audit: tokenAudit.slice(-200), groups, users, report, clientReport,
        impersonation: impersonationDemo, demoFilePresent: demoFile != null
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordTokenQuery(action, detail, identity, ok = true) {
    tokenAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session) });
    if (tokenAudit.length > 400) tokenAudit.splice(0, tokenAudit.length - 400);
    publishTokenLab();
  }
  /** Controlled impersonation demo (Lab 13 Task 7): process primary
   *  token stays alice; thread A impersonates the pre-authorized bob
   *  client at Impersonation level and reads the bob-only report via
   *  the real DACL check; Identification level is refused; thread B
   *  (alice) is refused; after revert thread A is alice again. */
  async function quietDemoOps(fn) {
    WS.__winlabDemoOps = true;
    try { return await fn(); } finally { WS.__winlabDemoOps = false; }
  }
  async function runImpersonationDemo() { return quietDemoOps(runImpersonationDemoInner); }
  async function runImpersonationDemoInner() {
    const alice = WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
    const bob = WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    if (!alice || !bob) return { ok: false, error: 'alice/bob not found' };
    const aliceId = samLogonIdentity('alice'), bobId = samLogonIdentity('bob');
    if (!aliceId || !bobId) return { ok: false, error: 'Token fixtures are unavailable.' };
    const path = 'C:\\WinLab-Token\\client-report.txt';
    const tryRead = async id => {
      try { return { ok: true, content: await WS.fs.withIdentity(id, () => WS.fs.readFile(path)) }; }
      catch (e) { return { ok: false, error: String(e && e.message || e) }; }
    };
    const identification = authorizeImpersonatedLocalAccess(
      WS.context.accessTokens.duplicate(bobId.uac.currentToken, {
        tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityIdentification'
      }).token,
      [bob.sid]);
    const bobThreadToken = WS.context.accessTokens.duplicate(bobId.uac.currentToken, {
      tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityImpersonation'
    }).token;
    const threadA = await tryRead(impersonatingIdentity(bobId, bobThreadToken));
    WS.context.accessTokens.close(bobThreadToken); // revert + close thread token
    const threadB = await tryRead(aliceId);     // primary token alice
    const afterRevert = await tryRead(aliceId); // reverted
    impersonationDemo = {
      processUser: 'alice', threadAUser: 'bob', threadBUser: 'alice',
      impersonationLevel: 'Impersonation',
      identificationRefused: !identification.ok && identification.code === 'BadImpersonationLevel',
      threadARead: threadA.ok, threadBRead: threadB.ok, afterRevertRead: afterRevert.ok,
      aliceSid: alice.sid, bobSid: bob.sid, at: new Date().toISOString()
    };
    recordTokenQuery('impersonation-demo', path, aliceId, threadA.ok && !threadB.ok);
    return { ok: true, ...impersonationDemo };
  }
  /** Privilege adjust demo on the caller's own token (Lab 13 Task 5):
   *  enable/disable a present privilege; absent privilege fails with
   *  PrivilegeNotHeld (AdjustTokenPrivileges cannot add privileges). */
  function adjustOwnPrivilege(identity, name, enable) {
    const cur = accessToken(identity);
    const r = adjustTokenPrivilege(cur, name, enable);
    // AdjustTokenPrivileges on an absent privilege: the call itself
    // succeeds but GetLastError is ERROR_NOT_ALL_ASSIGNED (1300).
    recordTokenQuery('adjust-privilege', name + '=' + (enable ? 'enable' : 'disable') + ':'
      + (r.ok ? 'ok' : 'ERROR_NOT_ALL_ASSIGNED(1300)'), identity, r.ok);
    return r;
  }

  /* ---------------- Lab 14 (windows-privileges) ---------------- */
  const privilegeAudit = [];
  let privilegeDemos = {};
  function publishPrivilegeLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-privileges') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid,
        members: (g.members || []).map(x => typeof x === 'string' ? x : x.name || x.sid),
        memberSids: g.memberSids || []
      })) : [];
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const secOf = path => {
        try { return WS.fs.getSecurity(path, null, { quiet: true }); } catch (e) { return { error: String(e && e.message || e) }; }
      };
      let rightsInf = null;
      try { rightsInf = WS.fs.readFile('C:\\WinLab-Privileges\\rights.inf', null, { quiet: true }); } catch (e) {}
      m.setVolatile('lab.privileges', {
        audit: privilegeAudit.slice(-300), groups, users,
        userRights: effectiveUserRights(),
        readme: secOf('C:\\WinLab-Privileges\\readme.txt'),
        traverse: secOf('C:\\WinLab-Privileges\\Traverse'),
        note: secOf('C:\\WinLab-Privileges\\Traverse\\Known\\note.txt'),
        backupDemo: secOf('C:\\WinLab-Privileges\\BackupDemo.txt'),
        rightsInfPresent: rightsInf != null,
        rightsInfHasTimeZone: !!rightsInf && /^SeTimeZonePrivilege\s*=/m.test(rightsInf),
        demos: privilegeDemos
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordPrivilegeQuery(action, detail, identity, ok = true, extra = {}) {
    privilegeAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (privilegeAudit.length > 500) privilegeAudit.splice(0, privilegeAudit.length - 500);
    publishPrivilegeLab();
  }
  /** Build a logon identity from current SAM membership (the same group
   *  resolution a fresh logon performs), for the inspector's isolated
   *  test tokens. Never invents membership: groups come from SAM. */
  function samLogonIdentity(username, variant) {
    return WS.context.accessTokens.fixture(username, variant);
  }
  const privState = (identity, name) => {
    const p = identity.uac.currentToken.privileges.find(x => x.name === name);
    return p ? (p.enabled ? 'Enabled' : 'Disabled') : 'Absent';
  };
  /** Task 5 demo on a copy of the caller's token: enable/disable a held
   *  privilege, request an absent one (1300), a mixed request (partial
   *  success), a handle without TOKEN_ADJUST_PRIVILEGES, and removal on
   *  the copy (irreversible). The real token is untouched. */
  function runAdjustDemo(identity) {
    const cur = accessToken(identity);
    if (!cur) return { ok: false, error: 'no token' };
    const kind = { tokenType: 'TokenPrimary', impersonationLevel: null };
    const duplicate = WS.context.accessTokens.duplicate(cur, kind);
    if (!duplicate.ok) return duplicate;
    const copy = duplicate.token;
    const queryOnly = WS.context.accessTokens.duplicate(cur, kind, true);
    const held = copy.privileges.find(p => p.name === 'SeTimeZonePrivilege')
      || copy.privileges.find(p => p.name === 'SeChangeNotifyPrivilege');
    const absentName = copy.privileges.some(p => p.name === 'SeDebugPrivilege')
      ? 'SeTcbPrivilege' : 'SeDebugPrivilege';
    const lines = [];
    let r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push(held.name + ' enable: ok, lastError=' + r.lastError + ', now Enabled');
    r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: 0 }]);
    lines.push(held.name + ' disable: ok, lastError=' + r.lastError + ', now Disabled');
    r = adjustTokenPrivileges(copy, [{ name: absentName, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push(absentName + ' enable: returned ok but lastError=' + r.lastError
      + ' ERROR_NOT_ALL_ASSIGNED (not held; cannot be added)');
    r = adjustTokenPrivileges(copy, [
      { name: held.name, attributes: SE_PRIVILEGE_ENABLED },
      { name: absentName, attributes: SE_PRIVILEGE_ENABLED }]);
    const mixedPartial = r.lastError === 1300
      && copy.privileges.some(p => p.name === held.name && p.enabled)
      && !copy.privileges.some(p => p.name === absentName);
    lines.push('mixed request: lastError=' + r.lastError + ', ' + held.name
      + ' adjusted (partial success), ' + absentName + ' still absent');
    r = adjustTokenPrivileges(queryOnly.token, [{ name: held.name, attributes: 0 }]);
    const handleDenied = !r.ok;
    WS.context.accessTokens.close(queryOnly.token);
    lines.push('handle without TOKEN_ADJUST_PRIVILEGES: ' + r.code + ' (' + r.errorCode + ')');
    r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_REMOVED }]);
    const afterRemove = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_ENABLED }]);
    WS.context.accessTokens.close(copy);
    lines.push(held.name + ' removed from copy; re-enable lastError=' + afterRemove.lastError
      + ' (removal is irreversible)');
    privilegeDemos = { ...privilegeDemos, adjust: {
      held: held.name, absent: absentName, mixedPartial,
      handleDenied, removedIrreversible: afterRemove.lastError === 1300,
      at: new Date().toISOString() } };
    recordPrivilegeQuery('adjust-demo', held.name + '/' + absentName, identity, true);
    return { ok: true, lines };
  }
  /** Task 6 demo: alice's isolated test token reads the known path with
   *  SeChangeNotifyPrivilege enabled (traverse bypass), then disabled
   *  (traverse check applies), then re-enabled. Listing Traverse is
   *  denied either way: the privilege grants no list/read right. */
  async function runTraverseDemo() { return quietDemoOps(runTraverseDemoInner); }
  async function runTraverseDemoInner() {
    const alice = samLogonIdentity('alice');
    if (!alice) return { ok: false, error: 'alice not found' };
    const note = 'C:\\WinLab-Privileges\\Traverse\\Known\\note.txt';
    const dir = 'C:\\WinLab-Privileges\\Traverse';
    const tryOp = async fn => {
      try { await WS.fs.withIdentity(alice, fn); return true; }
      catch (e) { return false; }
    };
    const listEnabled = await tryOp(() => WS.fs.list(dir));
    const readEnabled = await tryOp(() => WS.fs.readFile(note));
    adjustTokenPrivilege(alice.uac.currentToken, 'SeChangeNotifyPrivilege', false);
    const readDisabled = await tryOp(() => WS.fs.readFile(note));
    adjustTokenPrivilege(alice.uac.currentToken, 'SeChangeNotifyPrivilege', true);
    const readRestored = await tryOp(() => WS.fs.readFile(note));
    privilegeDemos = { ...privilegeDemos, traverse: {
      listEnabled, readEnabled, readDisabled, readRestored,
      at: new Date().toISOString() } };
    recordPrivilegeQuery('traverse-demo', note, alice,
      readEnabled && !readDisabled && readRestored && !listEnabled);
    return { ok: true, listEnabled, readEnabled, readDisabled, readRestored };
  }
  /** Task 7 demo: bob's isolated test token (real SAM membership; the
   *  learner adds bob to Backup Operators first). Ordinary read is
   *  denied by the DACL whether SeBackupPrivilege is enabled or not;
   *  backup-intent open (FILE_FLAG_BACKUP_SEMANTICS) succeeds only with
   *  the privilege enabled. Restore-intent write mirrors it. */
  async function runBackupDemo() { return quietDemoOps(runBackupDemoInner); }
  async function runBackupDemoInner() {
    const bob = samLogonIdentity('bob');
    if (!bob) return { ok: false, error: 'bob not found' };
    const path = 'C:\\WinLab-Privileges\\BackupDemo.txt';
    const restorePath = 'C:\\WinLab-Privileges\\RestoreDemo.txt';
    const held = privState(bob, 'SeBackupPrivilege') !== 'Absent';
    const tryOp = async fn => {
      try { await WS.fs.withIdentity(bob, fn); return true; }
      catch (e) { return false; }
    };
    const result = { held, at: new Date().toISOString() };
    result.normalDisabled = await tryOp(() => WS.fs.readFile(path));
    result.backupDisabled = await tryOp(() => WS.fs.readFile(path, undefined, { backupSemantics: true }));
    if (held) {
      adjustTokenPrivilege(bob.uac.currentToken, 'SeBackupPrivilege', true);
      adjustTokenPrivilege(bob.uac.currentToken, 'SeRestorePrivilege', true);
    }
    result.normalEnabled = await tryOp(() => WS.fs.readFile(path));
    result.backupEnabled = await tryOp(() => WS.fs.readFile(path, undefined, { backupSemantics: true }));
    result.restoreNormal = await tryOp(() =>
      WS.fs.writeFile(restorePath, 'restore demo\r\n', undefined, {}));
    result.restoreIntent = await tryOp(() =>
      WS.fs.writeFile(restorePath, 'restore demo\r\n', undefined, { backupSemantics: true }));
    privilegeDemos = { ...privilegeDemos, backup: result };
    recordPrivilegeQuery('backup-demo', path, bob,
      held && !result.normalEnabled && result.backupEnabled && !result.backupDisabled);
    return { ok: true, ...result };
  }
  /** Task 8: two preset service contexts' privilege sets, resolved from
   *  the same assignment policy (Local Service / Network Service). */
  function servicePrivilegeContexts() {
    const contexts = ['LOCAL SERVICE', 'NETWORK SERVICE'].map(name => {
      const token = WS.context.accessTokens.wellKnown(name);
      return { name: 'NT AUTHORITY\\' + name, sid: token.principalSid,
        privileges: token.privileges.map(p => ({ name: p.name, enabled: p.enabled })) };
    });
    privilegeDemos = { ...privilegeDemos, services: {
      contexts: contexts.map(c => ({ name: c.name,
        privileges: c.privileges.map(p => p.name) })),
      at: new Date().toISOString() } };
    recordPrivilegeQuery('service-contexts', contexts.map(c => c.name).join(','), WS.session, true);
    return contexts;
  }


  /* ---------------- Lab 21 (windows-lsa) ----------------
   * LSA is the logical local-security authority; lsass.exe is the
   * user-mode process hosting it. This model keeps configured
   * packages, simulated runtime registrations, logon sessions/tokens
   * and Security events distinct. Credentials are passed only to the
   * auth engine and never recorded. */
  const lsaAudit = [];
  const isLsaLab = () => !!(WS.context && WS.context.labId === 'windows-lsa');
  const LSA_RUNTIME_PACKAGES = Object.freeze([
    { name: 'MSV1_0', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'Kerberos', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'Negotiate', kind: 'SSP (negotiates Kerberos or NTLM)', source: 'simulated runtime registration' },
    { name: 'Schannel', kind: 'SSP (TLS)', source: 'simulated runtime registration' },
    { name: 'WDigest', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'TSPkg', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' }
  ]);
  function lsaRegistryConfig() {
    const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
    const get = name => {
      try { const v = WS.registry && WS.registry.getValue(key, name, { system: true }); return v ? v.data : null; }
      catch (e) { return null; }
    };
    return {
      authenticationPackages: get('Authentication Packages'),
      securityPackages: get('Security Packages'),
      notificationPackages: get('Notification Packages'),
      runAsPpl: get('RunAsPPL')
    };
  }
  function lsaState() {
    if (isLsaLab() && WS.evt && WS.evt.auditSubcategoryMode
      && WS.evt.auditSubcategoryMode('Logon') === 0
      && !lsaAudit.some(a => a.action === 'audit-policy-seeded')) {
      WS.evt.setAuditSubcategory('Logon', 3);
      lsaAudit.push({ action: 'audit-policy-seeded', detail: 'Logon', ok: true,
        at: new Date().toISOString() });
    }
    const procs = WS.proc && WS.proc.list ? WS.proc.list() : [];
    const lsass = procs.find(x => x.key === 'lsass' || /^lsass\.exe$/i.test(x.image || '')) || null;
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => e.id === 4624 || e.id === 4625)
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    let rightsInf = null;
    try { rightsInf = WS.fs.readFile('C:\\WinLab-LSA\\rights.inf'); } catch (e) {}
    const seclogon = WS.svc && WS.svc.list ? WS.svc.list().find(x => /^seclogon$/i.test(x.name)) : null;
    return {
      audit: lsaAudit.slice(-400),
      lsass: lsass ? { pid: lsass.pid, image: lsass.image, user: lsass.user,
        sessionId: lsass.session, path: lsass.path || null, protected: !!lsass.protected } : null,
      desktop: tokenFacts(WS.session),
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      userRights: effectiveUserRights(),
      registryConfig: lsaRegistryConfig(),
      runtimePackages: LSA_RUNTIME_PACKAGES.map(x => ({ ...x })),
      events,
      rightsInfPresent: rightsInf != null,
      rightsInf: rightsInf || null,
      seclogon: seclogon ? { name: seclogon.name, status: seclogon.status,
        startType: seclogon.startType } : null,
      protection: {
        runAsPplConfigured: lsaRegistryConfig().runAsPpl,
        lsaProtectionRunning: 'NotImplemented',
        credentialGuardConfigured: [0],
        credentialGuardRunning: [0],
        virtualizationBasedSecurityStatus: 0,
        note: 'WinLab does not implement PPL/Credential Guard enforcement; configured values are not proof of running protection.'
      }
    };
  }
  function publishLsaLab() {
    try {
      if (!isLsaLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.lsa', lsaState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLsaLab);
  function recordLsa(action, detail, ok, identity, extra = {}) {
    if (!isLsaLab()) return;
    lsaAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (lsaAudit.length > 600) lsaAudit.splice(0, lsaAudit.length - 600);
    publishLsaLab();
  }
  const lsaLogonIdText = id => id && Number.isSafeInteger(id.lowPart)
    ? '0x' + ((BigInt(id.highPart >>> 0) << 32n) | BigInt(id.lowPart >>> 0)).toString(16) : '0x0';
  /* 4625 Status/SubStatus (NTSTATUS), mirroring
   * host/src/engine/security/LogonAuditStatus.ts. Status is the
   * generic STATUS_LOGON_FAILURE and SubStatus the specific reason,
   * except logon-right / no-logon-server failures, which carry the
   * reason in Status with SubStatus 0x0. Only states the local SAM
   * actually models are distinguished (bad password, unknown user,
   * disabled, locked, password expired, must-change); there is no
   * account-expired state in the SAM, so none is fabricated. */
  function localAccountExists(name) {
    try {
      const users = WS.sam && WS.sam.users ? WS.sam.users() : null;
      if (!users || !users.length) return undefined;
      const local = String(name || '').split('\\').pop().toLowerCase();
      return users.some(u => u.name.toLowerCase() === local);
    } catch (e) { return undefined; }
  }
  function logonFailureStatus(code, targetName) {
    const generic = subStatus => ({ status: '0xC000006D', subStatus,
      failureReason: 'Unknown user name or bad password.' });
    switch (code) {
      case 'ACCOUNT_DISABLED':
        return { status: '0xC000006D', subStatus: '0xC0000072',
          failureReason: 'Account disabled.' };
      case 'ACCOUNT_LOCKED':
        return { status: '0xC000006D', subStatus: '0xC0000234',
          failureReason: 'Account locked out.' };
      case 'PASSWORD_EXPIRED':
        return { status: '0xC000006D', subStatus: '0xC0000071',
          failureReason: 'Password expired.' };
      case 'PASSWORD_MUST_CHANGE':
        return { status: '0xC000006D', subStatus: '0xC0000224',
          failureReason: 'Password must be changed.' };
      case 'ACCOUNT_EXPIRED':
        return { status: '0xC000006D', subStatus: '0xC0000193',
          failureReason: 'Account expired.' };
      case 'INVALID_CREDENTIALS': {
        const exists = localAccountExists(targetName);
        return generic(exists === false ? '0xC0000064'
          : exists === true ? '0xC000006A' : '0x0');
      }
      case 'LOGON_TYPE_NOT_GRANTED':
      case 'LogonTypeDenied':
      case 'LogonTypeNotAllowed':
        return { status: '0xC000015B', subStatus: '0x0',
          failureReason: 'The requested logon type is not granted.' };
      case 'NO_LOGON_SERVERS':
      case 'DOMAIN_CONTROLLER_UNAVAILABLE':
        return { status: '0xC000005E', subStatus: '0x0',
          failureReason: 'There are currently no logon servers available to service the logon request.' };
      default:
        return generic('0x0');
    }
  }
  function recordLsaLogonEvent(opts) {
    const success = !!opts.success;
    const caller = tokenFacts(opts.caller || WS.session);
    const data = {
      SubjectUserSid: caller.principalSid || 'S-1-5-18',
      SubjectUserName: caller.principalName || 'SYSTEM',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(caller.authenticationId),
      TargetUserSid: success ? (opts.targetSid || 'S-1-0-0') : 'S-1-0-0',
      TargetUserName: opts.targetName || '-',
      TargetDomainName: WS.sys.name,
      TargetLogonId: success ? lsaLogonIdText(opts.authenticationId) : '0x0',
      LogonType: '2',
      LogonProcessName: opts.logonProcess || 'User32',
      AuthenticationPackageName: opts.packageName || 'Negotiate',
      WorkstationName: WS.sys.name,
      LmPackageName: '-',
      KeyLength: '0',
      Status: opts.status || (success ? '0x0' : '0xC000006D'),
      SubStatus: opts.subStatus || '0x0'
    };
    const fields = [
      ['Subject', [['Security ID', data.SubjectUserSid], ['Account Name', data.SubjectUserName],
        ['Account Domain', data.SubjectDomainName], ['Logon ID', data.SubjectLogonId]]],
      ['Logon Information', [['Logon Type', '2 (Interactive)']]],
      [success ? 'New Logon' : 'Account For Which Logon Failed', [
        ['Security ID', data.TargetUserSid], ['Account Name', data.TargetUserName],
        ['Account Domain', data.TargetDomainName], ['Logon ID', data.TargetLogonId]]],
      ['Detailed Authentication Information', [
        ['Logon Process', data.LogonProcessName],
        ['Authentication Package', data.AuthenticationPackageName],
        ['Package Name (NTLM only)', data.LmPackageName], ['Key Length', data.KeyLength]]]
    ];
    if (!success) fields.push(['Failure Information', [
      ['Failure Reason', opts.failureReason || 'Unknown user name or bad password.'],
      ['Status', data.Status], ['Sub Status', data.SubStatus]]]);
    const ev = WS.evt && WS.evt.audit ? WS.evt.audit(success ? 4624 : 4625, 'Logon',
      success ? 'An account was successfully logged on.' : 'An account failed to log on.',
      fields, success ? 'success' : 'failure', data) : null;
    recordLsa(success ? 'event-4624' : 'event-4625', opts.targetName, !!ev,
      opts.caller, { eventRecord: ev ? ev.record : null, eventData: data,
        targetName: opts.targetName, targetSid: success ? opts.targetSid : null,
        authenticationId: success ? opts.authenticationId : null });
    return ev;
  }
  async function lsaLogon(opts = {}) {
    const username = String(opts.username || '').trim();
    const caller = opts.caller || WS.session;
    if (Array.isArray(opts.localGroups) && opts.localGroups.length && !opts.trusted) {
      recordLsa('lsa-logon', username, false, caller,
        { code: 'UntrustedLocalGroups', targetName: username, tokenIssued: false });
      return { ok: false, code: 'UntrustedLocalGroups',
        error: 'An untrusted LSA connection cannot supply LocalGroups.' };
    }
    if (opts.explicitCredentials) writeExplicitCredentialEvent({
      caller, targetName: username,
      processName: opts.explicitProcessName || 'C:\\Windows\\System32\\runas.exe',
      processId: opts.explicitProcessId });
    let response;
    try {
      response = await WS.runtime.requestEngine({ engine: 'auth',
        operation: 'local.logon',
        arguments: { username, password: opts.password || '', logonType: 'Interactive' } });
    } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
    if (!response.ok) {
      const code = response.error && response.error.code || 'INVALID_CREDENTIALS';
      const failure = logonFailureStatus(code, username);
      recordLsaLogonEvent({ success: false, targetName: username, caller,
        packageName: opts.packageName || 'MSV1_0', logonProcess: opts.logonProcess || 'WinLab LSA Inspector',
        status: failure.status, subStatus: failure.subStatus,
        failureReason: failure.failureReason });
      recordLsa('lsa-logon', username, false, caller,
        { code, targetName: username, tokenIssued: false });
      return { ok: false, code, userRight: response.error?.userRight, error: response.error?.message || 'Logon failed.' };
    }
    const { principal, tokenTicket } = response.result;
    const identity = { loggedIn: true, principalSid: principal.sid, tokenTicket,
      principalName: principal.username || principal.name,
      tokenSids: principal.tokenSids, accountAuthority: 'local',
      user: principal.username || principal.name, domain: null };
    identity.uac = createUacTokenPair(identity);
    delete identity.tokenTicket;
    identity.authenticationId = identity.uac.currentToken.authenticationId;
    identity.tokenSids = identity.uac.currentToken.tokenSids;
    recordLsaLogonEvent({ success: true, targetName: identity.principalName,
      targetSid: identity.principalSid, authenticationId: identity.authenticationId,
      caller, packageName: opts.packageName || 'MSV1_0',
      logonProcess: opts.logonProcess || 'WinLab LSA Inspector' });
    writeSpecialLogonEvent(identity);
    recordLsa('lsa-logon', username, true, identity,
      { targetName: identity.principalName, targetSid: identity.principalSid,
        tokenIssued: true, callerName: tokenFacts(caller).principalName,
        callerAuthenticationId: tokenFacts(caller).authenticationId });
    return { ok: true, identity, facts: tokenFacts(identity) };
  }
  function lsaLaunch(identity, program) {
    const appId = /powershell/i.test(program || '') ? 'powershell'
      : /cmd/i.test(program || '') ? 'cmd' : null;
    if (!identity || !appId || !(WS.apps && WS.apps.get(appId))) {
      recordLsa('process-launch', program || null, false, identity || WS.session,
        { code: 'ProgramNotFound', authenticationSucceeded: !!identity });
      return { ok: false, code: 'ProgramNotFound',
        error: 'The system cannot find the file specified.' };
    }
    WS.apps.launch(appId, { identity, profile: appId === 'powershell' ? 'ps' : 'cmd',
      cmdLine: program });
    recordLsa('process-launch', program, true, identity,
      { authenticationSucceeded: true });
    return { ok: true };
  }


  /* ---------------- Lab 22 (windows-logon-types) ----------------
   * One logon-session state machine for every type this lesson can
   * really create on WS01: Interactive(2), Network(3, loopback SMB),
   * Batch(4, Password scheduled task), Service(5, dedicated-account
   * service), NewCredentials(9, runas /netonly) and
   * RemoteInteractive(10, loopback RDP session). Types 0/7/8/11/12/13
   * are concept rows in the inspector; no events are fabricated for
   * them (7 is only written when a disconnected RDP session really
   * reconnects). Every attempt goes SAM auth -> logon-right check ->
   * token/session -> structured 4624/4625. Passwords are never put in
   * audit, contexts or the checker snapshot; stored task/service
   * credentials live only in this in-memory vault behind a reference. */
  const logonTypeAudit = [];
  const logonContexts = [];
  const logonTokens = new WeakMap();
  const smbConnections = [];
  const rdpSessions = [];
  const credentialVault = new Map();
  const smbServerIdentities = new Map(); // connection id -> server-side identity (never published)
  let logonSeq = 0, smbSeq = 0;
  const isLogonTypesLab = () => !!(WS.context && WS.context.labId === 'windows-logon-types');
  const LOGON_TYPE_ROWS = Object.freeze([
    [0, 'System', 'System boot / SYSTEM context', false, 'No user credential; not a user logon.'],
    [2, 'Interactive', 'Console logon, ordinary runas', true, 'Local SAM/domain credential verified locally.'],
    [3, 'Network', 'SMB share, remote management', false, 'Network authentication; no interactive desktop.'],
    [4, 'Batch', 'Scheduled task with stored password', false, 'Stored credential used by Task Scheduler.'],
    [5, 'Service', 'SCM starts a service as its account', false, 'Service logon account credential held by LSA/SCM.'],
    [7, 'Unlock', 'Workstation unlock / session reconnect', true, 'Reuses the existing logon session.'],
    [8, 'NetworkCleartext', 'IIS Basic / CredSSP cleartext package', false, 'Package received unhashed credential; transport may still be TLS.'],
    [9, 'NewCredentials', 'runas /netonly', true, 'Local token cloned; outbound credential differs, unverified at creation.'],
    [10, 'RemoteInteractive', 'Remote Desktop / Terminal Services', true, 'Remote interactive desktop session.'],
    [11, 'CachedInteractive', 'Domain logon with cached verifier', true, 'Domain member only; not workgroup SAM logon.'],
    [12, 'CachedRemoteInteractive', 'Cached remote interactive', true, 'Concept only in this lab.'],
    [13, 'CachedUnlock', 'Cached unlock', true, 'Concept only in this lab.']
  ]);
  function recordLogonType(action, detail, ok, identity, extra = {}) {
    if (!isLogonTypesLab()) return;
    logonTypeAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (logonTypeAudit.length > 800) logonTypeAudit.splice(0, logonTypeAudit.length - 800);
    publishLogonTypesLab();
  }
  function logonEventData(opts) {
    const caller = tokenFacts(opts.caller || WS.session);
    const typeName = opts.typeName;
    return {
      SubjectUserSid: caller.principalSid || 'S-1-5-18',
      SubjectUserName: caller.principalName || 'SYSTEM',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(caller.authenticationId),
      TargetUserSid: opts.success ? (opts.targetSid || 'S-1-0-0') : 'S-1-0-0',
      TargetUserName: opts.targetName || '-',
      TargetDomainName: WS.sys.name,
      TargetLogonId: opts.success ? lsaLogonIdText(opts.authenticationId) : '0x0',
      LogonType: String(LOGON_TYPES[typeName]),
      LogonProcessName: opts.logonProcess || typeName,
      AuthenticationPackageName: opts.packageName || 'Negotiate',
      WorkstationName: opts.workstation || WS.sys.name,
      LogonGuid: '{00000000-0000-0000-0000-000000000000}',
      TransmittedServices: '-',
      LmPackageName: '-',
      KeyLength: '0',
      ProcessId: '0x0',
      ProcessName: opts.processName || '-',
      IpAddress: opts.ipAddress || '-',
      IpPort: opts.ipPort || '-',
      ImpersonationLevel: opts.impersonationLevel || '%%1833',
      RestrictedAdminMode: '-',
      TargetOutboundUserName: opts.outboundUserName || '-',
      TargetOutboundDomainName: opts.outboundUserName ? WS.sys.name : '-',
      VirtualAccount: '%%1843',
      TargetLinkedLogonId: '0x0',
      ElevatedToken: opts.elevated ? '%%1842' : '%%1843',
      Status: opts.status || (opts.success ? '0x0' : '0xC000006D'),
      SubStatus: opts.subStatus || '0x0',
      FailureReason: opts.success ? '-' : (opts.failureReason || 'Unknown user name or bad password.')
    };
  }
  function writeLogonEvent(opts) {
    const data = logonEventData(opts);
    const fields = [
      ['Subject', [['Security ID', data.SubjectUserSid], ['Account Name', data.SubjectUserName],
        ['Account Domain', data.SubjectDomainName], ['Logon ID', data.SubjectLogonId]]],
      ['Logon Information', [['Logon Type', data.LogonType + ' (' + opts.typeName + ')'],
        ['Restricted Admin Mode', '-'], ['Virtual Account', 'No'], ['Elevated Token', opts.elevated ? 'Yes' : 'No']]],
      [opts.success ? 'New Logon' : 'Account For Which Logon Failed', [
        ['Security ID', data.TargetUserSid], ['Account Name', data.TargetUserName],
        ['Account Domain', data.TargetDomainName], ['Logon ID', data.TargetLogonId],
        ['Linked Logon ID', '0x0'], ['Network Account Name', data.TargetOutboundUserName],
        ['Network Account Domain', data.TargetOutboundDomainName]]],
      ['Process Information', [['Process ID', data.ProcessId], ['Process Name', data.ProcessName]]],
      ['Network Information', [['Workstation Name', data.WorkstationName],
        ['Source Network Address', data.IpAddress], ['Source Port', data.IpPort]]],
      ['Detailed Authentication Information', [
        ['Logon Process', data.LogonProcessName],
        ['Authentication Package', data.AuthenticationPackageName],
        ['Transited Services', '-'], ['Package Name (NTLM only)', '-'], ['Key Length', '0']]]
    ];
    if (!opts.success) fields.push(['Failure Information', [
      ['Failure Reason', data.FailureReason], ['Status', data.Status], ['Sub Status', data.SubStatus]]]);
    return WS.evt && WS.evt.audit ? WS.evt.audit(opts.success ? 4624 : 4625, 'Logon',
      opts.success ? 'An account was successfully logged on.' : 'An account failed to log on.',
      fields, opts.success ? 'success' : 'failure', data) : null;
  }
  /* Lab 33: 4672 Special Logon + 4648 explicit credentials.
   * 4672 lists the sensitive privileges assigned to the new logon
   * session: the current token's privileges plus, for a split admin
   * logon, the linked full token's privilege names (host-projected,
   * informational only). A standard user holds none of the sensitive
   * set, so no 4672 is written for alice. */
  const SENSITIVE_PRIVILEGES = [
    'SeSecurityPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege',
    'SeTakeOwnershipPrivilege', 'SeDebugPrivilege',
    'SeSystemEnvironmentPrivilege', 'SeLoadDriverPrivilege',
    'SeImpersonatePrivilege', 'SeDelegateSessionUserImpersonatePrivilege',
    'SeEnableDelegationPrivilege', 'SeAuditPrivilege',
    'SeAssignPrimaryTokenPrivilege', 'SeCreateTokenPrivilege',
    'SeTcbPrivilege', 'SeRelabelPrivilege', 'SeSyncAgentPrivilege',
    'SeSystemProfilePrivilege', 'SeSystemtimePrivilege',
    'SeTrustedCredManAccessPrivilege'
  ];
  function writeSpecialLogonEvent(identity) {
    if (!identity || !WS.evt || !WS.evt.audit) return null;
    const cur = accessToken(identity);
    const held = new Set((cur && cur.privileges || []).map(p => p.name));
    const linked = identity.uac && identity.uac.linkedPrivilegeNames || [];
    for (const name of linked) held.add(name);
    const list = SENSITIVE_PRIVILEGES.filter(name => held.has(name));
    if (!list.length) return null;
    const facts = tokenFacts(identity);
    const data = {
      SubjectUserSid: facts.principalSid || identity.principalSid || 'S-1-0-0',
      SubjectUserName: facts.principalName || identity.principalName || identity.user || '-',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(facts.authenticationId || identity.authenticationId),
      PrivilegeList: list.join('\n\t\t\t')
    };
    return WS.evt.audit(4672, 'Special Logon',
      'Special privileges assigned to new logon.',
      [['Privileges', [['Privilege List', list.join('\n\t\t\t')]]]],
      'success', data,
      { subject: { sid: data.SubjectUserSid, name: data.SubjectUserName,
          domain: data.SubjectDomainName, logonId: data.SubjectLogonId } });
  }
  function writeExplicitCredentialEvent(opts = {}) {
    if (!WS.evt || !WS.evt.audit) return null;
    const caller = tokenFacts(opts.caller || WS.session);
    const targetName = String(opts.targetName || '-');
    let targetSid = opts.targetSid || null;
    if (!targetSid && WS.sam && WS.sam.users) {
      const user = WS.sam.users().find(u => u.name.toLowerCase() === targetName.toLowerCase());
      targetSid = user ? user.sid : 'S-1-0-0';
    }
    const data = {
      SubjectUserSid: caller.principalSid || 'S-1-5-18',
      SubjectUserName: caller.principalName || 'SYSTEM',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(caller.authenticationId),
      TargetUserSid: targetSid || 'S-1-0-0',
      TargetUserName: targetName,
      TargetDomainName: WS.sys.name,
      TargetServerName: opts.targetServerName || 'localhost',
      TargetInfo: opts.targetInfo || 'localhost',
      ProcessId: opts.processId || '0x0',
      ProcessName: opts.processName || 'C:\\Windows\\System32\\runas.exe',
      IpAddress: '-', IpPort: '-'
    };
    return WS.evt.audit(4648, 'Logon',
      'A logon was attempted using explicit credentials.',
      [['Account Whose Credentials Were Used', [
        ['Security ID', data.TargetUserSid], ['Account Name', data.TargetUserName],
        ['Account Domain', data.TargetDomainName], ['Logon GUID', '{00000000-0000-0000-0000-000000000000}']]],
       ['Target Server', [['Target Server Name', data.TargetServerName],
        ['Additional Information', data.TargetInfo]]],
       ['Process Information', [['Process ID', data.ProcessId],
        ['Process Name', data.ProcessName]]],
       ['Network Information', [['Network Address', '-'], ['Port', '-']]]],
      'success', data,
      { subject: { sid: data.SubjectUserSid, name: data.SubjectUserName,
          domain: data.SubjectDomainName, logonId: data.SubjectLogonId } });
  }
  async function logonTypeLogon(opts = {}) {
    const typeName = logonTypeName(opts.typeName || opts.logonType || 'Interactive');
    const username = String(opts.username || '').replace(/^.*\\/, '').trim();
    const caller = opts.caller || WS.session;
    if (!typeName || !username)
      return { ok: false, code: 'InvalidLogonType', error: 'A user name and logon type are required.' };
    if (opts.explicitCredentials) writeExplicitCredentialEvent({
      caller, targetName: username,
      processName: opts.explicitProcessName || 'C:\\Windows\\System32\\runas.exe',
      processId: opts.explicitProcessId });
    let response;
    try {
      response = await WS.runtime.requestEngine({ engine: 'auth',
        operation: 'local.logon',
        arguments: { username, password: opts.password || '', logonType: typeName } });
    } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
    if (!response.ok) {
      const code = response.error && response.error.code || 'INVALID_CREDENTIALS';
      const failure = logonFailureStatus(code, username);
      const ev = writeLogonEvent({ success: false, typeName, targetName: username, caller,
        packageName: opts.packageName, logonProcess: opts.logonProcess,
        processName: opts.processName, ipAddress: opts.ipAddress, workstation: opts.workstation,
        status: failure.status, subStatus: failure.subStatus,
        failureReason: failure.failureReason });
      recordLogonType('logon', typeName, false, caller,
        { code, userRight: response.error?.userRight, targetName: username, logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
          tokenIssued: false, eventRecord: ev ? ev.record : null, related: opts.related || null });
      return { ok: false, code, userRight: response.error?.userRight, error: response.error?.message || 'Logon failed.' };
    }
    const { principal, tokenTicket } = response.result;
    const identity = { loggedIn: true, principalSid: principal.sid, tokenTicket,
      principalName: principal.username || principal.name,
      tokenSids: principal.tokenSids, accountAuthority: 'local',
      user: principal.username || principal.name, domain: null,
      logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
      sessionId: opts.sessionId != null ? opts.sessionId : (typeName === 'RemoteInteractive' ? null : 1) };
    identity.uac = createUacTokenPair(identity);
    delete identity.tokenTicket;
    identity.authenticationId = identity.uac.currentToken.authenticationId;
    identity.tokenSids = identity.uac.currentToken.tokenSids;
    identity.sessionId = identity.uac.currentToken.sessionId;
    const facts = tokenFacts(identity);
    const context = { id: 'logon-' + (++logonSeq), state: 'Active',
      machine: WS.sys.name, userName: identity.principalName, userSid: identity.principalSid,
      logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
      authenticationId: identity.authenticationId, logonSid: facts.logonSid,
      targetLogonId: lsaLogonIdText(identity.authenticationId),
      authenticationPackage: opts.packageName || 'Negotiate',
      logonProcess: opts.logonProcess || typeName, source: opts.source || typeName,
      desktop: !!opts.desktop, sessionId: identity.sessionId,
      tokenType: 'Primary', impersonationLevel: null,
      tokenSids: facts.tokenSids, denyOnlySids: facts.denyOnlySids,
      integrityLevel: facts.integrityLevel, isElevated: facts.isElevated,
      outboundUserName: opts.outboundUserName || null,
      related: opts.related || null, labId: WS.context && WS.context.labId || null,
      started: new Date().toISOString(), ended: null };
    const ev = writeLogonEvent({ success: true, typeName, targetName: identity.principalName,
      targetSid: identity.principalSid, authenticationId: identity.authenticationId, caller,
      packageName: opts.packageName, logonProcess: opts.logonProcess,
      processName: opts.processName, ipAddress: opts.ipAddress, workstation: opts.workstation,
      outboundUserName: opts.outboundUserName, elevated: facts.isElevated });
    context.eventRecord = ev ? ev.record : null;
    writeSpecialLogonEvent(identity);
    logonContexts.push(context);
    logonTokens.set(context, identity.uac.currentToken);
    if (isLogonSessionLab()) {
      if (identity.principalName.toLowerCase() === 'alice' && typeName === 'Interactive')
        bindOriginalAliceLogon(identity);
      recordLogonSession('logon', typeName, true, identity,
        { targetName: identity.principalName, targetSid: identity.principalSid,
          logonType: LOGON_TYPES[typeName], logonTypeName: typeName, tokenIssued: true,
          contextId: context.id, sessionId: identity.sessionId, eventRecord: context.eventRecord,
          callerName: tokenFacts(caller).principalName,
          callerAuthenticationId: tokenFacts(caller).authenticationId });
    }
    recordLogonType('logon', typeName, true, identity,
      { targetName: identity.principalName, targetSid: identity.principalSid,
        logonType: LOGON_TYPES[typeName], logonTypeName: typeName, tokenIssued: true,
        contextId: context.id, sessionId: identity.sessionId,
        eventRecord: context.eventRecord, related: opts.related || null,
        callerName: tokenFacts(caller).principalName,
        callerAuthenticationId: tokenFacts(caller).authenticationId });
    return { ok: true, identity, context, facts };
  }
  function endLogonContext(context, state = 'Ended', opts = {}) {
    if (!context || context.state === 'Ended') return;
    context.state = state;
    const token = logonTokens.get(context);
    if (token) {
      WS.context.accessTokens.endSecondary(token);
      logonTokens.delete(context);
    }
    context.ended = new Date().toISOString();
    // Lab 33: ending a logon session writes 4634 (and 4647 first when
    // the user initiated the logoff), gated by the Logoff subcategory.
    if (!opts.suppressLogoffEvents && !context.logoffEventRecords) {
      context.userInitiatedLogoff = !!opts.userInitiated;
      context.logoffEventRecords = writeLogoffEvents(context, !!opts.userInitiated);
    }
    publishLogonTypesLab();
  }
  /** Share-object checkpoint of the host SRM: share ACL entries are
   *  resolved to SIDs and evaluated against the caller's issued
   *  token (deny-only groups match deny entries, never allow). */
  function shareAllows(share, identity, mask = 0x1) {
    const resolveSid = account => {
      const raw = String(account || '').replace(/^\*/, '');
      if (/^S-\d+(-\d+)+$/i.test(raw)) return raw.toUpperCase();
      const lower = raw.toLowerCase();
      if (lower === 'everyone') return 'S-1-1-0';
      if (lower === 'authenticated users' || lower === 'nt authority\\authenticated users')
        return 'S-1-5-11';
      const local = raw.includes('\\') ? raw.slice(raw.lastIndexOf('\\') + 1) : raw;
      const user = WS.sam && WS.sam.users
        ? WS.sam.users().find(u => u.name.toLowerCase() === local.toLowerCase()) : null;
      if (user) return user.sid;
      const group = WS.sam && WS.sam.groups
        ? WS.sam.groups().find(g => g.name.toLowerCase() === local.toLowerCase()) : null;
      return group ? group.sid : null;
    };
    const rightMask = right => /full/i.test(right) ? 0x7 : /change/i.test(right) ? 0x3
      : /read/i.test(right) ? 0x1 : 0;
    const dacl = [];
    for (const entry of (share.access || [])) {
      const sid = resolveSid(entry.account);
      const mask = rightMask(entry.right);
      if (!sid || !mask) continue;
      dacl.push({ sid, type: /deny/i.test(entry.type) ? 'deny' : 'allow', mask });
    }
    return srmAccessCheck(identity, { ownerSid: null, dacl }, mask,
      { ownerImplicitMask: 0, skipMandatoryCheck: true }).granted;
  }
  /** Effective share right for an identity token: the share DACL is a
   *  separate security descriptor from the NTFS DACL. Read=0x1,
   *  Change adds write/delete (0x2), Full adds change-permissions
   *  (0x4). Special shares (C$/ADMIN$) carry no stored DACL: remote
   *  access requires Administrators in the server-side token;
   *  IPC$ accepts any authenticated identity and has no file path. */
  function shareAccessLevel(share, identity) {
    if (!share || !identity) return null;
    if (share.special) {
      if (/^IPC\$$/i.test(share.name)) return 'Read';
      const token = accessToken(identity);
      const sids = (token && token.tokenSids) || [];
      const denyOnly = new Set(((token && token.denyOnlySids) || []).map(x => x.toLowerCase()));
      return sids.some(x => x.toLowerCase() === 's-1-5-32-544' && !denyOnly.has(x.toLowerCase()))
        ? 'Full' : null;
    }
    if (shareAllows(share, identity, 0x7)) return 'Full';
    if (shareAllows(share, identity, 0x3)) return 'Change';
    if (shareAllows(share, identity, 0x1)) return 'Read';
    return null;
  }
  async function connectSmbShare(opts = {}) {
    const caller = opts.caller || WS.session;
    const shareName = opts.share || 'Reports';
    const username = String(opts.username || '').replace(/^.*\\/, '');
    const existing = smbConnections.find(c => c.state === 'Connected'
      && c.shareName.toLowerCase() === shareName.toLowerCase()
      && c.userName.toLowerCase() === username.toLowerCase()
      && c.callerAuthenticationId
      && caller.authenticationId
      && c.callerAuthenticationId.lowPart === caller.authenticationId.lowPart);
    // One client logon context holds one credential set per server:
    // a second user to the same server is error 1219, not a new logon.
    const conflict = smbConnections.find(c => c.state === 'Connected'
      && c.userName.toLowerCase() !== (WS.sys.name + '\\' + username).toLowerCase()
      && c.callerAuthenticationId && caller.authenticationId
      && c.callerAuthenticationId.lowPart === caller.authenticationId.lowPart);
    if (conflict && !existing) {
      recordLogonType('smb-connect', shareName, false, caller,
        { code: 'CredentialConflict', targetName: username, logonType: 3, logonTypeName: 'Network' });
      if (WS.smbLab && WS.smbLab.onSmbConnect)
        WS.smbLab.onSmbConnect({ ok: false, code: 'CredentialConflict', share: shareName, username, caller });
      return { ok: false, code: 'CredentialConflict', sys: 1219,
        error: 'Multiple connections to a server or shared resource by the same user, using more than one user name, are not allowed. Disconnect all previous connections to the server or shared resource and try again.' };
    }
    if (existing) {
      recordLogonType('smb-connect', shareName, true, caller,
        { targetName: username, logonType: 3, logonTypeName: 'Network',
          smbSessionId: existing.sessionId, contextId: existing.contextId, reused: true });
      if (WS.smbLab && WS.smbLab.onSmbConnect)
        WS.smbLab.onSmbConnect({ ok: true, reused: true, share: shareName, username, caller, connection: existing });
      return { ok: true, connection: existing, reused: true,
        identity: smbServerIdentities.get(existing.id) || null };
    }
    const share = WS.smb && WS.smb.get(shareName);
    if (!share) return { ok: false, code: 'NetName', error: 'The network name cannot be found.' };
    const logon = await logonTypeLogon({ username, password: opts.password,
      typeName: 'Network', caller, packageName: 'NTLM', logonProcess: 'NtLmSsp',
      processName: 'C:\\Windows\\System32\\svchost.exe', ipAddress: '127.0.0.1',
      workstation: WS.sys.name, sessionId: 0, desktop: false,
      source: 'SMB loopback \\\\' + WS.sys.name + '\\' + share.name,
      related: { share: share.name } });
    if (!logon.ok) {
      recordLogonType('smb-connect', shareName, false, caller,
        { code: logon.code, targetName: username, logonType: 3, logonTypeName: 'Network' });
      if (WS.smbLab && WS.smbLab.onSmbConnect)
        WS.smbLab.onSmbConnect({ ok: false, code: logon.code, share: shareName, username, caller });
      return logon;
    }
    if (!shareAccessLevel(share, logon.identity)) {
      endLogonContext(logon.context);
      recordLogonType('smb-connect', shareName, false, logon.identity,
        { code: 'AccessDenied', targetName: username, logonType: 3, logonTypeName: 'Network' });
      if (WS.smbLab && WS.smbLab.onSmbConnect)
        WS.smbLab.onSmbConnect({ ok: false, code: 'AccessDenied', share: share.name, username, caller });
      return { ok: false, code: 'AccessDenied', error: 'Access is denied.' };
    }
    // Tree connect itself does not open a file; Lab 22's report read
    // is kept as its evidence probe when that fixture file exists.
    let report = null;
    const probe = share.path && WS.fs.exists
      && WS.fs.exists(share.path.replace(/\\$/, '') + '\\report.txt')
      ? share.path.replace(/\\$/, '') + '\\report.txt' : null;
    if (probe) {
      try {
        report = await WS.fs.withIdentity(logon.identity, () => WS.fs.readFile(probe));
      } catch (e) {
        endLogonContext(logon.context);
        recordLogonType('smb-connect', shareName, false, logon.identity,
          { code: 'AccessDenied', targetName: username, logonType: 3, logonTypeName: 'Network' });
        return { ok: false, code: 'AccessDenied', error: 'Access is denied.' };
      }
    }
    const connection = { id: 'smb-' + (++smbSeq), state: 'Connected',
      serverName: WS.sys.name, shareName: share.name,
      userName: WS.sys.name + '\\' + logon.identity.principalName,
      dialect: '3.1.1', sessionId: '0x' + (0x1000 + smbSeq).toString(16),
      clientComputerName: WS.sys.name, clientUserName: logon.identity.principalName,
      numOpens: 1, contextId: logon.context.id,
      targetLogonId: logon.context.targetLogonId,
      authenticationId: logon.identity.authenticationId,
      callerAuthenticationId: caller.authenticationId || null,
      reportRead: probe ? (typeof report === 'string' && report.length > 0)
        : !!shareAccessLevel(share, logon.identity),
      shareRight: shareAccessLevel(share, logon.identity),
      connected: new Date().toISOString() };
    smbConnections.push(connection);
    smbServerIdentities.set(connection.id, logon.identity);
    logon.context.related = { ...(logon.context.related || {}), smbSessionId: connection.sessionId };
    recordLogonType('smb-connect', shareName, true, logon.identity,
      { targetName: logon.identity.principalName, logonType: 3, logonTypeName: 'Network',
        smbSessionId: connection.sessionId, contextId: logon.context.id,
        reportRead: connection.reportRead });
    if (WS.smbLab && WS.smbLab.onSmbConnect)
      WS.smbLab.onSmbConnect({ ok: true, share: share.name, username, caller, connection });
    return { ok: true, connection, identity: logon.identity, context: logon.context };
  }
  function closeSmbShare(opts = {}) {
    const shareName = String(opts.share || 'Reports').toLowerCase();
    let closed = 0;
    for (const c of smbConnections) {
      if (c.state !== 'Connected' || c.shareName.toLowerCase() !== shareName) continue;
      c.state = 'Closed'; c.numOpens = 0; closed++;
      smbServerIdentities.delete(c.id);
      endLogonContext(logonContexts.find(x => x.id === c.contextId));
    }
    recordLogonType('smb-close', opts.share || 'Reports', closed > 0, opts.caller || WS.session,
      { closed });
    if (WS.smbLab && WS.smbLab.onSmbClose)
      WS.smbLab.onSmbClose({ share: opts.share || 'Reports', closed, caller: opts.caller || WS.session });
    return { ok: closed > 0, closed };
  }
  /** Server-side identity of the connected SMB session for a share
   *  (the Network-logon token captured at connect time; later group
   *  changes do not rewrite it), or null when not connected. */
  function smbSessionIdentity(shareName) {
    const c = smbConnections.find(x => x.state === 'Connected'
      && x.shareName.toLowerCase() === String(shareName || '').toLowerCase());
    return c ? { connection: c, identity: smbServerIdentities.get(c.id) || null } : null;
  }
  async function accessSmbFromIdentity(identity, unc) {
    const parts = WS.netuse && WS.netuse.uncParts ? WS.netuse.uncParts(unc) : null;
    if (!parts || !WS.netuse.isLocalServer(parts.server))
      return { ok: false, code: 'NetPath', error: 'The network path was not found.' };
    const outbound = identity && identity.outboundCredential;
    if (outbound) {
      const r = await connectSmbShare({ caller: identity, share: parts.share,
        username: outbound.username, password: outbound.password });
      if (!r.ok) return r;
      recordLogonType('netonly-share-access', parts.share, true, identity,
        { targetName: outbound.username, logonType: 3, logonTypeName: 'Network',
          smbSessionId: r.connection.sessionId });
      return r;
    }
    const existing = smbConnections.find(c => c.state === 'Connected'
      && c.shareName.toLowerCase() === parts.share.toLowerCase());
    return existing ? { ok: true, connection: existing, reused: true,
        identity: smbServerIdentities.get(existing.id) || null }
      : { ok: false, code: 'NotConnected', error: 'The network connection could not be found.' };
  }
  async function connectRdp(opts = {}) {
    const caller = opts.caller || WS.session;
    const username = String(opts.username || '').replace(/^.*\\/, '');
    const disconnected = rdpSessions.find(s => s.state === 'Disconnected'
      && s.userName.toLowerCase() === username.toLowerCase());
    if (disconnected) {
      // Reconnect authenticates again but reuses the logon session;
      // the event is Unlock (7) against the same TargetLogonId.
      let response;
      try {
        response = await WS.runtime.requestEngine({ engine: 'auth',
          operation: 'local.authenticate',
          arguments: { username, password: opts.password || '' } });
      } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
      if (!response.ok || response.result.principal.sid !== disconnected.userSid) {
        writeLogonEvent({ success: false, typeName: 'Unlock', targetName: username, caller,
          packageName: 'Negotiate', logonProcess: 'User32',
          processName: 'C:\\Windows\\System32\\winlogon.exe', ipAddress: '127.0.0.1',
          status: '0xC000006D', subStatus: '0xC000006A' });
        recordLogonType('rdp-reconnect', username, false, caller,
          { code: 'INVALID_CREDENTIALS', targetName: username, logonType: 7, logonTypeName: 'Unlock' });
        return { ok: false, code: 'INVALID_CREDENTIALS', error: 'The user name or password is incorrect.' };
      }
      disconnected.state = 'Active';
      const ctx = logonContexts.find(x => x.id === disconnected.contextId);
      if (ctx) ctx.state = 'Active';
      const ev = writeLogonEvent({ success: true, typeName: 'Unlock',
        targetName: disconnected.userName, targetSid: disconnected.userSid,
        authenticationId: disconnected.authenticationId, caller,
        packageName: 'Negotiate', logonProcess: 'User32',
        processName: 'C:\\Windows\\System32\\winlogon.exe', ipAddress: '127.0.0.1' });
      recordLogonType('rdp-reconnect', username, true, caller,
        { targetName: disconnected.userName, logonType: 7, logonTypeName: 'Unlock',
          sessionId: disconnected.sessionId, contextId: disconnected.contextId,
          eventRecord: ev ? ev.record : null });
      return { ok: true, session: disconnected, reconnected: true };
    }
    const logon = await logonTypeLogon({ username, password: opts.password,
      typeName: 'RemoteInteractive', caller, packageName: 'Negotiate',
      logonProcess: 'User32', processName: 'C:\\Windows\\System32\\winlogon.exe',
      ipAddress: '127.0.0.1', workstation: WS.sys.name, desktop: true,
      source: 'Remote Desktop loopback to ' + WS.sys.name,
      related: { computer: opts.computer || WS.sys.name } });
    if (!logon.ok) {
      recordLogonType('rdp-connect', username, false, caller,
        { code: logon.code, targetName: username, logonType: 10, logonTypeName: 'RemoteInteractive' });
      return logon;
    }
    const session = { id: 'rdp-' + logon.context.sessionId, state: 'Active',
      userName: logon.identity.principalName, userSid: logon.identity.principalSid,
      sessionName: 'rdp-tcp#' + logon.context.sessionId, sessionId: logon.context.sessionId,
      contextId: logon.context.id, authenticationId: logon.identity.authenticationId,
      targetLogonId: logon.context.targetLogonId,
      logonTime: new Date().toISOString() };
    rdpSessions.push(session);
    recordLogonType('rdp-connect', username, true, logon.identity,
      { targetName: session.userName, logonType: 10, logonTypeName: 'RemoteInteractive',
        sessionId: session.sessionId, contextId: session.contextId });
    return { ok: true, session, identity: logon.identity, context: logon.context };
  }
  function disconnectRdp(opts = {}) {
    const s = rdpSessions.find(x => x.state === 'Active'
      && (!opts.username || x.userName.toLowerCase() === String(opts.username).toLowerCase()));
    if (!s) return { ok: false, code: 'NotFound' };
    s.state = 'Disconnected';
    const ctx = logonContexts.find(x => x.id === s.contextId);
    if (ctx) ctx.state = 'Disconnected';
    recordLogonType('rdp-disconnect', s.userName, true, opts.caller || WS.session,
      { targetName: s.userName, sessionId: s.sessionId, contextId: s.contextId });
    return { ok: true, session: s };
  }
  function logoffRdp(opts = {}) {
    const s = rdpSessions.find(x => x.state !== 'LoggedOff'
      && (!opts.username || x.userName.toLowerCase() === String(opts.username).toLowerCase()));
    if (!s) return { ok: false, code: 'NotFound' };
    s.state = 'LoggedOff';
    endLogonContext(logonContexts.find(x => x.id === s.contextId));
    recordLogonType('rdp-logoff', s.userName, true, opts.caller || WS.session,
      { targetName: s.userName, sessionId: s.sessionId, contextId: s.contextId });
    return { ok: true, session: s };
  }
  function newCredentialsLogon(opts = {}) {
    const caller = opts.caller || WS.session;
    const outboundUser = String(opts.username || '').replace(/^.*\\/, '');
    const result = WS.context.accessTokens.newCredentials(caller?.uac?.currentToken);
    if (!result.ok) return result;
    // runas /netonly also uses explicit credentials: 4648 names the
    // outbound account even though the local token stays the caller's.
    writeExplicitCredentialEvent({ caller, targetName: outboundUser,
      processName: opts.explicitProcessName || 'C:\\Windows\\System32\\runas.exe',
      processId: opts.explicitProcessId });
    const identity = { ...caller, uac: result.uac, authenticationId: result.uac.currentToken.authenticationId,
      logonType: 9, logonTypeName: 'NewCredentials', outboundUserName: outboundUser,
      outboundCredential: { username: outboundUser, password: opts.password || '' } };
    const facts = tokenFacts(identity);
    const context = { id: 'logon-' + (++logonSeq), state: 'Active', machine: WS.sys.name,
      userName: identity.principalName, userSid: identity.principalSid,
      logonType: 9, logonTypeName: 'NewCredentials',
      authenticationId: identity.authenticationId, logonSid: facts.logonSid,
      targetLogonId: lsaLogonIdText(identity.authenticationId),
      authenticationPackage: 'Negotiate', logonProcess: 'seclogon',
      source: 'runas /netonly', desktop: true, sessionId: identity.sessionId || 1,
      tokenType: 'Primary', impersonationLevel: null, tokenSids: facts.tokenSids,
      denyOnlySids: facts.denyOnlySids, integrityLevel: facts.integrityLevel,
      isElevated: facts.isElevated, outboundUserName: outboundUser,
      related: { outboundUserName: outboundUser }, labId: WS.context && WS.context.labId || null,
      started: new Date().toISOString(), ended: null };
    const ev = writeLogonEvent({ success: true, typeName: 'NewCredentials',
      targetName: identity.principalName, targetSid: identity.principalSid,
      authenticationId: identity.authenticationId, caller,
      packageName: 'Negotiate', logonProcess: 'seclogon',
      processName: 'C:\\Windows\\System32\\svchost.exe',
      outboundUserName: outboundUser, elevated: facts.isElevated });
    context.eventRecord = ev ? ev.record : null;
    logonContexts.push(context);
    logonTokens.set(context, identity.uac.currentToken);
    if (isLogonSessionLab()) recordLogonSession('netonly', outboundUser, true, identity,
      { targetName: identity.principalName, outboundUserName: outboundUser,
        logonType: 9, logonTypeName: 'NewCredentials', contextId: context.id,
        eventRecord: context.eventRecord });
    recordLogonType('netonly', outboundUser, true, identity,
      { targetName: identity.principalName, outboundUserName: outboundUser,
        logonType: 9, logonTypeName: 'NewCredentials', contextId: context.id,
        eventRecord: context.eventRecord });
    return { ok: true, identity, context, facts };
  }
  async function batchLogon(task) {
    const ref = task && task.principal && task.principal.credentialRef;
    const cred = ref ? credentialVault.get(ref) : null;
    if (!cred) return { ok: false, code: 'CredentialNotFound',
      error: 'The stored task credential is unavailable.' };
    const logon = await logonTypeLogon({ username: cred.username, password: cred.password,
      typeName: 'Batch', caller: WS.session, packageName: 'MSV1_0',
      logonProcess: 'Advapi', processName: 'C:\\Windows\\System32\\svchost.exe',
      sessionId: 0, desktop: false, source: 'Scheduled task ' + (task.path || '') + task.name,
      related: { task: (task.path || '') + task.name } });
    recordLogonType('batch-logon', task.name, logon.ok,
      logon.ok ? logon.identity : WS.session,
      { code: logon.ok ? null : logon.code, targetName: cred.username,
        logonType: 4, logonTypeName: 'Batch',
        contextId: logon.ok ? logon.context.id : null });
    return logon;
  }
  async function serviceLogonStart(service) {
    const cred = credentialVault.get('service:' + service.name);
    if (!cred) return { ok: true, skipped: true };
    const logon = await logonTypeLogon({ username: cred.username, password: cred.password,
      typeName: 'Service', caller: WS.session, packageName: 'MSV1_0',
      logonProcess: 'Advapi', processName: 'C:\\Windows\\System32\\services.exe',
      sessionId: 0, desktop: false, source: 'Service ' + service.name,
      related: { service: service.name } });
    recordLogonType('service-logon', service.name, logon.ok,
      logon.ok ? logon.identity : WS.session,
      { code: logon.ok ? null : logon.code, targetName: cred.username,
        logonType: 5, logonTypeName: 'Service',
        contextId: logon.ok ? logon.context.id : null });
    if (!logon.ok) return { ok: false, code: 1069,
      error: 'The service did not start due to a logon failure.' };
    service._logonContextId = logon.context.id;
    return { ok: true, context: logon.context, identity: logon.identity };
  }
  function serviceLogonStop(service) {
    if (!credentialVault.has('service:' + service.name)) return { ok: true, skipped: true };
    const ctx = logonContexts.find(x => x.state === 'Active'
      && x.related && x.related.service === service.name);
    if (ctx) endLogonContext(ctx);
    recordLogonType('service-stop', service.name, true, WS.session,
      { contextId: ctx ? ctx.id : null });
    return { ok: true };
  }
  function logonTypesState() {
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => e.id === 4624 || e.id === 4625)
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    let rightsInf = null, batchLog = null, report = null;
    // Evidence files may carry admin-only DACLs (secedit ran elevated);
    // the checker snapshot reads them as SYSTEM, like the fixture seed.
    const system = systemIdentity();
    const readEvidence = path => {
      let value = null;
      try { WS.fs.withIdentity(system, () => { value = WS.fs.readFile(path); }); }
      catch (e) { value = null; }
      return value;
    };
    rightsInf = readEvidence('C:\\WinLab\\rights.inf');
    batchLog = readEvidence('C:\\WinLab-Logon\\batch.log');
    report = readEvidence('C:\\WinLab-Logon\\Reports\\report.txt');
    let task = null, service = null;
    try {
      const t = WS.tasks && WS.tasks.get ? WS.tasks.get('\\WinLab\\', 'BatchReport') : null;
      if (t) task = { name: t.name, path: t.path, principal: t.principal,
        state: t.state, lastTaskResult: t.runtime && t.runtime.lastTaskResult,
        instances: (t.runtime && t.runtime.instances || []).map(i => ({
          state: i.state, result: i.result, principalName: i.principalName })) };
    } catch (e) {}
    try {
      const s = WS.svc && WS.svc.get ? WS.svc.get('WinLabReport') : null;
      if (s) service = { name: s.name, status: s.status, startType: s.startType, logon: s.logon };
    } catch (e) {}
    const share = WS.smb && WS.smb.get ? WS.smb.get('Reports') : null;
    return {
      audit: logonTypeAudit.slice(-800),
      rows: LOGON_TYPE_ROWS.map(r => ({ type: r[0], name: r[1], source: r[2],
        desktop: r[3], credentialBoundary: r[4],
        observed: logonContexts.some(c => c.logonType === r[0]) })),
      contexts: logonContexts.map(c => ({ ...c })),
      smbConnections: smbConnections.map(c => ({ ...c })),
      rdpSessions: rdpSessions.map(s => ({ ...s })),
      desktop: { ...tokenFacts(WS.session),
        logonType: WS.session && WS.session.logonType || 2,
        logonTypeName: WS.session && WS.session.logonTypeName || 'Interactive' },
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      groups: WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [],
      userRights: effectiveUserRights(),
      events, rightsInf, rightsInfPresent: rightsInf != null,
      batchLog, reportPresent: report != null,
      share: share ? { name: share.name, path: share.path, access: share.access } : null,
      task, service
    };
  }
  function publishLogonTypesLab() {
    try {
      if (!isLogonTypesLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.logonTypes', logonTypesState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLogonTypesLab);

  /* ---------------- Lab 23 (windows-logon-session) ----------------
   * Logon-session registry on top of the Lab 22 contexts: the desktop
   * logon plus every runas / netonly context this lab creates. A
   * context stays Active while a live process token references its
   * AuthenticationId; releasing the last reference ends it and writes
   * 4634 (4647 only for a user-initiated logoff, which has no
   * LogonType field). LogonScope.txt is bound to the original alice
   * Interactive logon SID, so a second alice logon is denied by the
   * real DACL while UserScope.txt (alice user SID) opens for both.
   * If every process of the original logon has exited before the
   * scope task, the next alice Interactive logon rebinds the scope
   * (old logon-SID ACE removed): closing the original windows early
   * is recoverable by logging on again and redoing the child /
   * independent windows, never a dead end that needs a lab reset. */
  const logonSessionAudit = [];
  let originalAliceAuth = null;
  const isLogonSessionLab = () => !!(WS.context && WS.context.labId === 'windows-logon-session');
  const authKey = id => id ? (id.highPart >>> 0) + ':' + (id.lowPart >>> 0) : '';
  function bindOriginalAliceLogon(identity) {
    if (!identity.authenticationId) return;
    if (originalAliceAuth) {
      // Rebind only once no live process references the bound logon;
      // while it lives, later alice logons stay "independent".
      const refs = (WS.proc && WS.proc.list ? WS.proc.list() : [])
        .filter(p => p.token
          && authKey(p.token.authenticationId) === authKey(originalAliceAuth));
      const bound = logonContexts.find(c => c.labId === 'windows-logon-session'
        && authKey(c.authenticationId) === authKey(originalAliceAuth));
      if (refs.length) return;
      if (bound && bound.state !== 'Ended') endLogonSessionContext(bound, false);
    }
    const previous = originalAliceAuth;
    originalAliceAuth = { ...identity.authenticationId };
    WS.labFixtures.bindLogonScope(originalAliceAuth, previous);
  }
  function writeLogoffEvents(context, userInitiated) {
    if (!WS.evt || !WS.evt.audit) return [];
    const out = [];
    const base = { TargetUserSid: context.userSid, TargetUserName: context.userName,
      TargetDomainName: WS.sys.name, TargetLogonId: context.targetLogonId };
    const subject = { sid: base.TargetUserSid, name: base.TargetUserName,
      domain: base.TargetDomainName, logonId: base.TargetLogonId };
    if (userInitiated) {
      const ev = WS.evt.audit(4647, 'Logoff', 'User initiated logoff.',
        [['Account', [['Security ID', base.TargetUserSid], ['Account Name', base.TargetUserName],
          ['Account Domain', base.TargetDomainName], ['Logon ID', base.TargetLogonId]]]],
        'success', { ...base }, { subject });
      if (ev) out.push(ev.record);
    }
    const data = { ...base, LogonType: String(context.logonType) };
    const ev = WS.evt.audit(4634, 'Logoff', 'An account was logged off.',
      [['Account', [['Security ID', base.TargetUserSid], ['Account Name', base.TargetUserName],
        ['Account Domain', base.TargetDomainName], ['Logon ID', base.TargetLogonId]]],
       ['Logon Information', [['Logon Type', context.logonType + ' (' + context.logonTypeName + ')']]]],
      'success', data, { subject });
    if (ev) out.push(ev.record);
    return out;
  }
  function endLogonSessionContext(context, userInitiated) {
    if (!context || context.state === 'Ended') return [];
    context.state = 'Ended';
    context.ended = new Date().toISOString();
    context.userInitiatedLogoff = !!userInitiated;
    const records = writeLogoffEvents(context, userInitiated);
    context.logoffEventRecords = records;
    return records;
  }
  /** Desktop sign-out: 4647 + 4634 for the console session (type 2). */
  function writeDesktopLogoffEvent(identity, userInitiated = true) {
    if (!identity || !identity.principalSid) return [];
    const facts = tokenFacts(identity);
    return writeLogoffEvents({
      userSid: identity.principalSid,
      userName: facts.principalName || identity.principalName || identity.user,
      targetLogonId: lsaLogonIdText(facts.authenticationId || identity.authenticationId),
      logonType: 2, logonTypeName: 'Interactive'
    }, userInitiated);
  }
  function logoffCurrentSession(identity) {
    const auth = identity && identity.authenticationId;
    const context = logonContexts.find(c => c.labId === 'windows-logon-session'
      && c.state !== 'Ended' && authKey(c.authenticationId) === authKey(auth));
    if (!context) return { ok: false, code: 'NoLogonContext' };
    const records = endLogonSessionContext(context, true);
    recordLogonSession('logoff', context.userName, true, identity,
      { targetName: context.userName, contextId: context.id, eventRecords: records });
    return { ok: true, context, eventRecords: records };
  }
  function refreshLogonSessionLifecycle(processes) {
    for (const c of logonContexts) {
      if (c.labId !== 'windows-logon-session' || c.state === 'Ended') continue;
      const refs = processes.filter(p => p.token
        && authKey(p.token.authenticationId) === authKey(c.authenticationId));
      c.processRefs = refs.map(p => p.pid);
      if (refs.length) c.seenProcessRefs = true;
      else if (c.seenProcessRefs) endLogonSessionContext(c, false);
    }
  }
  function logonSessionState() {
    const processes = (WS.proc && WS.proc.list ? WS.proc.list() : []).map(p => ({
      pid: p.pid, ppid: p.ppid, image: p.image, title: p.title || null,
      cmdLine: p.cmdLine || null, user: p.user, session: p.session,
      started: p.started ? new Date(p.started).toISOString() : null,
      token: p.token ? { principalName: p.token.principalName, principalSid: p.token.principalSid,
        tokenId: p.token.tokenId, tokenIdLuid: p.token.tokenIdLuid || null,
        modifiedId: p.token.modifiedId || null,
        authenticationId: p.token.authenticationId, logonSid: p.token.logonSid,
        tokenType: p.token.tokenType === 'Impersonation' ? 'Impersonation' : 'Primary',
        impersonationLevel: p.token.impersonationLevel || null,
        groupCount: (p.token.tokenSids || []).length,
        privilegeCount: (p.token.privileges || []).length,
        tokenSids: p.token.tokenSids, denyOnlySids: p.token.denyOnlySids,
        integrityLevel: p.token.integrityLevel, isElevated: p.token.isElevated,
        logonType: p.token.logonType, logonTypeName: p.token.logonTypeName,
        sessionId: p.token.sessionId } : null
    }));
    refreshLogonSessionLifecycle(processes);
    const desktopFacts = tokenFacts(WS.session);
    const desktop = { id: 'desktop', state: 'Active', machine: WS.sys.name,
      userName: desktopFacts.principalName, userSid: desktopFacts.principalSid,
      logonType: 2, logonTypeName: 'Interactive',
      authenticationId: desktopFacts.authenticationId, logonSid: desktopFacts.logonSid,
      targetLogonId: lsaLogonIdText(desktopFacts.authenticationId),
      authenticationPackage: 'Negotiate', source: 'console desktop', desktop: true,
      sessionId: 1, tokenType: 'Primary', started: null, ended: null,
      processRefs: processes.filter(p => p.token
        && authKey(p.token.authenticationId) === authKey(desktopFacts.authenticationId)).map(p => p.pid) };
    const contexts = [desktop,
      ...logonContexts.filter(c => c.labId === 'windows-logon-session').map(c => ({ ...c }))];
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => [4624, 4625, 4634, 4647].includes(e.id))
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    const system = systemIdentity();
    const secOf = path => {
      try {
        return WS.fs.withIdentitySync
          ? WS.fs.withIdentitySync(system, () => WS.fs.getSecurity(path, null, { quiet: true }))
          : WS.fs.getSecurity(path, null, { quiet: true });
      } catch (e) { return null; }
    };
    return {
      audit: logonSessionAudit.slice(-800), contexts, processes, events,
      desktop: desktopFacts, originalAliceAuth,
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      auditPolicy: WS.evt && WS.evt.auditSubcategoryMode ? {
        logon: WS.evt.auditSubcategoryMode('Logon'),
        logoff: WS.evt.auditSubcategoryMode('Logoff') } : null,
      userScope: secOf('C:\\WinLab-Session\\UserScope.txt'),
      logonScope: secOf('C:\\WinLab-Session\\LogonScope.txt'),
      sessionDirPresent: !!(WS.fs && WS.fs.exists && WS.fs.exists('C:\\WinLab-Session'))
    };
  }
  function publishLogonSessionLab() {
    try {
      if (!isLogonSessionLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.logonSession', logonSessionState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLogonSessionLab);
  function recordLogonSession(action, detail, ok, identity, extra = {}) {
    if (!isLogonSessionLab()) return;
    logonSessionAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (logonSessionAudit.length > 800) logonSessionAudit.splice(0, logonSessionAudit.length - 800);
    publishLogonSessionLab();
  }
  /** Win32_LogonSession rows: current (not ended) logon sessions. */
  function cimLogonSessions() {
    const st = logonSessionState();
    return st.contexts.filter(c => c.state !== 'Ended').map(c => ({
      LogonId: c.authenticationId
        ? ((BigInt(c.authenticationId.highPart >>> 0) << 32n)
          | BigInt(c.authenticationId.lowPart >>> 0)).toString() : '0',
      LogonType: c.logonType, StartTime: c.started ? new Date(c.started) : null,
      AuthenticationPackage: c.authenticationPackage || 'Negotiate',
      Name: c.userName, UserName: c.userName, UserSid: c.userSid,
      LogonSid: c.logonSid, TargetLogonId: c.targetLogonId, SessionId: c.sessionId,
      State: c.state, Caption: c.userName, Description: c.logonTypeName + ' logon session'
    }));
  }


  /* ---------------- Lab 24 (windows-impersonation) ----------------
   * WinLabDocService process primary token (DocService, Service logon)
   * plus two worker threads with nullable impersonation tokens.
   * Requests only read the fixed report through the real DACL/SACL
   * engine; a username without an authenticated client context never
   * yields a token. Identification cannot impersonate; Delegation
   * does not configure remote delegation. */
  const impersonationAudit = [];
  const impersonationRequests = [];
  const impersonationThreads = [
    { id: 'A', tid: 2401, token: null },
    { id: 'B', tid: 2402, token: null }
  ];
  let impersonationLevels = [];
  let impersonationDuplicate = null;
  let impersonationPrivileges = null;
  let impersonationInvestigate = null;
  let impersonationClosed = false;
  let impersonationSeq = 0;
  let impersonationOpenHandles = 0;
  // No delegation is configured for DocService in this lab: a
  // Delegation-level token alone grants no remote access.
  const impersonationDelegation = { configuredPrincipals: [] };
  const impersonationIdentities = {};
  const isImpersonationLab = () => !!(WS.context && WS.context.labId === 'windows-impersonation');
  const IMP_REPORT = 'C:\\WinLab-Impersonation\\report.txt';
  const IMP_EXE = 'C:\\WinLab-Impersonation\\WinLabDocService.exe';
  function impersonationIdentity(name) {
    const key = String(name).toLowerCase();
    if (impersonationIdentities[key]) return impersonationIdentities[key];
    const id = samLogonIdentity(key === 'docservice' ? 'docservice' : key);
    if (!id) return null;
    id.auditProcessName = IMP_EXE;
    impersonationIdentities[key] = id;
    return id;
  }
  function impersonationTokenFor(client, level) {
    const id = impersonationIdentity(client);
    if (!id) return null;
    const result = WS.context.accessTokens.duplicate(id.uac.currentToken, {
      tokenType: 'TokenImpersonation', impersonationLevel: 'Security' + level
    });
    return result.ok ? result.token : null;
  }
  async function runImpersonationRequest(opts = {}) {
    impersonationClosed = false;
    const client = String(opts.client || 'alice').toLowerCase();
    const mode = opts.mode === 'service' ? 'service' : 'client';
    const level = opts.level || 'Impersonation';
    const authenticated = opts.authenticated !== false;
    const doc = impersonationIdentity('docservice');
    const thread = impersonationThreads.find(t => t.id === (opts.thread || 'A'))
      || impersonationThreads[0];
    const req = { id: ++impersonationSeq, client, mode, level, authenticated,
      ok: false, effectiveName: null, effectiveSid: null,
      authenticationId: null, eventRecords: [],
      processName: doc ? doc.principalName : null,
      processSid: doc && doc.principalSid,
      thread: thread.id, reverted: false, handleClosed: false, code: null,
      stages: [{ stage: 'waiting', processSid: doc && doc.principalSid,
        effectiveSid: doc && doc.principalSid }] };
    impersonationRequests.push(req);
    const eventsBefore = WS.evt && WS.evt.list
      ? WS.evt.list('Security').reduce((m, e) => Math.max(m, e.record || 0), 0) : 0;
    const finishEvents = () => {
      req.eventRecords = WS.evt && WS.evt.list
        ? WS.evt.list('Security')
          .filter(e => (e.record || 0) > eventsBefore && [4656, 4663].includes(e.id))
          .map(e => e.record) : [];
    };
    if (!authenticated) {
      req.code = 'UnauthenticatedClient'; req.reverted = true; req.handleClosed = true;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
      recordImpersonation('request', client + ':' + mode, false, WS.session, { requestId: req.id, code: req.code });
      return { ok: false, lines: [`Request #${req.id} client=${client} DENIED code=UnauthenticatedClient (username alone is not authentication)`] };
    }
    if (mode === 'client' && level === 'Anonymous') {
      // An Anonymous-level token carries no client identity the
      // service may read: identification itself fails, before any
      // impersonation or file access is attempted.
      req.code = 'AnonymousIdentityUnavailable';
      req.reverted = true; req.handleClosed = true;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
      recordImpersonation('request', client + ':' + mode + ':' + level, false, WS.session,
        { requestId: req.id, code: req.code });
      return { ok: false, lines: [`Request #${req.id} client=${client} level=Anonymous DENIED code=AnonymousIdentityUnavailable (client identity unavailable)`] };
    }
    if (mode === 'client' && IMPERSONATION_LEVELS[level] < IMPERSONATION_LEVELS.Impersonation) {
      req.code = 'BadImpersonationLevel'; req.reverted = true; req.handleClosed = true;
      req.effectiveName = client;
      const cid = impersonationIdentity(client);
      req.effectiveSid = cid && cid.principalSid;
      req.authenticationId = cid ? cid.authenticationId : null;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
      recordImpersonation('request', client + ':' + mode + ':' + level, false, WS.session,
        { requestId: req.id, code: req.code });
      return { ok: false, lines: [`Request #${req.id} client=${client} level=${level} DENIED code=BadImpersonationLevel`] };
    }
    const effective = mode === 'service' ? doc : impersonationIdentity(client);
    req.effectiveName = effective.principalName;
    req.effectiveSid = effective.principalSid;
    req.authenticationId = effective.authenticationId || null;
    let handle = null;
    try {
      if (mode === 'client') {
        thread.token = impersonationTokenFor(client, level);
        req.stages.push({ stage: 'impersonating', processSid: req.processSid,
          effectiveSid: effective.principalSid });
      }
      // The worker thread's access check runs under its impersonation
      // token; the process primary token stays the service's.
      const accessIdentity = mode === 'client' && thread.token
        ? impersonatingIdentity(effective, thread.token) : effective;
      handle = await WS.fs.withIdentity(accessIdentity, () =>
        WS.fs.openHandle(IMP_REPORT, null, { access: 'read', share: 'Read' }));
      impersonationOpenHandles++;
      const byte = await WS.fs.withIdentity(accessIdentity, () => WS.fs.readHandleByte(handle, 0));
      req.ok = byte >= 0;
    } catch (e) {
      req.ok = false; req.code = (e && e.code) || 'AccessDenied';
    } finally {
      if (handle) { WS.fs.closeHandle(handle); impersonationOpenHandles--; }
      finishEvents();
      req.handleClosed = true;
      if (mode === 'client' && thread.token) {
        WS.context.accessTokens.close(thread.token);
        thread.token = null;
      }
      req.reverted = true;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
    }
    recordImpersonation('request', client + ':' + mode, req.ok, effective,
      { requestId: req.id, effectiveName: req.effectiveName });
    publishImpersonationLab();
    return { ok: req.ok, lines: [
      `Request #${req.id} client=${client} mode=${mode} effective=${req.effectiveName} SID=${req.effectiveSid} result=${req.ok ? 'ALLOWED' : 'DENIED'} process=DocService reverted=true handleClosed=true`] };
  }
  async function runImpersonationLevels() {
    impersonationLevels = [];
    for (const level of ['Anonymous', 'Identification', 'Impersonation', 'Delegation']) {
      const before = impersonationSeq;
      const r = await runImpersonationRequest({ client: 'alice', mode: 'client', level });
      const req = impersonationRequests.find(x => x.id > before);
      // Remote use needs configured delegation for this principal;
      // the token level alone never grants it.
      const remoteOk = level === 'Delegation'
        && impersonationDelegation.configuredPrincipals.includes('alice');
      impersonationLevels.push({ level,
        identifyOk: !!(req && req.effectiveSid),
        identifyName: req && req.effectiveSid ? req.effectiveName : null,
        localReadOk: r.ok, remoteOk, requestId: req ? req.id : null,
        remoteCode: remoteOk ? null
          : level === 'Delegation' ? 'DelegationNotConfigured' : 'LocalOnly',
        code: req ? req.code : null });
    }
    // Raising a copy above the source level is attempted for real
    // against the token engine and audited with its actual result.
    const identification = impersonationTokenFor('alice', 'Identification');
    const raise = WS.context.accessTokens.duplicate(identification,
      { tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityImpersonation' });
    if (identification) WS.context.accessTokens.close(identification);
    recordImpersonation('level-raise', 'Identification->Impersonation', raise.ok, WS.session,
      { code: raise.ok ? null : 'BadImpersonationLevel' });
    publishImpersonationLab();
    return { ok: true, lines: impersonationLevels.map(l =>
      `${l.level}: identify=${l.identifyOk ? l.identifyName : 'no'} localRead=${l.localReadOk} remote=${l.remoteOk}${l.code ? ' code=' + l.code : ''}`) };
  }
  function runImpersonationPrivileges() {
    const doc = impersonationIdentity('docservice');
    const state = name => {
      const p = doc.uac.currentToken.privileges.find(x => x.name === name);
      return p ? (p.enabled ? 'Enabled' : 'Disabled') : 'Absent';
    };
    impersonationPrivileges = {
      service: { SeImpersonatePrivilege: state('SeImpersonatePrivilege'),
        SeAssignPrimaryTokenPrivilege: state('SeAssignPrimaryTokenPrivilege'),
        SeIncreaseQuotaPrivilege: state('SeIncreaseQuotaPrivilege') },
      assignment: effectiveUserRights()
    };
    recordImpersonation('privileges', 'DocService', true, doc);
    publishImpersonationLab();
    return { ok: true, lines: [
      'DocService SeImpersonatePrivilege=' + impersonationPrivileges.service.SeImpersonatePrivilege,
      'DocService SeAssignPrimaryTokenPrivilege=' + impersonationPrivileges.service.SeAssignPrimaryTokenPrivilege,
      'DocService SeIncreaseQuotaPrivilege=' + impersonationPrivileges.service.SeIncreaseQuotaPrivilege,
      'SeImpersonatePrivilege assignment=' + (impersonationPrivileges.assignment.SeImpersonatePrivilege || []).join(',')] };
  }
  function runImpersonationDuplicate() {
    const source = impersonationTokenFor('alice', 'Impersonation');
    const access = WS.context.accessTokens;
    const kind = { tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityImpersonation' };
    const copy = access.duplicate(source, kind).token;
    const queryOnly = access.duplicate(source, kind, true).token;
    const identification = impersonationTokenFor('alice', 'Identification');
    // Ordinary CreateProcess from the impersonating thread: spawn a
    // real child of the service process (no explicit token, so it
    // inherits the process primary token, not the thread token),
    // read its recorded user/token, then exit it.
    const thread = impersonationThreads[0];
    thread.token = impersonationTokenFor('alice', 'Impersonation');
    let child = null;
    try {
      const svcPid = WS.proc && WS.proc.pidOfService
        ? WS.proc.pidOfService('WinLabDocService') : 0;
      if (WS.proc && WS.proc.spawn && svcPid)
        child = WS.proc.spawn({ image: 'cmd.exe', parentPid: svcPid,
          title: 'WinLabDocServiceChild', cmdLine: 'cmd.exe /d /c whoami' });
    } catch (e) { child = null; }
    const childToken = child && child.token ? child.token : null;
    impersonationDuplicate = { source, copy, queryOnlyDuplicateOk: access.duplicate(queryOnly, kind).ok,
      raiseLevelOk: access.duplicate(identification, kind).ok,
      childProcessUser: child ? String(child.user).split('\\').pop() : null,
      childPid: child ? child.pid : null,
      childPrincipalSid: childToken ? childToken.principalSid : null,
      childTokenType: childToken ? childToken.tokenType : null };
    if (child && WS.proc.exitSpawn) WS.proc.exitSpawn(child.pid);
    if (thread.token) { access.close(thread.token); thread.token = null; }
    access.close(queryOnly);
    access.close(identification);
    recordImpersonation('duplicate', 'alice', true, impersonationIdentity('alice'));
    publishImpersonationLab();
    return { ok: true, lines: [
      `Source SID=${source.principalSid} AuthenticationId=${source.authenticationId.lowPart} TokenId=${source.tokenIdLuid.lowPart} Type=Impersonation Level=Impersonation`,
      `Copy   SID=${copy.principalSid} AuthenticationId=${copy.authenticationId.lowPart} TokenId=${copy.tokenIdLuid.lowPart} Type=Impersonation Level=Impersonation`,
      'TOKEN_QUERY-only handle duplicate: DENIED (TOKEN_DUPLICATE required)',
      'Raise Identification copy to Impersonation: DENIED',
      'Ordinary CreateProcess from impersonating thread: child PID='
        + impersonationDuplicate.childPid + ' user='
        + impersonationDuplicate.childProcessUser
        + ' (process primary token, not the thread token)'] };
  }
  async function runImpersonationInvestigate() {
    const aSeq = impersonationSeq;
    const a = await runImpersonationRequest({ client: 'alice', mode: 'client' });
    const aReq = impersonationRequests.find(x => x.id > aSeq);
    const bSeq = impersonationSeq;
    const b = await runImpersonationRequest({ client: 'bob', mode: 'client' });
    const bReq = impersonationRequests.find(x => x.id > bSeq);
    const thread = impersonationThreads[0];
    // Trace C: a previous request left alice's token on the worker
    // thread; bob's request arrives on the same thread. The service
    // guard compares the residual token with the authenticated
    // client before any file access: on mismatch it refuses the
    // request (recorded as a real request), cleans the thread, and
    // never opens the report. If the residual token matched bob,
    // the guard would pass and the read would be attempted.
    thread.token = impersonationTokenFor('alice', 'Impersonation');
    const residual = thread.token;
    const bobId = impersonationIdentity('bob');
    const doc = impersonationIdentity('docservice');
    const cReq = { id: ++impersonationSeq, client: 'bob', mode: 'client',
      level: 'Impersonation', authenticated: true, ok: false,
      effectiveName: residual ? residual.principalName : null,
      effectiveSid: residual ? residual.principalSid : null,
      authenticationId: residual ? residual.authenticationId : null,
      eventRecords: [], processName: doc ? doc.principalName : null,
      processSid: doc && doc.principalSid, thread: thread.id,
      reverted: false, handleClosed: false, code: null,
      stages: [{ stage: 'waiting', processSid: doc && doc.principalSid,
        effectiveSid: residual ? residual.principalSid : null }] };
    impersonationRequests.push(cReq);
    let readAttempted = false;
    if (residual && bobId && residual.principalSid !== bobId.principalSid) {
      cReq.code = 'ResidualImpersonationBlocked';
    } else {
      readAttempted = true;
      try {
        const handle = await WS.fs.withIdentity(bobId, () =>
          WS.fs.openHandle(IMP_REPORT, null, { access: 'read', share: 'Read' }));
        impersonationOpenHandles++;
        cReq.ok = WS.fs.readHandleByte(handle, 0) >= 0;
        WS.fs.closeHandle(handle); impersonationOpenHandles--;
      } catch (e) { cReq.code = (e && e.code) || 'AccessDenied'; }
    }
    if (thread.token) { WS.context.accessTokens.close(thread.token); thread.token = null; }
    cReq.reverted = true; cReq.handleClosed = true;
    cReq.stages.push({ stage: 'reverted', processSid: cReq.processSid,
      effectiveSid: cReq.processSid });
    recordImpersonation('request', 'bob:client', cReq.ok, WS.session,
      { requestId: cReq.id, code: cReq.code });
    const blocked = cReq.code === 'ResidualImpersonationBlocked';
    const alice = impersonationIdentity('alice');
    thread.token = impersonationTokenFor('alice', 'Impersonation');
    let handle = null, after = false, closed = false;
    try {
      handle = await WS.fs.withIdentity(alice, () =>
        WS.fs.openHandle(IMP_REPORT, null, { access: 'read', share: 'Read' }));
      impersonationOpenHandles++;
      thread.token = null; // RevertToSelf does not close the handle
      after = WS.fs.readHandleByte(handle, 0) >= 0;
    } catch (e) { after = false; }
    finally {
      thread.token = null;
      if (handle) { closed = WS.fs.closeHandle(handle); impersonationOpenHandles--; }
    }
    impersonationInvestigate = {
      a: { ok: a.ok, reverted: !!(aReq && aReq.reverted), requestId: aReq ? aReq.id : null },
      b: { ok: b.ok, reverted: !!(bReq && bReq.reverted), requestId: bReq ? bReq.id : null },
      c: { blocked, readAttempted, cleaned: thread.token === null,
        requestId: cReq.id, code: cReq.code },
      handleAfterRevertRead: after, handleClosed: closed
    };
    recordImpersonation('investigate', 'A/B/C', blocked && after, WS.session);
    publishImpersonationLab();
    return { ok: blocked && after, lines: [
      'A alice impersonated read=ALLOWED reverted=true',
      'B bob impersonated read=DENIED reverted=true',
      'C bob request found residual alice thread token: BLOCKED before read, cleaned=true',
      'Handle opened as alice, after RevertToSelf read=' + after + ', then closed=' + closed] };
  }
  function closeImpersonationRequests() {
    for (const t of impersonationThreads) {
      if (t.token) WS.context.accessTokens.close(t.token);
      t.token = null;
    }
    impersonationClosed = impersonationOpenHandles === 0;
    recordImpersonation('close-requests', 'all', impersonationClosed, WS.session,
      { openHandles: impersonationOpenHandles });
    publishImpersonationLab();
    return { ok: impersonationClosed, lines: ['Requests closed; thread tokens=(none); open handles='
      + impersonationOpenHandles] };
  }
  function impersonationState() {
    const doc = impersonationIdentity('docservice');
    const svc = WS.svc && WS.svc.get ? WS.svc.get('WinLabDocService') : null;
    const pid = svc && WS.proc && WS.proc.pidOfService ? WS.proc.pidOfService('WinLabDocService') : 0;
    const auditReader = systemIdentity();
    let report = null;
    try {
      report = WS.fs.withIdentitySync(auditReader,
        () => WS.fs.getSecurity(IMP_REPORT, null, { audit: true, quiet: true }));
    } catch (e) { report = null; }
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => [4656, 4663].includes(e.id))
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    return {
      audit: impersonationAudit.slice(-400),
      requests: impersonationRequests.slice(-100),
      users: WS.sam.users().map(u => ({ name: u.name, sid: u.sid, enabled: !!u.enabled })),
      report, reportPresent: !!(WS.fs && WS.fs.exists && WS.fs.exists(IMP_REPORT)),
      service: svc ? { name: svc.name, status: svc.status, startName: svc.logon,
        processId: pid, processUser: doc ? doc.principalName : null,
        primaryToken: doc ? { principalName: doc.principalName, principalSid: doc.principalSid,
          tokenType: 'Primary', authenticationId: doc.authenticationId,
          tokenIdLuid: doc.uac.currentToken.tokenIdLuid,
          tokenSids: doc.uac.currentToken.tokenSids,
          privileges: doc.uac.currentToken.privileges.map(p => ({ name: p.name, enabled: !!p.enabled })) } : null } : null,
      threads: impersonationThreads.map(t => ({ id: t.id, tid: t.tid, token: t.token,
        effectiveName: t.token ? t.token.principalName : (doc ? doc.principalName : null) })),
      levels: impersonationLevels, duplicate: impersonationDuplicate,
      privileges: impersonationPrivileges, investigate: impersonationInvestigate,
      events, auditPolicy: WS.evt && WS.evt.auditSubcategoryMode
        ? WS.evt.auditSubcategoryMode('File System') : null,
      openHandles: impersonationOpenHandles, requestsClosed: impersonationClosed
    };
  }
  function publishImpersonationLab() {
    try {
      if (!isImpersonationLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.impersonation', impersonationState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishImpersonationLab);
  function recordImpersonation(action, detail, ok, identity, extra = {}) {
    if (!isImpersonationLab()) return;
    impersonationAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (impersonationAudit.length > 600) impersonationAudit.splice(0, impersonationAudit.length - 600);
    publishImpersonationLab();
  }

  WS.sec = {
    LOGON_TYPES, policy, checkPassword, cacheDomainLogon, verifyCachedDomainLogon,
    accessToken, createUacTokenPair, requestElevation, uacPolicy, elevationAudit, systemIdentity,
    srmAccessCheck, srmAccessCheckToken, srmAccessCheckSubject,
    srmGenericMappings, srmMapGenericMask, privilegeState, usePrivilege,
    adjustTokenPrivilege, adjustTokenPrivileges, effectiveUserRights,
    recordPrivilegeQuery, publishPrivilegeLab, runAdjustDemo, runTraverseDemo,
    runBackupDemo, servicePrivilegeContexts, samLogonIdentity,
    recordLsa, publishLsaLab, lsaState, lsaLogon, lsaLaunch, recordLsaLogonEvent, recordTokenQuery, publishTokenLab, runImpersonationDemo, adjustOwnPrivilege, tokenFacts,
    initializeFixtures() {
      WS.labFixtures.initialize({ credentialVault,
        DEFAULT_LOGON_RIGHT_ASSIGNMENTS: WS.context.accessTokens.defaultUserRights(), IMP_REPORT, IMP_EXE });
    },
    recordLogonType, logonTypesState, publishLogonTypesLab, logonTypeLogon,
    connectSmbShare, closeSmbShare, accessSmbFromIdentity, smbSessionIdentity, shareAllows, shareAccessLevel, connectRdp, disconnectRdp, logoffRdp,
    recordLogonSession, logonSessionState, publishLogonSessionLab,
    recordImpersonation, impersonationState, publishImpersonationLab,
    runImpersonationRequest, runImpersonationLevels, runImpersonationPrivileges,
    runImpersonationDuplicate, runImpersonationInvestigate, closeImpersonationRequests,
    logoffCurrentSession, cimLogonSessions, writeSpecialLogonEvent,
    logonFailureStatus,
    writeExplicitCredentialEvent, writeDesktopLogoffEvent,
    newCredentialsLogon, batchLogon, serviceLogonStart, serviceLogonStop, endLogonContext,
    smbConnections: () => smbConnections.filter(c => c.state === 'Connected').map(c => ({ ...c })),
    rdpSessions: () => rdpSessions.filter(s => s.state !== 'LoggedOff').map(s => ({ ...s })),
    authorizeLogonType(identity, requestedType) {
      const typeName = logonTypeName(requestedType);
      const decision = WS.context.accessTokens.authorizeLogonType(identity?.uac?.currentToken, typeName);
      return { ...decision, logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
        principalSid: identity?.uac?.currentToken?.principalSid };
    },
    userRights, replaceUserRights, updateUserRights,
    setPolicy(props) {
      const booleans = new Set(['complexity', 'reversible']);
      const fields = ['minLength', 'complexity', 'maxAgeDays', 'minAgeDays', 'history',
        'lockoutThreshold', 'lockoutMinutes', 'lockoutWindowMinutes', 'reversible',
        'cachedLogonsCount'];
      const update = {};
      for (const k of fields) if (k in props)
        update[k] = booleans.has(k) ? !!props[k] : Math.max(0, +props[k] || 0);
      WS.context.securityPolicy.updateAccountPolicy(update);
      WS.store.changed('security');
      return { ok: true };
    }
  };

  /* ---------------------------------------------------------------- firewall */
  // [Name, DisplayName, Group, Direction, Protocol, LocalPort, Enabled, Profile]
  const BASE_RULES = [
    ['CoreNet-DHCP-In', 'Core Networking - Dynamic Host Configuration Protocol (DHCP-In)', 'Core Networking', 'Inbound', 'UDP', '68', true],
    ['CoreNet-DHCP-Out', 'Core Networking - Dynamic Host Configuration Protocol (DHCP-Out)', 'Core Networking', 'Outbound', 'UDP', '67', true],
    ['CoreNet-DNS-Out-UDP', 'Core Networking - DNS (UDP-Out)', 'Core Networking', 'Outbound', 'UDP', 'Any', true],
    ['CoreNet-ICMP4-DUFRAG-In', 'Core Networking - Destination Unreachable Fragmentation Needed (ICMPv4-In)', 'Core Networking', 'Inbound', 'ICMPv4', 'Any', true],
    ['CoreNet-IPv6-In', 'Core Networking - IPv6 (IPv6-In)', 'Core Networking', 'Inbound', 'IPv6', 'Any', true],
    ['CoreNet-Diag-ICMP4-EchoRequest-In', 'Core Networking Diagnostics - ICMP Echo Request (ICMPv4-In)', 'Core Networking Diagnostics', 'Inbound', 'ICMPv4', 'Any', false],
    ['CoreNet-Diag-ICMP4-EchoRequest-Out', 'Core Networking Diagnostics - ICMP Echo Request (ICMPv4-Out)', 'Core Networking Diagnostics', 'Outbound', 'ICMPv4', 'Any', false],
    ['FPS-ICMP4-ERQ-In', 'File and Printer Sharing (Echo Request - ICMPv4-In)', 'File and Printer Sharing', 'Inbound', 'ICMPv4', 'Any', false],
    ['FPS-ICMP6-ERQ-In', 'File and Printer Sharing (Echo Request - ICMPv6-In)', 'File and Printer Sharing', 'Inbound', 'ICMPv6', 'Any', false],
    ['FPS-SMB-In-TCP', 'File and Printer Sharing (SMB-In)', 'File and Printer Sharing', 'Inbound', 'TCP', '445', false],
    ['FPS-NB_Session-In-TCP', 'File and Printer Sharing (NB-Session-In)', 'File and Printer Sharing', 'Inbound', 'TCP', '139', false],
    ['FPS-NB_Name-In-UDP', 'File and Printer Sharing (NB-Name-In)', 'File and Printer Sharing', 'Inbound', 'UDP', '137', false],
    ['FPS-NB_Datagram-In-UDP', 'File and Printer Sharing (NB-Datagram-In)', 'File and Printer Sharing', 'Inbound', 'UDP', '138', false],
    ['FPS-SpoolSvc-In-TCP', 'File and Printer Sharing (Spooler Service - RPC)', 'File and Printer Sharing', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteDesktop-UserMode-In-TCP', 'Remote Desktop - User Mode (TCP-In)', 'Remote Desktop', 'Inbound', 'TCP', '3389', false],
    ['RemoteDesktop-UserMode-In-UDP', 'Remote Desktop - User Mode (UDP-In)', 'Remote Desktop', 'Inbound', 'UDP', '3389', false],
    ['RemoteDesktop-Shadow-In-TCP', 'Remote Desktop - Shadow (TCP-In)', 'Remote Desktop', 'Inbound', 'TCP', 'Any', false],
    ['WINRM-HTTP-In-TCP', 'Windows Remote Management (HTTP-In)', 'Windows Remote Management', 'Inbound', 'TCP', '5985', true, 'Domain, Private'],
    ['WINRM-HTTP-In-TCP-PUBLIC', 'Windows Remote Management (HTTP-In)', 'Windows Remote Management', 'Inbound', 'TCP', '5985', true, 'Public'],
    ['WMI-WINMGMT-In-TCP', 'Windows Management Instrumentation (WMI-In)', 'Windows Management Instrumentation (WMI)', 'Inbound', 'TCP', 'Any', false],
    ['WMI-RPCSS-In-TCP', 'Windows Management Instrumentation (DCOM-In)', 'Windows Management Instrumentation (WMI)', 'Inbound', 'TCP', '135', false],
    ['RemoteEventLogSvc-In-TCP', 'Remote Event Log Management (RPC)', 'Remote Event Log Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteSvcAdmin-In-TCP', 'Remote Service Management (RPC)', 'Remote Service Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteTask-In-TCP', 'Remote Scheduled Tasks Management (RPC)', 'Remote Scheduled Tasks Management', 'Inbound', 'TCP', 'RPC', false],
    ['RVM-VDS-In-TCP', 'Remote Volume Management - Virtual Disk Service (RPC)', 'Remote Volume Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteFwAdmin-In-TCP', 'Windows Defender Firewall Remote Management (RPC)', 'Windows Defender Firewall Remote Management', 'Inbound', 'TCP', 'RPC', false],
    ['MsMpEng-In', 'Microsoft Defender Antivirus (MsMpEng)', 'Microsoft Defender Antivirus', 'Inbound', 'Any', 'Any', true]
  ];
  /** Rule groups that a role adds (enabled) when it is installed. */
  const FEATURE_RULES = {
    'Web-Server': [
      ['IIS-WebServerRole-HTTP-In-TCP', 'World Wide Web Services (HTTP Traffic-In)', 'World Wide Web Services (HTTP)', 'Inbound', 'TCP', '80', true],
      ['IIS-WebServerRole-HTTPS-In-TCP', 'World Wide Web Services (HTTPS Traffic-In)', 'Secure World Wide Web Services (HTTPS)', 'Inbound', 'TCP', '443', true]
    ],
    DNS: [
      ['DNSSrv-TCP-In', 'DNS (TCP, Incoming)', 'DNS Service', 'Inbound', 'TCP', '53', true],
      ['DNSSrv-UDP-In', 'DNS (UDP, Incoming)', 'DNS Service', 'Inbound', 'UDP', '53', true],
      ['DNSSrv-RPC-TCP-In', 'RPC (TCP, Incoming)', 'DNS Service', 'Inbound', 'TCP', 'RPC', true]
    ],
    DHCP: [
      ['DHCPServer-v4-UDP-In', 'DHCP Server v4 (UDP-In)', 'DHCP Server', 'Inbound', 'UDP', '67', true],
      ['DHCPServer-v6-UDP-In', 'DHCP Server v6 (UDP-In)', 'DHCP Server', 'Inbound', 'UDP', '547', true],
      ['DHCPServer-RPC-In', 'DHCP Server (RPC-In)', 'DHCP Server Management', 'Inbound', 'TCP', 'RPC', true]
    ],
    'Hyper-V': [['VIRT-HVRHTTPL-In-TCP-NoScope', 'Hyper-V Replica HTTP Listener (TCP-In)', 'Hyper-V Replica HTTP', 'Inbound', 'TCP', '80', false]],
    'FS-FileServer': []
  };
  /** Added by the AD DS promotion plugin. */
  const ADDS_RULES = [
    ['ADDS-LDAP-TCP-In', 'Active Directory Domain Controller - LDAP (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '389', true],
    ['ADDS-LDAP-UDP-In', 'Active Directory Domain Controller - LDAP (UDP-In)', 'Active Directory Domain Services', 'Inbound', 'UDP', '389', true],
    ['ADDS-LDAPS-TCP-In', 'Active Directory Domain Controller - Secure LDAP (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '636', true],
    ['ADDS-LDAPGC-TCP-In', 'Active Directory Domain Controller - LDAP for Global Catalog (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '3268', true],
    ['ADDS-SAMLSA-NP-TCP-In', 'Active Directory Domain Controller - SAM/LSA (NP-TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '445', true],
    ['ADDS-RPC-TCP-In', 'Active Directory Domain Controller (RPC)', 'Active Directory Domain Services', 'Inbound', 'TCP', 'RPC', true],
    ['ADDS-ICMP4-In', 'Active Directory Domain Controller - Echo Request (ICMPv4-In)', 'Active Directory Domain Services', 'Inbound', 'ICMPv4', 'Any', true],
    ['ADWS-TCP-In', 'Active Directory Web Services (TCP-In)', 'Active Directory Web Services', 'Inbound', 'TCP', '9389', true],
    ['KDC-TCP-In', 'Kerberos Key Distribution Center (TCP-In)', 'Kerberos Key Distribution Center', 'Inbound', 'TCP', '88', true],
    ['KDC-UDP-In', 'Kerberos Key Distribution Center (UDP-In)', 'Kerberos Key Distribution Center', 'Inbound', 'UDP', '88', true]
  ];
  /** ICMP type:code of the predefined ICMP rules (8 = Echo Request, i.e. ping; 3:4 = Fragmentation Needed). */
  const ICMP_TYPES = { 'CoreNet-ICMP4-DUFRAG-In': '3:4', 'CoreNet-Diag-ICMP4-EchoRequest-In': '8:*', 'CoreNet-Diag-ICMP4-EchoRequest-Out': '8:*', 'FPS-ICMP4-ERQ-In': '8:*', 'FPS-ICMP6-ERQ-In': '128:*', 'ADDS-ICMP4-In': '8:*' };
  /** [program, service] of predefined rules. A program rule without a port only matches traffic for that program (see allows). */
  const SVCHOST = '%SystemRoot%\\system32\\svchost.exe';
  const PROGRAMS = {
    'MsMpEng-In': ['%ProgramData%\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe'],
    'RemoteDesktop-UserMode-In-TCP': [SVCHOST, 'TermService'], 'RemoteDesktop-UserMode-In-UDP': [SVCHOST, 'TermService'], 'RemoteDesktop-Shadow-In-TCP': ['%SystemRoot%\\system32\\RdpSa.exe'],
    'FPS-SMB-In-TCP': ['System'], 'FPS-NB_Session-In-TCP': ['System'], 'WMI-WINMGMT-In-TCP': [SVCHOST, 'winmgmt'],
    'DNSSrv-TCP-In': ['%systemroot%\\System32\\dns.exe'], 'DNSSrv-UDP-In': ['%systemroot%\\System32\\dns.exe']
  };
  const mkRule = ([name, displayName, group, direction, protocol, localPort, enabled, profile]) =>
    ({ name, displayName, group, direction, protocol, localPort, remotePort: 'Any', remoteAddress: profile === 'Public' && /WINRM/.test(name) ? 'LocalSubnet' : 'Any', localAddress: 'Any',
      program: PROGRAMS[name] ? PROGRAMS[name][0] : 'Any', service: PROGRAMS[name] && PROGRAMS[name][1] ? PROGRAMS[name][1] : 'Any', action: 'Allow', enabled: !!enabled, profile: profile || 'Any',
      builtin: true, description: '', edgeTraversal: 'Block', ...(ICMP_TYPES[name] ? { icmpType: ICMP_TYPES[name] } : {}) });

  const LOG_FILE = '%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log';
  const defaultProfile = () => ({ enabled: true, inbound: 'Block', outbound: 'Allow', blockAll: false, notify: false, logDropped: false, logAllowed: false, logFile: LOG_FILE, logMaxKB: 4096 });
  WS.store.init('firewall', s => {
    s.firewall = { networkCategory: 'Public', profiles: { Domain: defaultProfile(), Private: defaultProfile(), Public: defaultProfile() }, rules: BASE_RULES.map(mkRule) };
  });

  const FW = () => WS.store.machineDomain('firewall');
  const PROFILES = ['Domain', 'Private', 'Public'];
  /** A profile with the newer settings filled in (older saved states lack them). */
  function profile(name) {
    const n = PROFILES.find(p => ieq(p, name));
    const p = n && FW().profiles[n];
    if (!p) return null;
    for (const [k, v] of Object.entries(defaultProfile())) if (!(k in p)) p[k] = v;
    return p;
  }
  /** Fields newer than some saved rules. */
  const ruleDefaults = r => ({ localAddress: 'Any', remotePort: 'Any', remoteAddress: 'Any', program: 'Any', service: 'Any', edgeTraversal: 'Block', description: '', group: '', ...r });
  const ADDR_WORDS = ['LocalSubnet', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice'];
  const isIp4 = x => /^\d{1,3}(\.\d{1,3}){3}$/.test(x) && x.split('.').every(n => +n <= 255);
  /** One scope entry: Any, a keyword, an IPv4 address, subnet (a.b.c.d/nn or /mask) or range (a-b). */
  function validAddr(x) {
    x = String(x).trim();
    if (ieq(x, 'Any') || ADDR_WORDS.some(w => ieq(w, x))) return true;
    if (isIp4(x)) return true;
    const sub = x.match(/^([\d.]+)\/([\d.]+)$/);
    if (sub) return isIp4(sub[1]) && (/^\d+$/.test(sub[2]) ? +sub[2] <= 32 : isIp4(sub[2]));
    const rng = x.match(/^([\d.]+)-([\d.]+)$/);
    if (rng) return isIp4(rng[1]) && isIp4(rng[2]) && U.ipToInt(rng[1]) <= U.ipToInt(rng[2]);
    return /^[0-9a-f:]+(\/\d+)?$/i.test(x) && x.includes(':');
  }
  const normAddr = v => { const list = [].concat(v == null || v === '' ? 'Any' : v).flatMap(x => String(x).split(',')).map(x => x.trim()).filter(Boolean); return list.some(x => ieq(x, 'Any')) || !list.length ? 'Any' : list.map(x => ADDR_WORDS.find(w => ieq(w, x)) || x).join(','); };
  /** 'Any', 'Domain, Private', ['Public']... -> the canonical "Domain, Private" string ('Any' when all three). */
  function normProfile(v) {
    if (v == null || ieq(v, 'Any') || ieq(v, 'All')) return 'Any';
    const set = new Set([].concat(v).flatMap(x => String(x).split(/[,\s]+/)).filter(Boolean).map(x => PROFILES.find(p => ieq(p, x.trim())) || '?'));
    if (set.has('?')) return null;
    if (!set.size) return null;
    return set.size === 3 ? 'Any' : PROFILES.filter(p => set.has(p)).join(', ');
  }
  /** Does a rule's scope (a remoteAddress / localAddress list) include ip? */
  function inScope(scope, ip) {
    if (!scope || ieq(scope, 'Any') || !ip) return true;
    const me = WS.net.adapter();
    return String(scope).split(',').some(x => {
      x = x.trim();
      if (ieq(x, 'LocalSubnet')) return !!me.ip && U.inSubnet(ip, me.ip, me.prefix);
      if (ieq(x, 'DefaultGateway')) return ip === me.gateway;
      if (ieq(x, 'DNS')) return (me.dnsServers || []).includes(ip);
      if (ieq(x, 'Intranet') || ieq(x, 'DHCP') || ieq(x, 'WINS')) return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
      if (ieq(x, 'Internet')) return !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);
      const sub = x.match(/^([\d.]+)\/([\d.]+)$/);
      if (sub) return U.inSubnet(ip, sub[1], /^\d+$/.test(sub[2]) ? +sub[2] : U.maskToPrefix(sub[2]));
      const rng = x.match(/^([\d.]+)-([\d.]+)$/);
      if (rng) return U.ipToInt(ip) >= U.ipToInt(rng[1]) && U.ipToInt(ip) <= U.ipToInt(rng[2]);
      return x === ip;
    });
  }
  const portMatch = (spec, port) => spec == null || spec === 'Any' || port == null || String(spec).split(',').some(x => { const [a, b] = x.trim().split('-').map(Number); return port >= a && port <= (b || a); });
  function findRules(nameOrDisplay) {
    const re = /[*?]/.test(nameOrDisplay) ? U.wildcardToRegex(nameOrDisplay) : null;
    return FW().rules.filter(r => re ? (re.test(r.name) || re.test(r.displayName)) : (ieq(r.name, nameOrDisplay) || ieq(r.displayName, nameOrDisplay)));
  }
  function addRules(defs) {
    for (const d of defs) if (!FW().rules.some(r => r.name === d[0])) FW().rules.push(mkRule(d));
    WS.store.changed('firewall');
  }
  const VALID_PROTO = ['TCP', 'UDP', 'ICMPv4', 'ICMPv6', 'Any'];
  /** Port lists: Any, numbers and ranges; local ports of predefined rules can also be RPC keywords. */
  const validPorts = (p, remote) => p === 'Any' || (!remote && ['RPC', 'RPC-EPMap', 'IPHTTPS', 'Teredo', 'PlayToDiscovery'].includes(p)) || String(p).split(',').every(x => /^\d+(-\d+)?$/.test(x.trim()) && x.split('-').every(n => +n >= 0 && +n <= 65535));

  WS.fw = {
    profiles: () => FW().profiles,
    /** The profile in use: Domain on a DC, otherwise the network category (Public until changed). */
    activeProfile: () => WS.sys.isDC() ? 'Domain' : FW().networkCategory,
    setNetworkCategory(cat) {
      if (!['Public', 'Private'].includes(cat)) return { ok: false, error: `Unable to set NetworkCategory to '${cat}'.` };
      if (WS.sys.isDC()) return { ok: false, error: 'Unable to set NetworkCategory to \'' + cat + '\'. This could be due to one of the following reasons: 1) The network is a domain-authenticated network.' };
      FW().networkCategory = cat; WS.store.changed('firewall'); return { ok: true };
    },
    /** setProfile(name, { enabled, inbound: 'Block'|'Allow', blockAll, outbound, notify, logDropped, logAllowed, logFile, logMaxKB }) */
    setProfile(name, props) {
      const p = profile(name);
      if (!p) return { ok: false, error: `The profile '${name}' was not found.` };
      if ('logMaxKB' in props && !(Number.isInteger(+props.logMaxKB) && +props.logMaxKB >= 1 && +props.logMaxKB <= 32767)) return { ok: false, error: 'The log file size limit must be between 1 and 32767 KB.' };
      if ('logFile' in props && !String(props.logFile || '').trim()) return { ok: false, error: 'Specify a name for the log file.' };
      for (const k of ['enabled', 'notify', 'logDropped', 'logAllowed', 'blockAll']) if (k in props) p[k] = !!props[k];
      if (props.inbound) p.inbound = props.inbound === 'Allow' ? 'Allow' : 'Block';
      if (props.outbound) p.outbound = props.outbound === 'Block' ? 'Block' : 'Allow';
      if ('logFile' in props) p.logFile = String(props.logFile).trim();
      if ('logMaxKB' in props) p.logMaxKB = +props.logMaxKB;
      WS.store.changed('firewall');
      return { ok: true };
    },
    profile,
    /** setRule(name, { displayName, description, enabled, action, profile, protocol, localPort, remotePort, localAddress, remoteAddress, program, service, edgeTraversal })
     *  (Set-NetFirewallRule and the rule Properties sheet). Everything is validated before anything changes. */
    setRule(name, props) {
      const r = FW().rules.find(x => x.name === name) || findRules(name)[0];
      if (!r) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
      const next = { ...ruleDefaults(r), ...r };
      if ('displayName' in props) { const d = String(props.displayName || '').trim(); if (!d) return { ok: false, error: 'The rule must have a name.' }; next.displayName = d; }
      if ('description' in props) next.description = String(props.description || '');
      if ('enabled' in props) next.enabled = !!props.enabled;
      if ('action' in props) next.action = props.action === 'Block' ? 'Block' : 'Allow';
      if ('profile' in props) { const p = normProfile(props.profile); if (!p) return { ok: false, error: 'Select at least one profile.' }; next.profile = p; }
      if ('protocol' in props) { const p = VALID_PROTO.find(x => ieq(x, props.protocol)); if (!p) return { ok: false, error: `The protocol '${props.protocol}' is not valid.` }; next.protocol = p; }
      for (const k of ['localPort', 'remotePort']) if (k in props) next[k] = props[k] == null || props[k] === '' ? 'Any' : [].concat(props[k]).join(',').replace(/\s+/g, '');
      if (!['TCP', 'UDP'].includes(next.protocol)) { next.localPort = 'Any'; next.remotePort = 'Any'; }
      if (!validPorts(next.localPort) || !validPorts(next.remotePort, true)) return { ok: false, error: 'The port is not valid. Specify a port number or range between 0 and 65535.' };
      for (const k of ['localAddress', 'remoteAddress']) if (k in props) {
        const v = normAddr(props[k]);
        if (v !== 'Any' && !v.split(',').every(validAddr)) return { ok: false, error: `The IP address ${v.split(',').find(x => !validAddr(x))} is not valid.` };
        next[k] = v;
      }
      if ('program' in props) next.program = String(props.program || '').trim() || 'Any';
      if ('service' in props) next.service = String(props.service || '').trim() || 'Any';
      if ('edgeTraversal' in props) { const e = ['Block', 'Allow', 'DeferToUser', 'DeferToApp'].find(x => ieq(x, props.edgeTraversal)); if (!e) return { ok: false, error: 'The edge traversal setting is not valid.' }; next.edgeTraversal = e; }
      Object.assign(r, next);
      WS.store.changed('firewall');
      return { ok: true, rule: r };
    },
    rules: (filter = {}) => FW().rules.filter(r => (!filter.direction || r.direction === filter.direction) && (!filter.group || ieq(r.group, filter.group)) && (filter.enabled == null || r.enabled === filter.enabled)),
    find: findRules,
    setEnabled(nameOrDisplay, enabled) {
      const rs = findRules(nameOrDisplay);
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayName' equal to '${nameOrDisplay}'.` };
      rs.forEach(r => { r.enabled = !!enabled; });
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    setGroupEnabled(group, enabled) {
      const rs = FW().rules.filter(r => ieq(r.group, group));
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayGroup' equal to '${group}'.` };
      rs.forEach(r => { r.enabled = !!enabled; });
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    /** New-NetFirewallRule: { displayName, direction, action, protocol, localPort, remoteAddress, program, profile, enabled, description, group } */
    newRule(def) {
      const displayName = String(def.displayName || '').trim();
      if (!displayName) return { ok: false, error: 'The rule must have a name.' };
      const protocol = VALID_PROTO.find(p => ieq(p, def.protocol || 'Any'));
      if (!protocol) return { ok: false, error: `The protocol '${def.protocol}' is not valid.` };
      const localPort = def.localPort == null || def.localPort === '' ? 'Any' : [].concat(def.localPort).join(',').replace(/\s+/g, '');
      const remotePort = def.remotePort == null || def.remotePort === '' ? 'Any' : [].concat(def.remotePort).join(',').replace(/\s+/g, '');
      if ((localPort !== 'Any' || remotePort !== 'Any') && !['TCP', 'UDP'].includes(protocol)) return { ok: false, error: 'The port number is only valid for the TCP and UDP protocols.' };
      if (!validPorts(localPort) || !validPorts(remotePort, true)) return { ok: false, error: 'The port is not valid. Specify a port number or range between 0 and 65535.' };
      const profile = normProfile(def.profile);
      if (!profile) return { ok: false, error: 'Select at least one profile.' };
      const addr = {};
      for (const k of ['localAddress', 'remoteAddress']) {
        addr[k] = normAddr(def[k]);
        if (addr[k] !== 'Any' && !addr[k].split(',').every(validAddr)) return { ok: false, error: `The IP address ${addr[k].split(',').find(x => !validAddr(x))} is not valid.` };
      }
      if (def.name && FW().rules.some(x => ieq(x.name, def.name))) return { ok: false, code: 'Exists', error: `Cannot create a file when that file already exists.` };
      const r = { name: def.name || '{' + U.guid() + '}', displayName, group: def.group || '', direction: def.direction === 'Outbound' ? 'Outbound' : 'Inbound', protocol, localPort,
        remotePort, localAddress: addr.localAddress, remoteAddress: addr.remoteAddress, program: def.program || 'Any', service: def.service || 'Any', action: def.action === 'Block' ? 'Block' : 'Allow',
        enabled: def.enabled !== false, profile, builtin: false, description: def.description || '', edgeTraversal: 'Block' };
      FW().rules.push(r);
      WS.store.changed('firewall');
      return { ok: true, rule: r };
    },
    removeRule(nameOrDisplay) {
      const rs = findRules(nameOrDisplay);
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayName' equal to '${nameOrDisplay}'.` };
      FW().rules = FW().rules.filter(r => !rs.includes(r));
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    /** Would a connection be allowed right now? allows('Inbound', 'TCP', 445, { from: '192.168.1.50', program }) - the active profile's
     *  rules decide: a matching Block rule wins, then a matching Allow rule, then the profile default ("Block all connections"
     *  ignores the Allow rules). Program-specific rules only match when o.program is given. */
    allows(direction, protocol, port, o = {}) {
      const prof = WS.fw.activeProfile();
      const p = profile(prof);
      if (!p.enabled) return true;
      const inbound = direction !== 'Outbound';
      const remote = o.from || o.to || null;
      const applies = r => r.enabled && r.direction === (inbound ? 'Inbound' : 'Outbound') && (r.profile === 'Any' || r.profile.split(/,\s*/).includes(prof)) &&
        (r.protocol === 'Any' || ieq(r.protocol, protocol)) && portMatch(inbound ? r.localPort : r.remotePort || 'Any', port) &&
        inScope(r.remoteAddress, remote) &&
        // a program rule matches that program's traffic; one that also names a port (svchost-hosted RDP) matches the port
        (!r.program || r.program === 'Any' || (o.program ? ieq(r.program, o.program) : (inbound ? r.localPort : r.remotePort || 'Any') !== 'Any')) &&
        (r.icmpType == null || o.icmpType == null || String(r.icmpType).split(':')[0] === String(o.icmpType));
      const hits = FW().rules.filter(applies);
      if (hits.some(r => r.action === 'Block')) return false;
      if (inbound && p.blockAll) return false;
      return hits.length > 0 || (inbound ? p.inbound === 'Allow' : p.outbound !== 'Block');
    },
    allowsInbound: (protocol, port, o) => WS.fw.allows('Inbound', protocol, port, o),
    /** Restore Default Policy / netsh advfirewall reset: the install-time rules (plus those of installed roles and AD DS) and profiles. */
    restoreDefaults() {
      const rules = BASE_RULES.map(mkRule);
      for (const [id, defs] of Object.entries(FEATURE_RULES)) if (WS.features.isInstalled(id)) rules.push(...defs.map(mkRule));
      if (WS.sys.isDC()) rules.push(...ADDS_RULES.map(mkRule));
      FW().rules = rules;
      FW().profiles = { Domain: defaultProfile(), Private: defaultProfile(), Public: defaultProfile() };
      if (WS.features.isInstalled('FS-FileServer')) WS.fw.setGroupEnabled('File and Printer Sharing', true);
      if (WS.sys.view().rdpEnabled) WS.fw.setGroupEnabled('Remote Desktop', true);
      WS.store.changed('firewall');
      return { ok: true };
    },
    /** Export Policy... / netsh advfirewall export: the profiles and rules as text (a .wfw file in the lab). */
    exportPolicy: () => JSON.stringify({ format: 'ws2025lab-wfw', version: 1, profiles: FW().profiles, rules: FW().rules }, null, 1),
    importPolicy(text) {
      let o;
      try { o = JSON.parse(text); } catch (e) { o = null; }
      if (!o || o.format !== 'ws2025lab-wfw' || !o.profiles || !Array.isArray(o.rules)) return { ok: false, error: 'The policy file is not valid. Specify a file exported by Windows Defender Firewall with Advanced Security.' };
      FW().profiles = Object.fromEntries(PROFILES.map(n => [n, { ...defaultProfile(), ...(o.profiles[n] || {}) }]));
      FW().rules = o.rules.map(r => ({ ...r }));
      WS.store.changed('firewall');
      return { ok: true };
    },
    normProfile, validAddr, inScope, ruleDefaults, LOG_FILE,
    addRules,
    ADDS_RULES
  };

  WS.features.on('install', id => { if (FEATURE_RULES[id]) addRules(FEATURE_RULES[id]); });
  WS.features.on('uninstall', id => {
    if (!FEATURE_RULES[id]) return;
    const names = new Set(FEATURE_RULES[id].map(r => r[0]));
    FW().rules = FW().rules.filter(r => !names.has(r.name));
    WS.store.changed('firewall');
  });
})();
