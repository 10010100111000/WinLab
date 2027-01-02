/* Shell: app registry, boot -> OOBE -> lock -> sign-in -> desktop, the desktop (icons, files on the Desktop folder,
 * View / Sort by / New), the taskbar (alignment, search, tray), Start menu and power. The Run box, Win+X menu,
 * Shutdown Event Tracker and Windows Security screen live in shell-dialogs.js; quick settings, the calendar,
 * notifications and toasts in flyouts.js; the VMConnect bar in hostbar.js. Those attach to WS.shell. */
(function () {
  'use strict';
  const WS = window.WS;
  const h = WS.h, U = WS.util;
  const t = str => (WS.i18n ? WS.i18n.t(str) : str);

  const I = WS.icons; // js/core/icons.js

  /* ---------------- app registry ---------------- */
  const apps = {};
  WS.apps = {
    register(def) { apps[def.id] = def; },
    get: id => apps[id],
    launch(id, args) {
      const app = apps[id];
      if (!app) return notImplemented(id);
      // with explorer.exe ended, "explorer" starts the shell again instead of opening a window
      if (id === 'explorer' && WS.proc && !WS.proc.explorerRunning()) { WS.proc.startExplorer(); return null; }
      const blocked = restricted(id);
      if (blocked) { WS.ui.msgbox({ title: blocked[0], icon: 'warning', message: blocked[1] }); return null; }
      if (app.singleton) {
        const w = WS.wm.find(id);
        // An elevated (or runas) launch is a different security context:
        // it must not silently reuse a window running with another token.
        const sameIdentity = !args || !args.identity || (w && w.identity === args.identity);
        if (w && sameIdentity) { w.restore(); if (app.reuse) app.reuse(w, args || {}); return w; }
      }
      const win = app.launch(args || {});
      // Bind the creating identity to the window so its process carries
      // that token (elevated/runas), even for apps that ignore args.
      if (win && args && args.identity && !win.identity) win.identity = args.identity;
      return win;
    },
    /** Run as administrator: host AppInfo elevation (consent for a
     *  filtered admin token, credentials for a standard user); the app
     *  launches only with the identity the host issued. Cancelling the
     *  prompt launches nothing. */
    async launchElevated(id) {
      const app = apps[id];
      if (!app || !WS.sec || !WS.sec.requestElevation) return null;
      const identity = await WS.sec.requestElevation(app.name);
      if (!identity) return null;
      return WS.apps.launch(id, { identity });
    },
    list: () => Object.values(apps)
  };

  /* ---------------- Group Policy on the shell (what the last policy processing applied) ---------------- */
  const gpComp = key => (WS.gpo ? WS.gpo.effective('computer', key) : undefined);
  const gpOn = (side, key) => !!(WS.gpo && WS.gpo.policyEnabled(side, key));
  const RESTRICTED = 'This operation has been cancelled due to restrictions in effect on this computer. Please contact your system administrator.';
  const CPL_APPS = new Set(['control', 'sysdm', 'timedate', 'ncpa', 'firewall', 'appwiz', 'netcenter', 'settings']);
  const MMC_APPS = new Set(['services', 'dsa', 'dnsmgmt', 'dhcpmgmt', 'eventvwr', 'compmgmt', 'diskmgmt', 'gpmc', 'gpme', 'gpedit', 'wf', 'lusrmgr', 'fsmgmt', 'devmgmt', 'adsiedit']);
  const EXE = { notepad: 'notepad.exe', explorer: 'explorer.exe', terminal: 'windowsterminal.exe', powershell: 'powershell.exe', cmd: 'cmd.exe', servermanager: 'servermanager.exe', taskmgr: 'taskmgr.exe', regedit: 'regedit.exe', edge: 'msedge.exe', settings: 'systemsettings.exe', control: 'control.exe' };
  /** [title, message] when user policy blocks an app (Prohibit access to Control Panel, Remove Task Manager, Don't run specified Windows applications...). */
  function restricted(id) {
    if (!WS.gpo || !(WS.session && WS.session.loggedIn)) return null;
    if (CPL_APPS.has(id) && gpOn('user', 'NoControlPanel')) return ['Restrictions', RESTRICTED];
    if (id === 'run' && gpOn('user', 'NoRun')) return ['Restrictions', RESTRICTED];
    if (id === 'taskmgr' && gpOn('user', 'DisableTaskMgr')) return ['Task Manager', 'Task Manager has been disabled by your administrator.'];
    if (id === 'regedit' && gpOn('user', 'DisableRegistryTools')) return ['Registry Editor', 'Registry editing has been disabled by your administrator.'];
    if (id === 'appwiz' && gpOn('user', 'NoProgramsAndFeatures')) return ['Programs and Features', 'Your system administrator has disabled Programs and Features.'];
    const deny = WS.gpo.policyOption('user', 'DisallowRun', 'DisallowRunList');
    const exe = MMC_APPS.has(id) ? 'mmc.exe' : EXE[id];
    if (deny && exe && deny.some(x => x.toLowerCase().replace(/^.*\\/, '') === exe)) return ['Restrictions', RESTRICTED];
    return null;
  }

  function notImplemented(name) {
    const w = WS.wm.create({ app: 'stub', title: name, icon: I.info, width: 420, height: 180, resizable: false });
    w.body.appendChild(h('div', { style: 'padding:20px;display:flex;gap:14px' },
      h('div', { html: I.info, style: 'width:32px;flex:none' }),
      h('div', h('div', { style: 'font-weight:600;margin-bottom:6px' }, t('"{name}" is not built yet.').replace('{name}', t(name))),
        h('div', { style: 'color:#555' }, 'This tool is not part of the lab or has not been implemented yet.'))));
    return w;
  }
  WS.apps.notImplemented = notImplemented;

  // Placeholder registrations for pinned items; the real apps register over them.
  ['explorer|File Explorer', 'powershell|Windows PowerShell', 'edge|Microsoft Edge'].forEach(s => {
    const [id, name] = s.split('|');
    WS.apps.register({ id, name, icon: I[id], launch: () => notImplemented(name) });
  });

  /* ---------------- overlays ---------------- */
  const overlays = () => document.getElementById('overlays');
  function showOverlay(cls, ...children) {
    U.clear(overlays());
    const el = h('div.overlay.' + cls, ...children);
    overlays().appendChild(el);
    return el;
  }
  function clearOverlay() { U.clear(overlays()); }

  function wallpaperStyle() { return getComputedStyle(document.getElementById('wallpaper')).background; }
  const now = () => (WS.sys.now ? WS.sys.now() : new Date());
  function formatLogonId(id) {
    if (!id || !Number.isSafeInteger(id.lowPart) || !Number.isSafeInteger(id.highPart)) return '-';
    return '0x' + ((BigInt(id.highPart >>> 0) << 32n)
      | BigInt(id.lowPart >>> 0)).toString(16);
  }

  /* ---------------- boot sequence ---------------- */
  async function boot(statusText) {
    closeFlyouts();

    teardownSession();
    document.getElementById('taskbar').style.display = 'none';
    showOverlay('boot', h('div.status', statusText || 'Starting…'));
    // A reboot destroys the prior LSA logon session. A later sign-in is
    // a new logon, not an unlock of the pre-reboot desktop.
    WS.session = { loggedIn: false, user: null, domain: null, logonTime: null, resume: false };
    WS.sys.onBoot();
    if (WS.wu) WS.wu.reset();
    if (WS.personal) WS.personal.apply();
    {
      const saved = await WS.store.save();
      if (saved === false) {
        throw new Error('The Host could not persist the Machine after boot.');
      }
      // Lifecycle restoration in the Host uses this fresh post-boot service
      // snapshot, never the service facts captured before shutdown.
      await WS.runtime.publishMachineFactsAndWait();

    }
    lock();
  }

  function lock() {
    return login();
  }

  /** Interactive logon: Message title/text for users attempting to log on - shown after Ctrl+Alt+Del, before the sign-in screen. */
  function legalNotice() {
    const text = gpComp('LegalNoticeText'), caption = gpComp('LegalNoticeCaption');
    if (!text || !String(text).trim()) return login();
    const ok = h('button.btn.primary', { onClick: () => { document.removeEventListener('keydown', key, true); login(); } }, 'OK');
    const key = e => { if (e.key === 'Enter') { e.preventDefault(); ok.click(); } };
    showOverlay('login.legal', h('div.bg', { style: { background: wallpaperStyle(), zIndex: -1, filter: 'blur(20px)' } }),
      h('div.legal-box', h('div.legal-title', caption || ''), h('div.legal-text', String(text)), h('div.actions', ok)));
    document.addEventListener('keydown', key, true);
    setTimeout(() => ok.focus(), 50);
  }

  async function signInLocal(username, password, resumeLogonId) {
    if (!resumeLogonId) await WS.directory.signOut();
    const response = await WS.runtime.requestEngine({
      engine: 'auth', operation: 'interactive.logon', arguments: { username: '.\\' + username, password, ...(resumeLogonId ? { resumeLogonId } : {}) }
    });
    if (!response.ok) throw Object.assign(new Error(response.error.message), { code: response.error.code });
    const { principal, logonId } = response.result;
    return { principalSid: principal.sid, principalName: principal.username || principal.name, tokenSids: principal.tokenSids,
      logonId, authenticationType: 'ntlm', accountAuthority: 'local',
      logonType: WS.sec.LOGON_TYPES.Interactive, logonTypeName: 'Interactive' };
  }

  let chooseUserNext = false;
  function changeLocalPassword(username, current, reason) {
    const field = placeholder => h('input', { type: 'password', placeholder, autocomplete: 'new-password' });
    const next = field('New password'), confirm = field('Confirm password');
    const message = h('div.msg', reason);
    let pending = false;
    const submit = async () => {
      if (pending) return;
      if (next.value !== confirm.value) {
        message.textContent = t('The passwords do not match.');
        confirm.focus();
        return;
      }
      pending = true;
      const result = await WS.sam.changePassword(username, current, next.value);
      pending = false;
      if (!result.ok) {
        message.textContent = t(result.error);
        next.value = confirm.value = '';
        next.focus();
        return;
      }
      next.value = confirm.value = '';
      login();
    };
    confirm.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
    showOverlay('login', h('div.bg', { style: { background: wallpaperStyle(), zIndex: -1 } }),
      h('div.name', username), h('div.pw', next),
      h('div.pw', confirm, h('button', { onClick: submit, title: 'Change password' }, '→')),
      message, h('div.other-user', { onClick: () => { if (!pending) login(); } }, 'Cancel'));
    next.focus();
  }

  function login() {
    // This is the simulated Windows sign-in UI. Keep browser password managers
    // from injecting web credentials into local or domain logon prompts.
    const pw = h('input', { type: 'password', placeholder: 'Password', autocomplete: 'new-password' });
    const msg = h('div.msg');
    let system = WS.sys.view();
    // Mutable: the Host join status (authoritative) may restore membership
    // that the Guest snapshot/projection lost, after this screen renders.
    let isMember = !!system.domain && !WS.sys.isDC();
    let domainMember = isMember;
    // The DNS name is a valid fallback qualifier, unlike its first label.
    let domainAuthority = system.domain && (domainMember ? system.domain
      : WS.sys.netbiosDomain());
    // Locked session: the lock screen names the locked account, not a
    // hard-coded Administrator. Fresh sign-in defaults to the lab's
    // preset account for this machine when one is known.
    const lockedUser = WS.session.resume && WS.session.principalSid
      ? (WS.session.principalName || WS.session.user) : null;
    const presetUser = WS.runtime.autoLogon && WS.runtime.autoLogon.username;
    let defaultUser = domainAuthority ? domainAuthority + '\\Administrator'
      : (lockedUser || presetUser || 'Administrator');
    const logonTo = h('div.logon-to');
    const paintLogonTo = () => {
      // Real Windows shows the default logon authority under the user name
      // on a domain-joined machine; a bare name is a domain account there.
      logonTo.textContent = isMember && domainAuthority
        ? (WS.i18n?.t ? WS.i18n.t('Log on to') : 'Log on to')
          + ': ' + String(domainAuthority).split('.')[0].toUpperCase() : '';
      if (logonTo.style) logonTo.style.display = logonTo.textContent ? '' : 'none';
    };
    const hideLast = gpComp('DontDisplayLastUserName') === true;
    // A member computer must allow both DOMAIN\user and .\local-user logons.
    const name = h('input', {
      type: 'text', placeholder: 'User name', spellcheck: false, autocomplete: 'off',
      value: hideLast ? '' : defaultUser
    });
    let otherUser = isMember || hideLast || chooseUserNext;
    let switchUser = false;
    chooseUserNext = false;
    // The Host knows the member's joined domain even if its simulated DC is
    // offline. Do not replace input the learner has already started editing.
    let editedName = false;
    if (name) {
      // Focusing the field is the start of an explicit user edit. The
      // asynchronous NetBIOS lookup must not replace its value between a
      // browser's select-all and text insertion during username entry.
      name.addEventListener('focus', () => { editedName = true; });
      name.addEventListener('input', () => { editedName = true; });
    }
    let refreshLoginChrome = null;
    // Join status is intentionally available before user authentication and
    // is the Host-authoritative membership fact. Ask even when the Guest
    // snapshot has no domain: a joined machine must default to its domain
    // (bare name = domain account, .\name = local), never silently fall
    // back to local logon because a projection was missed or cleared.
    const memberNetbios = (!WS.sys.isDC()) && WS.directory?.available()
      ? WS.directory.joinStatus().then(status => {
        if (!status?.joined || typeof status.domainDnsName !== 'string' || !status.domainDnsName) return null;
        const netbiosName = typeof status.domainNetbiosName === 'string' && status.domainNetbiosName
          ? status.domainNetbiosName : status.domainDnsName.split('.')[0].toUpperCase();
        const previousDefault = defaultUser;
        system = WS.sys.view();
        isMember = Boolean(system.domain);
        domainMember = true;
        domainAuthority = netbiosName;
        defaultUser = netbiosName + '\\Administrator';
        otherUser = true;
        if (!editedName && !hideLast && (name.value === previousDefault || name.value === 'Administrator')) {
          name.value = defaultUser;
        }
        paintLogonTo();
        if (typeof refreshLoginChrome === 'function') refreshLoginChrome();
        return netbiosName.toLowerCase();
      }).catch(error => {
        WS.evt.write('System', { source: 'Netlogon', level: 'Error', message: error.message });
        return null;
      })
      : Promise.resolve(null);
    const submit = async () => {
      // Resolve the authoritative logon authority first: on a joined
      // machine a bare user name is a domain account (Windows default),
      // even if this screen rendered before membership was restored.
      await memberNetbios;
      const attemptedName = name ? name.value.trim() : defaultUser;
      const recordLogon = (id, account, accountDomain, identity = null, failureReason = null) => {
        if (!WS.evt || !WS.evt.audit) return null;
        const type = identity && Number.isSafeInteger(identity.logonType)
          ? identity.logonType : WS.sec.LOGON_TYPES.Interactive;
        const typeName = identity && identity.logonTypeName || ({
          2: 'Interactive', 3: 'Network', 4: 'Batch', 5: 'Service', 6: 'Proxy',
          7: 'Unlock', 8: 'NetworkCleartext', 9: 'NewCredentials', 10: 'RemoteInteractive',
          11: 'CachedInteractive', 12: 'CachedRemoteInteractive', 13: 'CachedUnlock'
        })[type] || 'Unknown';
        const authType = identity && identity.authenticationType || '';
        const authPackage = authType === 'kerberos' ? 'Kerberos'
          : authType === 'local' || authType === 'cached-interactive' ? 'MSV1_0'
            : authType ? 'Negotiate' : '-';
        const authProcess = type === WS.sec.LOGON_TYPES.Interactive || type === WS.sec.LOGON_TYPES.CachedInteractive
          ? 'User32' : typeName;
        const logonId = formatLogonId(identity && identity.authenticationId);
        const fields = [
          ['Logon Information', [
            ['Logon Type', type + ' (' + typeName + ')'],
            ['Account Authority', identity && identity.accountAuthority || '-'],
            ['Logon ID', logonId]
          ]],
          [id === 4624 ? 'New Logon' : 'Account For Which Logon Failed', [
            ['Security ID', identity && identity.principalSid || 'S-1-0-0'],
            ['Account Name', account || 'Administrator'],
            ['Account Domain', identity && (identity.domainNetbiosName || identity.domain) || accountDomain || system.domain || WS.sys.name]
          ]],
          ['Process Information', [
            ['Process Name', 'C:\\Windows\\System32\\winlogon.exe']
          ]],
          ['Network Information', [
            ['Workstation Name', WS.sys.name],
            ['Source Network Address', '-'],
            ['Source Port', '-']
          ]],
          ['Detailed Authentication Information', [
            ['Logon Process', authProcess],
            ['Authentication Package', authPackage],
            ['Transited Services', '-'],
            ['Package Name (NTLM only)', '-'],
            ['Key Length', '0']
          ]]
        ];
        if (failureReason) fields.push(['Failure Information', [
          ['Failure Reason', failureReason],
          ['Status', failureReason === 'The requested logon type is not granted.' ? '0xC000015B' : '0xC000006D'],
          ['Sub Status', '0x00000000']
        ]]);
        const data = {
          SubjectUserSid: 'S-1-5-18', SubjectUserName: WS.sys.name + '$',
          SubjectDomainName: 'WORKGROUP', SubjectLogonId: '0x3e7',
          TargetUserSid: id === 4624 ? (identity && identity.principalSid || 'S-1-0-0') : 'S-1-0-0',
          TargetUserName: account || '-', TargetDomainName: accountDomain || WS.sys.name,
          TargetLogonId: id === 4624 ? logonId : '0x0',
          LogonType: String(type), LogonProcessName: authProcess,
          AuthenticationPackageName: authPackage, WorkstationName: WS.sys.name,
          LmPackageName: '-', KeyLength: '0', ProcessId: '0x0',
          ProcessName: 'C:\\Windows\\System32\\winlogon.exe',
          IpAddress: '-', IpPort: '-', TargetOutboundUserName: '-',
          TargetOutboundDomainName: '-', ElevatedToken: '%%1843',
          Status: failureReason === 'The requested logon type is not granted.' ? '0xC000015B'
            : id === 4625 ? '0xC000006D' : '0x0',
          SubStatus: '0x0', FailureReason: failureReason || '-'
        };
        return WS.evt.audit(id, 'Logon',
          id === 4624 ? 'An account was successfully logged on.' : 'An account failed to log on.',
          fields, id === 4625 ? 'failure' : 'success', data);
      };
      const genericFailure = () => {
        revealLogin();
        recordLogon(4625, attemptedName, system.domain || WS.sys.name, null, 'Unknown account or invalid credentials.');
        msg.textContent = (WS.i18n?.t ? WS.i18n.t('The user name or password is incorrect. Try again.') : 'The user name or password is incorrect. Try again.');
        pw.value = ''; pw.focus();
      };
      // An empty submit is a UI no-op, not a logon attempt: it must not
      // write a 4625 audit event, dirty the snapshot or bump its revision.
      if (!pw.value) {
        revealLogin();
        msg.textContent = (WS.i18n?.t ? WS.i18n.t('The user name or password is incorrect. Try again.') : 'The user name or password is incorrect. Try again.');
        pw.focus();
        return;
      }

      const attemptedLocal = attemptedName.includes('\\')
        ? attemptedName.slice(attemptedName.indexOf('\\') + 1) : attemptedName;
      const lockedName = WS.session.principalName || WS.session.user || '';
      const sameAsLocked = !otherUser || attemptedLocal.toLowerCase() === lockedName.toLowerCase();
      // Signing in as a different account from the lock screen is a
      // switch-user fresh logon. Passing the locked session's
      // resumeLogonId for bob/alice made the engine reject correct
      // credentials as "user name or password is incorrect".
      const resuming = WS.session.resume === true && !!WS.session.principalSid
        && !!WS.session.authenticationId && !switchUser && sameAsLocked;
      const resumeLogonId = resuming && WS.session.logonId;
      const prefix = attemptedName.split('\\')[0].toLowerCase();
      const explicitLocal = attemptedName.includes('\\') && (prefix === '.' || prefix === WS.sys.name.toLowerCase());
      let localTarget;
      let identity = null, accountName = attemptedName, accountDomain = system.domain || WS.sys.name;
      try {
        if (WS.sys.isDC()) {
          if (explicitLocal || !WS.directory.available()) { genericFailure(); return; }
          // Hosted DCs authenticate against the Host Directory, not the
          // legacy in-browser AD snapshot (which is intentionally empty).
          const authenticated = await WS.directory.signIn(attemptedName, pw.value, resumeLogonId);
          if (!authenticated || authenticated.authenticated !== true || !authenticated.principalSid) {
            genericFailure(); return;
          }
          identity = { principalSid: authenticated.principalSid, logonId: authenticated.logonId,
            principalName: authenticated.principalName || attemptedName, loginName: attemptedName,
            domain: authenticated.domainDnsName || system.domain,
            tokenSids: Array.isArray(authenticated.tokenSids) ? authenticated.tokenSids.slice() : [],
            authenticationType: authenticated.authenticationType || 'host-directory',
            accountAuthority: 'domain', logonType: WS.sec.LOGON_TYPES.Interactive, logonTypeName: 'Interactive' };
          accountName = identity.principalName;
          accountDomain = authenticated.domainNetbiosName || system.domain;
          identity.domainNetbiosName = accountDomain;
        } else if (isMember) {
          const raw = attemptedName || defaultUser;
          const domainDns = system.domain.toLowerCase();
          let domainUser = null, localUser = null;
          if (raw.includes('@')) {
            const at = raw.lastIndexOf('@');
            if (raw.slice(at + 1).toLowerCase() === domainDns) domainUser = raw;
            else if (at < 1) { genericFailure(); return; }
            else { genericFailure(); return; }
          } else if (raw.includes('\\')) {
            const split = raw.indexOf('\\'), prefix = raw.slice(0, split).toLowerCase(), user = raw.slice(split + 1);
            if (prefix === '.' || prefix === WS.sys.name.toLowerCase()) localUser = user;
            else if (prefix === domainDns || prefix === (domainMember ? await memberNetbios
              : system.domain.split('.')[0].toLowerCase())) domainUser = user;
            else { genericFailure(); return; }
          } else domainUser = raw;
          if (domainUser) {
            const offline = async () => WS.sec && WS.sec.verifyCachedDomainLogon
              ? WS.sec.verifyCachedDomainLogon(domainUser, pw.value, system.domain, resumeLogonId) : null;
            if ((!WS.directory.available())) {
              identity = await offline();
              if (!identity) {
                revealLogin(); msg.textContent = t('The Domain Controller is unavailable and no valid cached domain credentials are available.');
                pw.value = ''; pw.focus(); return;
              }
            } else {
              let authenticated = null;
              try {
                authenticated = await WS.directory.signIn(domainUser, pw.value, resumeLogonId);
              } catch (cause) {
                // A verified DC can still be unreachable at the KDC service
                // boundary. Only transport failures may use cached credentials;
                // KDC pre-authentication / account errors must remain online denials.
                const offlineCodes = new Set(['DC_LOCATOR_NO_VERIFIED_CANDIDATE', 'DOMAIN_CONTROLLER_UNAVAILABLE',
                  'LDAP_SERVER_UNAVAILABLE', 'NETWORK_UNREACHABLE', 'DNS_NO_RECORDS',
                  'KDC_TRANSPORT_FAILURE', 'KRB_CLIENT_TRANSPORT_FAILED']);
                if (!cause || !offlineCodes.has(cause.code)) throw cause;
                identity = await offline();
                if (!identity) {
                  revealLogin(); msg.textContent = t('The Domain Controller is unavailable and no valid cached domain credentials are available.');
                  pw.value = ''; pw.focus(); return;
                }
              }
              if (!identity) {
                if (!authenticated || authenticated.authenticated !== true || !authenticated.principalSid) {
                  genericFailure(); return;
                }
                identity = { principalSid: authenticated.principalSid, logonId: authenticated.logonId,
                  principalName: authenticated.principalName || domainUser,
                  loginName: domainUser,
                  domain: authenticated.domainDnsName || system.domain,
                  domainNetbiosName: authenticated.domainNetbiosName,
                  tokenSids: Array.isArray(authenticated.tokenSids) ? authenticated.tokenSids.slice() : [],
                  authenticationType: authenticated.authenticationType || 'ldap-simple-bind',
                  accountAuthority: 'domain', logonType: WS.sec.LOGON_TYPES.Interactive, logonTypeName: 'Interactive',
                  serverAddress: authenticated.serverAddress,
                  serverMachineId: authenticated.serverMachineId };
              }
            }
            accountName = identity.principalName;
            accountDomain = system.domain;
          } else {
            localTarget = localUser;
            identity = await signInLocal(localUser, pw.value, resumeLogonId);
            accountName = identity.principalName;
            accountDomain = WS.sys.name;
          }
        } else {
          if (attemptedName.includes('\\') && !explicitLocal) { genericFailure(); return; }
          const localName = attemptedName.includes('\\') ? attemptedName.slice(attemptedName.indexOf('\\') + 1) : attemptedName;
          localTarget = localName;
          identity = await signInLocal(localName, pw.value, resumeLogonId);
          accountName = identity.principalName;
          accountDomain = WS.sys.name;
        }
        if (!identity || !/^0x[0-9a-f]{1,16}$/i.test(identity.logonId)) {
          throw Object.assign(new Error('Missing machine logon ID.'), { code: 'INVALID_LOGON_SESSION' });
        }
      } catch (cause) {
        if (cause?.code === 'LOGON_TYPE_NOT_GRANTED') {
          recordLogon(4625, attemptedName, localTarget ? WS.sys.name : system.domain || WS.sys.name, null, cause.message);
          revealLogin(); msg.textContent = t('The sign-in method you are trying to use is not allowed. Contact your network administrator for more information.');
          pw.value = ''; pw.focus(); return;
        }
        recordLogon(4625, attemptedName, localTarget ? WS.sys.name : system.domain || WS.sys.name, null, cause && cause.code || 'Authentication failed.');
        if (localTarget && ['PASSWORD_MUST_CHANGE', 'PASSWORD_EXPIRED'].includes(cause?.code)) {
          const current = pw.value;
          pw.value = '';
          changeLocalPassword(localTarget, current, cause.message);
          return;
        }
        revealLogin();
        msg.textContent = t(cause && cause.code === 'DOMAIN_CONTROLLER_UNAVAILABLE'
          ? 'The Domain Controller is unavailable. Check the network connection and try again.'
          : cause && cause.code === 'ACCOUNT_LOCKED'
            ? 'The account is locked. Contact your network administrator.'
            : cause && cause.code === 'ACCOUNT_DISABLED'
              ? 'The account is disabled. Contact your network administrator.'
              : 'The user name or password is incorrect. Try again.');
        pw.value = ''; pw.focus(); return;
      }

      if (resuming) {
        const lockedSession = WS.session;
        const unlockIdentity = { ...identity, logonType: WS.sec.LOGON_TYPES.Unlock, logonTypeName: 'Unlock',
          authenticationId: lockedSession.authenticationId };
        if (!lockedSession.principalSid || identity.principalSid !== lockedSession.principalSid) {
          recordLogon(4625, accountName, accountDomain, unlockIdentity,
            'The credentials do not match the locked logon session.');
          if ((identity.accountAuthority === 'domain') && WS.directory.available()) {
            await WS.directory.signOut().catch(error => {
              WS.evt.write('System', { source: 'Netlogon', level: 'Error', message: error.message });
            });
          }
          revealLogin(); msg.textContent = t('These credentials do not match the account that locked this session.');
          pw.value = ''; pw.focus(); return;
        }
        if (WS.evt && WS.evt.audit) WS.evt.audit(4801, 'Other Logon/Logoff Events',
          'The workstation was unlocked.', [[
            'Logon Information', [
              ['Account Name', lockedSession.principalName || lockedSession.user],
              ['Account Domain', lockedSession.domain],
              ['Security ID', lockedSession.principalSid],
              ['Logon ID', formatLogonId(lockedSession.authenticationId)],
              ['Logon Type', '7 (Unlock)']
            ]
          ]]);
        msg.textContent = t('Welcome');
        resumeSession();
        return;
      }
      // AuthenticationId is the LUID of the committed machine session.
      const luid = BigInt(identity.logonId);
      identity.authenticationId = { lowPart: Number(BigInt.asUintN(32, luid)),
        highPart: Number(BigInt.asIntN(32, luid >> 32n)) };
      if (identity && identity.accountAuthority === 'domain' && !identity.isCachedLogon && !WS.sys.isDC()
        && WS.sec && WS.sec.cacheDomainLogon) {
        try { await WS.sec.cacheDomainLogon(identity, pw.value); }
        catch (cause) { console.warn('Unable to update cached domain logon credentials', cause); }
      }
      recordLogon(4624, accountName, accountDomain, identity);
      msg.textContent = t(identity && identity.isCachedLogon ? 'Welcome (cached credentials)' : 'Welcome');
      // Switch-user fresh logon replaces the locked session; it must
      // not fall into resumeSession() for the previous account.
      WS.session.resume = false;
      startSession(accountName, identity);
      // 4672 after 4624 when the new logon holds sensitive privileges.
      if (WS.sec && WS.sec.writeSpecialLogonEvent) WS.sec.writeSpecialLogonEvent(WS.session);
      if (WS.sys.view().unexpectedShutdown && WS.shell.unexpectedShutdownTracker) setTimeout(() => WS.shell.unexpectedShutdownTracker(), 600);
    };
    pw.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
    name.addEventListener('keydown', e => { if (e.key === 'Enter') pw.focus(); });
    let revealed = false;
    function revealLogin() {
      if (revealed) return;
      revealed = true;
      const nameRow = h('div.pw.user', name);
      const label = h('div.name', defaultUser);
      const other = h('div.other-user', { onClick: () => {
        otherUser = true;
        switchUser = true;
        if (label.style) label.style.display = 'none';
        if (other.style) other.style.display = 'none';
        if (nameRow.style) nameRow.style.display = '';
        name.value = '';
        name.focus();
      } }, lockedUser ? 'Switch user' : 'Other user');
      if (otherUser) { if (label.style) label.style.display = 'none'; if (other.style) other.style.display = 'none'; }
      else if (nameRow.style) nameRow.style.display = 'none';
      paintLogonTo();
      // Membership may resolve after first paint; refresh the chrome so a
      // joined machine never keeps showing a bare local user name.
      refreshLoginChrome = () => {
        label.textContent = defaultUser;
        if (otherUser) {
          if (label.style) label.style.display = 'none';
          if (other.style) other.style.display = 'none';
          if (nameRow.style) nameRow.style.display = '';
        }
        paintLogonTo();
      };
      showOverlay('login',
        h('div.bg', { style: { background: wallpaperStyle(), zIndex: -1, filter: 'blur(20px)' } }),
        h('div.avatar', { html: I.user }), label, nameRow, logonTo,
        h('div.pw', pw, h('button', { onClick: submit, title: 'Submit' }, '→')),
        msg, other,
        h('div.reset', 'Forgot your password? See Credentials above the lab.'));
      setTimeout(() => (domainMember || !otherUser ? pw : name).focus(), 50);
    }
    revealLogin();
  }

  async function resetLab() {
    await WS.ui.msgbox({ title: 'Reset lab', icon: 'warning', message: 'Lab recovery is managed by the AD Lab Host. The Machine cannot reset the shared directory.' });
  }

  /** Tear down everything that belongs to a logon session: windows (with
   *  their terminal input, history and Explorer views), open dialogs and
   *  the Explorer clipboard. Nothing of one account may surface in the
   *  next account's session. */
  function teardownSession() {
    closeFlyouts();
    WS.wm.closeAll();
    const dialogs = document.getElementById('dialogs');
    if (dialogs) dialogs.replaceChildren();
    if (WS.explorer && WS.explorer.clearClipboard) WS.explorer.clearClipboard();
  }

  function startSession(user, identity = null) {
    const sessionIdentity = identity ? { ...identity } : null;
    // A different account signing in gets a clean desktop, even if the
    // previous session was only locked or its windows were left open.
    const prevSid = WS.session && WS.session.principalSid;
    const nextSid = sessionIdentity && sessionIdentity.principalSid;
    if (prevSid && nextSid && prevSid.toLowerCase() !== nextSid.toLowerCase()) teardownSession();
    WS.session = { loggedIn: true, user,
      domain: sessionIdentity && sessionIdentity.accountAuthority === 'local' ? WS.sys.view().computerName
        : sessionIdentity && sessionIdentity.domain || WS.sys.view().domain || WS.sys.view().computerName,
      logonTime: new Date().toISOString(), ...sessionIdentity };
    if (WS.sec && typeof WS.sec.createUacTokenPair === 'function') {
      WS.session.uac = WS.sec.createUacTokenPair(WS.session);
      if (!WS.session.uac && sessionIdentity) throw new Error('The authenticated logon has no access token.');
      if (WS.session.uac) {
        const token = WS.session.uac.currentToken;
        WS.session.principalSid = token.principalSid;
        WS.session.authenticationId = token.authenticationId;
        WS.session.tokenSids = token.tokenSids;
      }
    }
    clearOverlay();
    if (WS.fs && WS.fs.ensureProfile) WS.fs.ensureProfile(user);
    if (WS.personal) WS.personal.apply();
    if (WS.proc) WS.proc.onLogon();
    const shellUp = !WS.proc || WS.proc.explorerRunning();
    document.getElementById('taskbar').style.display = shellUp ? '' : 'none';
    // User policy is processed at sign-in via the authoritative Host Directory.
    if (WS.directory?.refreshPolicies) WS.directory.refreshPolicies({ target: 'user' })
      .catch(error => console.error('User Group Policy processing failed at sign-in', error));
    if (shellUp) { renderDesktop(); renderTaskbar(); }
    // Server Manager opens at sign-in, as on a real server (unless its Properties or Group Policy say not to)
    if (serverDesktop() && !WS.store.desktopPreferences('servermanager')?.noAutoStart
      && !gpOn('computer', 'DoNotOpenAtLogon')) WS.apps.launch('servermanager');
  }

  /** Unlocking: the session and its windows are still there, so this is not a new logon. */
  function resumeSession() {
    WS.session.loggedIn = true;
    WS.session.resume = false;
    clearOverlay();
    const shellUp = !WS.proc || WS.proc.explorerRunning();
    document.getElementById('taskbar').style.display = shellUp ? '' : 'none';
    if (shellUp) { renderDesktop(); renderTaskbar(); }
  }

  /* ---------------- desktop ---------------- */
  /** The signed-in user's own Desktop folder; another account's desktop
   *  files never show in this session. */
  const desktopPath = () => `C:\\Users\\${(WS.session && (WS.session.principalName || WS.session.user)) || 'Administrator'}\\Desktop`;
  const TEXT_FILE = /\.(txt|log|ini|ps1|bat|cmd|csv|xml|json|md|cfg|inf)$/i;
  function desktopFiles() {
    let list = [];
    try { list = WS.fs.list(desktopPath()); } catch (e) { list = []; }
    const by = WS.personal ? WS.personal.get().desktop.sortBy : 'name';
    const cmp = { name: () => 0, size: (a, b) => a.size - b.size, type: (a, b) => (a.type === b.type ? a.extension.localeCompare(b.extension) : a.type === 'dir' ? -1 : 1), modified: (a, b) => new Date(a.modified) - new Date(b.modified) }[by] || (() => 0);
    return list.slice().sort((a, b) => cmp(a, b) || a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  }
  function iconForFile(f) { return f.type === 'dir' ? I.folder : TEXT_FILE.test(f.name) ? I.fileText : /\.(exe|msc)$/i.test(f.name) ? I.fileExe : I.file; }
  function openPath(path) {
    const r = WS.term && WS.term.resolveLaunch ? WS.term.resolveLaunch(`"${path}"`) : null;
    if (r) WS.term.launchResolved(r);
    else WS.ui.msgbox({ title: path.split('\\').pop(), icon: 'info', message: 'There is no app associated with this file in the lab simulator.' });
  }

  function renderDesktop() {
    const icons = U.clear(document.getElementById('desktop-icons'));
    const prefs = WS.personal ? WS.personal.get().desktop : { showIcons: true, iconSize: 'medium' };
    icons.dataset.size = prefs.iconSize;
    icons.style.display = prefs.showIcons ? '' : 'none';
    // double-click or Enter opens; right-click gives the icon's own menu with Open in bold, as on Windows
    const add = (icon, label, open, extra = () => [], file) => {
      const el = h('div.desk-icon', { dataset: { name: label } }, h('span.desk-glyph', { html: icon }), h('span.desk-label', label));
      el.tabIndex = -1;
      const select = () => { icons.querySelectorAll('.sel').forEach(x => x.classList.remove('sel')); el.classList.add('sel'); el.focus({ preventScroll: true }); };
      el.addEventListener('click', select);
      el.addEventListener('dblclick', () => { select(); open(); });
      el.addEventListener('keydown', e => {
        if (e.target !== el) return;
        if (e.key === 'Enter') { e.preventDefault(); open(); }
        if (file && e.key === 'F2') { e.preventDefault(); renameIcon(el, file); }
        if (file && e.key === 'Delete') { e.preventDefault(); deleteFile(file); }
      });
      WS.ui.bindContextMenu(el, e => {
        select();
        WS.ui.contextMenu(e.clientX, e.clientY, [{ label: '&Open', default: true, action: open }, ...extra()]);
      });
      icons.appendChild(el);
      return el;
    };
    if (!gpOn('user', 'NoDesktop')) {
      if (!gpOn('user', 'NoRecycleBinIcon')) add(I.recycle, 'Recycle Bin', () => WS.apps.launch('explorer', { path: 'Recycle Bin' }), () => [
        { separator: true }, { label: 'Empty Recycle &Bin', disabled: !WS.fs.recycleBin().length, action: emptyRecycleBin }
      ]);
      for (const f of desktopFiles()) {
        add(iconForFile(f), f.name, () => openPath(f.path), () => [
          f.type === 'dir' ? null : { label: '&Edit', action: () => TEXT_FILE.test(f.name) ? WS.apps.launch('notepad', { path: f.path }) : openPath(f.path) },
          { separator: true },
          { label: 'Rena&me', action: () => renameIcon(icons.querySelector(`.desk-icon[data-name="${CSS.escape(f.name)}"]`), f) },
          { label: '&Delete', action: () => deleteFile(f) },
          { separator: true },
          { label: 'P&roperties', action: () => WS.apps.launch('explorer', { path: desktopPath() }) }
        ], f);
      }
    }
    const s = WS.sys.view();
    /* The watermark names this machine's OS, so it follows the machine
       kind / OS profile, not just s.edition: the system model's default
       edition is the Server one for every machine, which put "Windows
       Server 2025 Datacenter Evaluation" on the WS01 workstation. An
       edition that agrees with the machine kind is used as-is (a preset
       may set a client edition explicitly); a contradicting one is not. */
    const machine = WS.kvm && WS.kvm.machine ? WS.kvm.machine() : null;
    const kind = (machine && machine.kind) || (WS.runtime && WS.runtime.initPayload && WS.runtime.initPayload.machineKind);
    const profile = machine && machine.osProfileId;
    const workstation = kind === 'windows-workstation' || /workstation|windows-11|windows-10/.test(profile || '');
    const edition = workstation
      ? (s.edition && !/server/i.test(s.edition) ? s.edition : 'Windows 11 Pro')
      : (s.edition || 'Windows Server 2025 Datacenter Evaluation');
    document.getElementById('watermark').innerHTML =
      `${U.esc(edition)}<br>Windows License valid for 180 days<br>Build ${U.esc(s.build)}.ge_release (Lab Simulator)`;
    if (WS.personal) WS.personal.apply();
  }

  /** In-place rename on the desktop, as Explorer does (Enter commits, Esc cancels). */
  function renameIcon(el, f) {
    if (!el) return;
    const label = el.querySelector('.desk-label');
    const input = h('input.desk-rename', { value: f.name, spellcheck: false });
    label.replaceWith(input);
    const dot = f.type === 'dir' ? -1 : f.name.lastIndexOf('.');
    setTimeout(() => { input.focus(); input.setSelectionRange(0, dot > 0 ? dot : f.name.length); }, 10);
    let done = false;
    const commit = async keep => {
      if (done) return;
      done = true;
      const n = input.value.trim();
      if (keep && n && n !== f.name) {
        if (/[\\/:*?"<>|]/.test(n)) { await WS.ui.msgbox({ title: 'Rename', icon: 'error', message: 'A file name can\u2019t contain any of the following characters:\n\\ / : * ? " < > |' }); }
        else if (WS.fs.exists(desktopPath() + '\\' + n)) { await WS.ui.msgbox({ title: 'Rename', icon: 'error', message: t(`There is already a ${f.type === 'dir' ? 'folder' : 'file'} with the same name in this location.`) }); }
        else { try { WS.fs.rename(f.path, n); } catch (e) { await WS.ui.msgbox({ title: 'Rename', icon: 'error', message: e.message }); } }
      }
      renderDesktop();
    };
    input.addEventListener('keydown', e => { e.stopPropagation(); if (e.key === 'Enter') commit(true); if (e.key === 'Escape') commit(false); });
    input.addEventListener('blur', () => commit(true));
    input.addEventListener('dblclick', e => e.stopPropagation());
  }
  async function deleteFile(f) {
    try { WS.fs.recycle(f.path); } catch (e) { await WS.ui.msgbox({ title: 'Delete File', icon: 'error', message: e.message }); }
    renderDesktop();
  }
  /** New > Folder / Text Document on the desktop: "New folder", "New folder (2)"..., then rename in place. */
  function desktopNew(kind) {
    try { WS.fs.mkdir(desktopPath(), null, { existOk: true }); } catch (e) { /* profile folder always exists */ }
    const base = kind === 'dir' ? 'New folder' : 'New Text Document', ext = kind === 'dir' ? '' : '.txt';
    let name = base + ext;
    for (let i = 2; WS.fs.exists(desktopPath() + '\\' + name); i++) name = `${base} (${i})${ext}`;
    try { if (kind === 'dir') WS.fs.mkdir(desktopPath() + '\\' + name); else WS.fs.writeFile(desktopPath() + '\\' + name, ''); } catch (e) { WS.ui.msgbox({ title: 'Desktop', icon: 'error', message: e.message }); return null; }
    renderDesktop();
    const el = document.querySelector(`#desktop-icons .desk-icon[data-name="${CSS.escape(name)}"]`);
    if (el) renameIcon(el, WS.fs.stat(desktopPath() + '\\' + name));
    return name;
  }

  /** The desktop's Empty Recycle Bin: the same confirmation File Explorer shows. */
  async function emptyRecycleBin() {
    const items = WS.fs.recycleBin();
    if (!items.length) return false;
    const q = items.length === 1 ? t(`Are you sure you want to permanently delete this ${items[0].type === 'dir' ? 'folder' : 'file'}?`) : t('Are you sure you want to permanently delete these {count} items?').replace('{count}', items.length);
    if ((await WS.ui.msgbox({ title: items.length === 1 ? 'Delete File' : 'Delete Multiple Items', icon: 'warning', message: q, buttons: ['Yes', 'No'] })) !== 'Yes') return false;
    WS.fs.emptyRecycle();
    return true;
  }
  // clicking empty desktop clears the icon selection
  document.addEventListener('pointerdown', e => {
    if (!e.target.closest('.desk-icon') && e.target.closest('#desktop') && !e.target.closest('.win')) document.querySelectorAll('#desktop-icons .sel').forEach(x => x.classList.remove('sel'));
  });
  // files created on the Desktop elsewhere (Explorer, PowerShell, Notepad) show up
  WS.store.on('change:fs', () => { if (WS.session && WS.session.loggedIn && !document.querySelector('.desk-rename')) renderDesktop(); });

  /* ---------------- taskbar ---------------- */
  function serverDesktop() {
    const kind = WS.runtime.initPayload.machineKind;
    return !kind || kind === 'windows-server';
  }
  const pinnedApps = apps => serverDesktop() ? ['servermanager', ...apps] : apps;
  const PINNED = pinnedApps(['explorer', 'powershell']);
  let clockTimer = null;

  /* Auto-hide reveal by pointer coordinates, not by hovering the 3px
     sliver: a fast sweep can jump clean over 3px between pointer
     samples, so the trigger is the bottom 10px band of the guest
     screen, plus the segment between the previous and current sample
     crossing that band, plus exiting through the bottom edge (the
     sample after a fast exit lands outside the guest and never reaches
     us; pointerleave still reports the crossing point). Once up, the
     bar stays while the pointer is over the bar's own height; leaving
     that area starts the 300ms grace delay before it slides away. */
  function hookTaskbarReveal(tb) {
    const screen = document.getElementById('screen');
    if (!screen || screen.dataset.tbRevealHooked) return;
    screen.dataset.tbRevealHooked = '1';
    const ZONE = 10; // px from the guest bottom edge that reveals the bar
    let prev = null, hideTimer = null, last = null;
    const reveal = () => {
      clearTimeout(hideTimer); hideTimer = null;
      tb.classList.add('tb-revealed');
    };
    // Pointer resting in the trigger band (or on the bar, or a few px
    // past the bottom edge) holds the bar up, same as hovering the bar.
    // A stationary pointer fires no pointermove, so the hide timer must
    // re-check the last known position instead of hiding blindly --
    // otherwise parking on the edge reveals, then hides ~1s later and
    // never re-reveals until the pointer moves again.
    const holding = () => {
      if (!last) return false;
      const r = screen.getBoundingClientRect();
      const fromBottom = r.bottom - last.y;
      return last.x >= r.left && last.x <= r.right &&
        fromBottom <= Math.max(ZONE, tb.offsetHeight) && fromBottom >= -ZONE;
    };
    const scheduleHide = () => {
      if (hideTimer || !tb.classList.contains('tb-revealed')) return;
      hideTimer = setTimeout(() => {
        hideTimer = null;
        if (!holding()) tb.classList.remove('tb-revealed');
      }, 300);
    };
    document.addEventListener('pointermove', e => {
      const r = screen.getBoundingClientRect();
      const inX = e.clientX >= r.left && e.clientX <= r.right;
      const fromBottom = r.bottom - e.clientY;
      // Segment prev->current crossing the trigger band counts, even if
      // neither sample landed inside it (fast up/down sweeps).
      const crossed = prev && inX && prev.x >= r.left && prev.x <= r.right &&
        r.bottom - prev.y > ZONE && fromBottom <= ZONE;
      prev = { x: e.clientX, y: e.clientY };
      last = prev;
      if (!inX) return scheduleHide();
      if (fromBottom < -ZONE) return scheduleHide();
      if (fromBottom <= ZONE || crossed) return reveal();
      if (fromBottom <= tb.offsetHeight) { clearTimeout(hideTimer); hideTimer = null; return; }
      scheduleHide();
    }, { passive: true });
    // Fast exit through the bottom edge: reveal, then let the grace
    // delay take it away again if the pointer does not come back.
    // If it parks on the edge instead, holding() keeps the bar up.
    screen.addEventListener('pointerleave', e => {
      const r = screen.getBoundingClientRect();
      prev = null;
      last = { x: e.clientX, y: e.clientY };
      if (e.clientY >= r.bottom - ZONE && e.clientX >= r.left && e.clientX <= r.right) {
        reveal(); scheduleHide();
      } else scheduleHide();
    });
  }

  function renderTaskbar() {
    const tb = U.clear(document.getElementById('taskbar'));
    hookTaskbarReveal(tb);
    const p = WS.personal ? WS.personal.get() : { taskbarSearch: 'box' };
    const main = h('div.tb-main');
    const startBtn = h('button.tb-btn.tb-start', { html: I.winlogo, title: 'Start', onClick: e => { e.stopPropagation(); toggleStart(); } });
    // right-clicking Start is the Win+X menu
    startBtn.addEventListener('contextmenu', e => { e.preventDefault(); e.stopPropagation(); if (WS.shell.winX) WS.shell.winX(startBtn); });
    main.appendChild(startBtn);
    const openSearch = e => { e.stopPropagation(); toggleStart(); };
    if (p.taskbarSearch === 'box') main.appendChild(h('div.tb-search', { html: I.search, onClick: openSearch }, 'Search'));
    else if (p.taskbarSearch === 'label') main.appendChild(h('button.tb-searchbtn', { html: I.search, title: 'Search', onClick: openSearch }, h('span', 'Search')));
    else if (p.taskbarSearch === 'icon') main.appendChild(h('button.tb-btn.tb-searchicon', { html: I.search, title: 'Search', onClick: openSearch }));
    const appsEl = h('div.tb-apps');
    main.appendChild(appsEl);
    tb.appendChild(main);
    tb.appendChild(h('div.tb-spacer'));
    const clock = h('div.tb-clock');
    const volIcon = h('span', { html: I.vol, title: 'Speakers: 50%' });
    const netIcon = h('span', { html: I.net, title: 'Network',
      // the tooltip shows the network and its access, as Windows does; right-click offers diagnostics
      onMouseenter: e => { if (WS.ncpa) { const a = WS.net.adapter(); e.currentTarget.title = `${WS.ncpa.networkName(a)}\n${WS.ncpa.connectivity(a)}`; } },
      onContextmenu: e => {
        e.preventDefault(); e.stopPropagation();
        WS.ui.contextMenu(e.clientX, e.clientY, [
          { label: '&Diagnose network problems', action: () => WS.ncpa && WS.ncpa.diagnose(WS.net.adapter().name) },
          { label: '&Network and Internet settings', action: () => WS.apps.launch('settings', { page: 'network' }) }
        ]);
      } });
    volIcon.addEventListener('contextmenu', e => {
      e.preventDefault(); e.stopPropagation();
      WS.ui.contextMenu(e.clientX, e.clientY, [{ label: 'Open volume mi&xer', action: () => WS.apps.launch('settings', { page: 'sound' }) }, { label: '&Sound settings', action: () => WS.apps.launch('settings', { page: 'sound' }) }]);
    });
    const quick = h('div.tray-item.tray-quick', { title: '', onClick: e => { e.stopPropagation(); if (WS.shell.quickSettings) WS.shell.quickSettings(); } }, netIcon, volIcon);
    const bell = h('span.tray-bell');
    const clockBtn = h('div.tray-item.tray-clock', { onClick: e => { e.stopPropagation(); if (WS.shell.notificationCenter) WS.shell.notificationCenter(); } }, clock, bell);
    const langBtn = h('div.tray-item.tray-lang', { title: 'Language / 语言', onClick: e => { e.stopPropagation(); if (WS.i18n) WS.i18n.toggle(); } }, WS.i18n && WS.i18n.lang() === 'zh' ? '中' : 'EN');
    tb.appendChild(h('div.tb-tray', langBtn, quick, clockBtn,
      h('div.tb-showdesk', { title: 'Show desktop', onClick: e => { e.stopPropagation(); showDesktop(); } })));
    const tick = () => {
      const d = now();
      clock.innerHTML = `${U.fmtTime(d)}<br>${U.fmtDate(d)}`;
      clockBtn.title = U.fmtLongDate(d);
      const pr = WS.personal ? WS.personal.get() : {};
      const unread = WS.shell.unreadCount ? WS.shell.unreadCount() : 0;
      bell.className = 'tray-bell' + (pr.dnd ? ' dnd' : unread ? ' unread' : '');
      bell.innerHTML = pr.dnd ? BELL_Z : unread ? `<b>${unread}</b>` : '';
      const muted = WS.shell.volume ? WS.shell.volume().muted : false;
      volIcon.innerHTML = muted ? VOL_MUTED : I.vol;
      volIcon.title = t(muted ? 'Speakers: Muted' : `Speakers: ${WS.shell.volume ? WS.shell.volume().level : 50}%`);
    };
    tick();
    clearInterval(clockTimer);
    clockTimer = setInterval(tick, 5000);
    trayTick = tick;

    const renderApps = () => {
      U.clear(appsEl);
      const running = [...new Set(WS.wm.windows.map(w => w.app))];
      const ids = [...PINNED, ...running.filter(a => !PINNED.includes(a))];
      for (const id of ids) {
        const app = WS.apps.get(id);
        const wins = WS.wm.windows.filter(w => w.app === id);
        const icon = app ? app.icon : (wins[0] && wins[0].icon) || I.info;
        const active = WS.wm.active && WS.wm.active.app === id;
        const btn = h('button.tb-btn' + (active ? '.active-app' : ''), { html: icon, title: app ? app.name : (wins[0] && wins[0].title), dataset: { app: id } });
        if (wins.length) btn.appendChild(h('span.ind'));
        btn.addEventListener('click', () => {
          if (!wins.length) return WS.apps.launch(id);
          const w = wins[wins.length - 1];
          if (WS.wm.active === w && !w.minimized) w.minimize(); else w.restore();
        });
        if (app) WS.ui.bindContextMenu(btn, e => appContextMenu(e, id));
        appsEl.appendChild(btn);
      }
    };
    taskbarApps = renderApps;
    if (!taskbarHooked) { taskbarHooked = true; WS.wm.on(() => taskbarApps && taskbarApps()); }
    renderApps();
    // right-clicking empty taskbar space: Task Manager and Taskbar settings, as on Windows 11
    tb.oncontextmenu = e => {
      if (e.target.closest('.tb-btn, .tray-item')) return;
      e.preventDefault(); e.stopPropagation();
      WS.ui.contextMenu(e.clientX, e.clientY, [
        { label: 'Task Manager', disabled: !!restricted('taskmgr'), action: () => WS.apps.launch('taskmgr') }, // greyed by Remove Task Manager
        { label: 'Taskbar settings', action: () => WS.apps.launch('settings', { page: 'taskbar' }) }
      ]);
    };
  }
  let taskbarApps = null, taskbarHooked = false, trayTick = null;
  const BELL_Z = '<svg viewBox="0 0 16 16"><path d="M8 2a4 4 0 0 0-4 4v3L2.5 11.5h11L12 9V6a4 4 0 0 0-4-4zM6.5 13a1.5 1.5 0 0 0 3 0" fill="none" stroke="currentColor"/><path d="M10 1.5h3l-3 3h3" fill="none" stroke="currentColor" stroke-width=".9"/></svg>';
  const VOL_MUTED = '<svg viewBox="0 0 16 16"><path d="M2 6h3l4-3v10L5 10H2z" fill="none" stroke="currentColor"/><path d="M11 6l4 4M15 6l-4 4" stroke="currentColor"/></svg>';
  /** Repaint the tray (bell, volume) after a flyout changes something. */
  function refreshTray() { if (trayTick && WS.session.loggedIn) trayTick(); }
  // taskbar alignment and search are preferences: repaint when they change
  WS.store.on('change:personal', () => { if (WS.session && WS.session.loggedIn && (!WS.proc || WS.proc.explorerRunning())) { renderTaskbar(); renderDesktop(); } });

  /** Show desktop (the sliver at the right end of the taskbar, Win+D): minimize everything, then put it back. */
  let shownDesktop = null;
  function showDesktop() {
    const visible = WS.wm.windows.filter(w => !w.minimized);
    if (visible.length) { shownDesktop = visible; visible.forEach(w => w.minimize()); }
    else if (shownDesktop) { const list = shownDesktop; shownDesktop = null; list.filter(w => WS.wm.windows.includes(w)).forEach(w => w.restore()); }
  }

  /* ---------------- explorer.exe ended / restarted (Task Manager, taskkill, Stop-Process) ---------------- */
  function explorerEnded() {
    closeFlyouts();
    document.getElementById('taskbar').style.display = 'none';
    U.clear(document.getElementById('desktop-icons'));
  }
  function explorerStarted() {
    if (!WS.session.loggedIn) return;
    document.getElementById('taskbar').style.display = '';
    renderDesktop();
    renderTaskbar();
  }

  /* ---------------- bug check (a critical process was ended) ---------------- */
  async function bugcheck(stopCode) {
    closeFlyouts();
    teardownSession();
    WS.session.loggedIn = false;
    if (WS.proc) WS.proc.onLogoff();
    document.getElementById('taskbar').style.display = 'none';
    const pct = h('div.bsod-pct', '0% complete');
    showOverlay('bsod',
      h('div.bsod-body',
        h('div.bsod-face', ':('),
        h('div.bsod-msg', 'Your device ran into a problem and needs to restart. We\u2019re just collecting some error info, and then we\u2019ll restart for you.'),
        pct,
        h('div.bsod-more',
          h('div.bsod-qr', { html: qrSvg() }),
          h('div',
            h('div', 'For more information about this issue and possible fixes, visit https://www.windows.com/stopcode'),
            h('div.bsod-gap', 'If you call a support person, give them this info:'),
            h('div', 'Stop code: ' + stopCode)))));
    for (const n of [0, 20, 45, 70, 100]) { pct.textContent = n + '% complete'; await U.sleep(WS.shell.bugcheckDelay); }
    boot();
  }
  /** A decorative QR-like square (not a real code). */
  function qrSvg() {
    let cells = '';
    for (let y = 0; y < 21; y++) for (let x = 0; x < 21; x++) {
      const finder = (x < 7 && y < 7) || (x > 13 && y < 7) || (x < 7 && y > 13);
      const on = finder ? !((x % 14 === 1 || x % 14 === 5) && y % 14 > 0 && y % 14 < 6 || (y % 14 === 1 || y % 14 === 5) && x % 14 > 0 && x % 14 < 6) : U.hashStr(x + ':' + y) % 3 === 0;
      if (on) cells += `<rect x="${x}" y="${y}" width="1" height="1"/>`;
    }
    return `<svg viewBox="0 0 21 21" fill="#fff" shape-rendering="crispEdges">${cells}</svg>`;
  }

  /* Desktop background menu. */
  function desktopMenu(x, y) {
    const p = WS.personal ? WS.personal.get().desktop : { iconSize: 'medium', sortBy: 'name', showIcons: true, autoArrange: true };
    const setDesk = patch => WS.personal && WS.personal.set({ desktop: patch });
    return WS.ui.contextMenu(x, y, [
      { label: '&View', items: [
        { label: '&Large icons', radio: true, checked: p.iconSize === 'large', action: () => setDesk({ iconSize: 'large' }) },
        { label: '&Medium icons', radio: true, checked: p.iconSize === 'medium', action: () => setDesk({ iconSize: 'medium' }) },
        { label: 'S&mall icons', radio: true, checked: p.iconSize === 'small', action: () => setDesk({ iconSize: 'small' }) },
        { separator: true },
        { label: '&Auto arrange icons', checked: p.autoArrange, action: () => setDesk({ autoArrange: !p.autoArrange }) },
        { label: 'Al&ign icons to grid', checked: true, disabled: true },
        { separator: true },
        { label: 'Show &desktop icons', checked: p.showIcons, action: () => setDesk({ showIcons: !p.showIcons }) }
      ] },
      { label: 'S&ort by', items: [['&Name', 'name'], ['&Size', 'size'], ['Item &type', 'type'], ['&Date modified', 'modified']].map(([label, k]) => ({ label, radio: true, checked: p.sortBy === k, action: () => setDesk({ sortBy: k }) })) },
      { label: 'R&efresh', action: renderDesktop },
      { separator: true },
      { label: 'Ne&w', items: [{ label: '&Folder', icon: I.folder, action: () => desktopNew('dir') }, { separator: true }, { label: 'Text Document', icon: I.fileText, action: () => desktopNew('file') }] },
      { separator: true },
      { label: 'Displa&y settings', action: () => WS.apps.launch('settings', { page: 'display' }) },
      { label: 'Personali&ze', action: () => WS.apps.launch('settings', { page: 'personalization' }) },
      { separator: true },
      { label: 'Open in Terminal', action: () => WS.apps.launch('powershell') }
    ]);
  }
  WS.ui.bindContextMenu(document.getElementById('desktop'), e => {
    if (!WS.session.loggedIn || e.target.closest('.win, input, textarea, [contenteditable]')) return false;
    desktopMenu(e.clientX, e.clientY);
  });

  /* Keyboard: Ctrl+Esc opens Start (the Win key itself usually goes to the host OS); Ctrl+Shift+Esc opens Task Manager;
   * Ctrl+Alt+End is Ctrl+Alt+Del (the Windows Security screen). Win-key shortcuts work where the browser receives them:
   * in fullscreen with keyboard lock (host bar), or on hosts where the Meta key isn't a browser shortcut key (not macOS). */
  const metaAllowed = () => !!document.fullscreenElement || !/Mac|iPhone|iPad/.test(navigator.platform || '');
  let metaAlone = false;
  document.addEventListener('keydown', e => {
    if (!WS.session.loggedIn) return;
    if (e.ctrlKey && e.altKey && (e.key === 'End' || e.key === 'Delete')) { e.preventDefault(); if (WS.shell.secureScreen) WS.shell.secureScreen(); return; }
    if (e.ctrlKey && e.key === 'Escape') {
      e.preventDefault();
      if (e.shiftKey) WS.apps.launch('taskmgr');
      else if (!WS.proc || WS.proc.explorerRunning()) toggleStart();
      return;
    }
    if (e.key === 'Meta' || e.key === 'OS') { metaAlone = true; return; }
    metaAlone = false;
    if (!e.metaKey || !metaAllowed() || (WS.proc && !WS.proc.explorerRunning() && !/^[lL]$/.test(e.key))) return;
    const k = e.key.toLowerCase();
    const map = {
      r: () => WS.shell.run && WS.shell.run(),
      x: () => WS.shell.winX && WS.shell.winX(),
      e: () => WS.apps.launch('explorer'),
      i: () => WS.apps.launch('settings'),
      l: () => !gpOn('user', 'DisableLockWorkstation') && lockSession(),
      d: () => showDesktop(),
      m: () => WS.wm.windows.forEach(w => w.minimize()),
      a: () => WS.shell.quickSettings && WS.shell.quickSettings(),
      n: () => WS.shell.notificationCenter && WS.shell.notificationCenter(),
      s: () => toggleStart(),
      z: () => WS.snap.openLayouts(WS.wm.active, { keys: true }),
      arrowleft: () => WS.snap.key('left'), arrowright: () => WS.snap.key('right'),
      arrowup: () => WS.snap.key('up'), arrowdown: () => WS.snap.key('down')
    };
    if (map[k] && !e.shiftKey) { e.preventDefault(); closeFlyouts(); map[k](); }
  });
  document.addEventListener('keyup', e => {
    if ((e.key === 'Meta' || e.key === 'OS') && metaAlone && WS.session.loggedIn && metaAllowed() && (!WS.proc || WS.proc.explorerRunning())) toggleStart();
    metaAlone = false;
  });

  /* ---------------- Start menu ---------------- */
  function closeFlyouts() { U.clear(document.getElementById('flyouts')); }
  document.addEventListener('pointerdown', e => {
    const fly = document.getElementById('flyouts');
    if (fly && fly.firstChild && !fly.contains(e.target) && !e.target.closest('#taskbar') && !e.target.closest('.menu.ctx')) closeFlyouts();
  });

  /** Right-click menu for an app entry (Start pinned/search, taskbar):
   *  Open, and Run as administrator through the host elevation flow. */
  function appContextMenu(e, id) {
    const app = WS.apps.get(id);
    if (!app) return;
    WS.ui.contextMenu(e.clientX, e.clientY, [
      { label: '&Open', default: true, action: () => { closeFlyouts(); WS.apps.launch(id); } },
      { label: 'Run as &administrator', action: () => { closeFlyouts(); WS.apps.launchElevated(id); } }
    ]);
  }
  const START_PINNED = pinnedApps(['explorer', 'settings', 'powershell', 'taskmgr', 'control', 'notepad', 'eventvwr']);
  function toggleStart() {
    const fly = document.getElementById('flyouts');
    if (fly.querySelector('.start-menu')) return closeFlyouts();
    closeFlyouts();
    const grid = h('div.start-grid');
    const search = h('input', { placeholder: 'Search for apps, settings, and documents' });
    const renderGrid = () => {
      U.clear(grid);
      const q = search.value.trim().toLowerCase();
      // empty search shows the pinned apps; typing searches every registered app (as Start search does)
      const ids = q ? WS.apps.list().filter(a => !a.hidden).map(a => a.id) : START_PINNED;
      for (const id of ids) {
        const app = WS.apps.get(id);
        if (!app || (q && !app.name.toLowerCase().includes(q) && !(app.keywords || []).some(k => k.includes(q)))) continue;
        const tile = h('div.start-app', { html: app.icon, dataset: { app: id }, onClick: () => { closeFlyouts(); WS.apps.launch(id); } }, app.name);
        WS.ui.bindContextMenu(tile, e => appContextMenu(e, id));
        grid.appendChild(tile);
      }
    };
    search.addEventListener('input', renderGrid);
    // Enter in Start search runs what was typed when nothing matches (as Start does for commands like ncpa.cpl)
    search.addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      const first = grid.querySelector('.start-app');
      if (first) { first.click(); return; }
      const r = WS.term && WS.term.resolveLaunch(search.value);
      if (r) { closeFlyouts(); WS.term.launchResolved(r); }
    });
    renderGrid();
    const powerBtn = powerItems().length ? h('div.start-power', { html: I.power, title: 'Power', onClick: e => { e.stopPropagation(); powerMenu(powerBtn); } }) : null;
    const userBtn = h('div.start-user', { onClick: e => { e.stopPropagation(); userMenu(userBtn); } }, h('div.avatar', { html: I.user, style: 'width:32px;height:32px' }), WS.session.user || 'Administrator');
    fly.appendChild(h('div.start-menu',
      h('div.start-search', { html: I.search }, search),
      h('div.start-section', h('h3', 'Pinned'), grid),
      h('div.start-footer', userBtn, powerBtn)));
    setTimeout(() => search.focus(), 30);
  }

  function anchoredMenu(anchor, items, dx = -120) {
    const fly = document.getElementById('flyouts');
    fly.querySelectorAll('.menu').forEach(m => m.remove());
    const r = anchor.getBoundingClientRect();
    const item = (label, fn) => h('div.menu-item', { onClick: () => { closeFlyouts(); fn(); } }, label);
    const els = items.map(([label, fn]) => (label === '-' ? h('div.menu-sep') : item(label, fn)));
    const m = h('div.menu', { style: { left: Math.max(4, r.left + dx) + 'px', bottom: (fly.getBoundingClientRect().bottom - r.top + 6) + 'px' } }, ...els);
    fly.appendChild(m);
    return m;
  }
  function powerMenu(anchor) { return anchoredMenu(anchor, powerItems()); }
  /** Start's account menu: Change account settings, Lock, Sign out (what policy allows). */
  function userMenu(anchor) {
    return anchoredMenu(anchor, [['Change account settings', () => WS.apps.launch('settings', { page: 'yourinfo' })],
      !gpOn('user', 'DisableLockWorkstation') && ['Lock', lockSession], !gpOn('user', 'NoLogoff') && ['Sign out', signOut]].filter(Boolean), 0);
  }

  /** The power menu, minus what user policy removes (Remove Lock Computer, Remove Logoff, Remove ... Shut Down ... commands).
   * Shut down and Restart go through the Shutdown Event Tracker, as on Windows Server. */
  function powerItems() {
    const top = [!gpOn('user', 'DisableLockWorkstation') && ['Lock', lockSession], !gpOn('user', 'NoLogoff') && ['Sign out', signOut]].filter(Boolean);
    const bottom = gpOn('user', 'NoClose') ? [] : [['Shut down', () => requestShutdown(false)], ['Restart', () => requestShutdown(true)]];
    return [...top, ...(top.length && bottom.length ? [['-']] : []), ...bottom];
  }
  /** Ask the Shutdown Event Tracker why, then shut down or restart (Cancel keeps the session). */
  async function requestShutdown(restart) {
    let reason;
    if (WS.shell.shutdownTracker) { reason = await WS.shell.shutdownTracker(restart); if (!reason) return false; }
    shutdown(restart, reason);
    return true;
  }

  /** Lock keeps the session (windows stay open behind the lock screen), as on Windows. */
  function lockSession() {
    closeFlyouts();
    if (WS.session && WS.session.loggedIn && WS.evt && WS.evt.audit) {
      WS.evt.audit(4800, 'Other Logon/Logoff Events', 'The workstation was locked.', [[
        'Logon Information', [
          ['Account Name', WS.session.principalName || WS.session.user],
          ['Account Domain', WS.session.domain],
          ['Security ID', WS.session.principalSid],
          ['Logon ID', formatLogonId(WS.session.authenticationId)]
        ]
      ]]);
    }
    WS.session.loggedIn = false;
    WS.session.resume = true;
    document.getElementById('taskbar').style.display = 'none';
    lock();
  }
  async function signOut() {
    // Directory sign-out is best-effort: a local session must still end
    // even if the directory logout fails. Aborting here left the user
    // signed back into the desktop they just signed out of.
    try { await WS.directory.signOut(); }
    catch (error) {
      if (WS.evt) WS.evt.write('System', { source: 'Winlogon', level: 'Warning',
        message: 'Directory sign-out failed during logoff: ' + error.message });
    }
    if (WS.sec && WS.sec.writeDesktopLogoffEvent) WS.sec.writeDesktopLogoffEvent(WS.session, true);
    teardownSession();
    WS.proc?.onLogoff();
    WS.netuse?.onLogoff();
    WS.session = { loggedIn: false, user: null, domain: null, logonTime: null, resume: false };
    document.getElementById('taskbar').style.display = 'none';
    // Stop at the sign-in screen to choose a user; never auto-logon.
    chooseUserNext = true;
    lock();
  }

  async function shutdown(restart, reason) {
    const machine = WS.kvm.machine();
    closeFlyouts();
    WS.sys.onShutdown(restart, reason);
    WS.store.commitPreferences();
    if (WS.directory?.available()) await WS.directory.signOut();

    teardownSession();
    WS.session.loggedIn = false;
    document.getElementById('taskbar').style.display = 'none';
    showOverlay('boot', h('div.status', restart ? 'Restarting…' : 'Shutting down…'));
    if (restart) await machine.reboot();
    else await machine.shutdown();
  }
  WS.store.on('change:gpresult', () => { if (WS.session && WS.session.loggedIn) renderDesktop(); });
  WS.kvm.lockScreen = () => lockSession();
  WS.kvm.sendCtrlAltDel = () => WS.session.loggedIn ? WS.shell.secureScreen() : login();
  WS.shell = { boot, lock, login, legalNotice, powerItems, restricted, startSession, signOut, lockSession, restart: () => shutdown(true), shutdown: () => shutdown(false), shutdownNow: shutdown, requestShutdown,
    closeFlyouts, resetLab, explorerEnded, explorerStarted, bugcheck, bugcheckDelay: 1500, renderDesktop, renderTaskbar, refreshTray, showDesktop, desktopNew, desktopMenu, toggleStart,
    showOverlay, clearOverlay, desktopPath, gpOn };
})();
