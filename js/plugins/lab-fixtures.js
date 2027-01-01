/* SAM-dependent teaching resources. Durable provisioning runs once per
 * machine. The runtime bindings below are rebuilt on desktop start. */
(function () {
  'use strict';
  const WS = window.WS;
  const BUILTIN_ADMINISTRATORS_SID = 'S-1-5-32-544';
  const system = () => WS.sec.systemIdentity();

  function seedPrivileges() {
    // User rights are SECURITY-owned; seed through the host entry only
    // when no override exists yet (a student edit must survive).
    if (!WS.sec.userRights().SeTimeZonePrivilege)
      WS.sec.updateUserRights({ SeTimeZonePrivilege: ['*S-1-5-32-544', '*S-1-5-19'] });
  }

  function seedLogonTypes({ DEFAULT_LOGON_RIGHT_ASSIGNMENTS }) {
    if (WS.evt && WS.evt.auditSubcategoryMode && WS.evt.auditSubcategoryMode('Logon') === 0)
      WS.evt.setAuditSubcategory('Logon', 3);
    const users = WS.sam && WS.sam.users ? WS.sam.users() : [];
    const byName = n => users.find(u => u.name.toLowerCase() === n);
    const batch = byName('batchstudent'), svc = byName('svcreport'), alice = byName('alice');
    if (!batch || !svc || !alice) throw new Error('Missing SAM principals for ' + WS.context.labId);
    const sec = WS.store.machineDomain('security');
    if (!sec.logonTypesSeeded) {
      const overrides = WS.sec.userRights();
      const update = {};
      const seedRight = (name, sid) => {
        const cur = Array.isArray(overrides[name]) ? overrides[name].slice()
          : (DEFAULT_LOGON_RIGHT_ASSIGNMENTS[name] || []).slice();
        if (!cur.some(x => String(x).replace(/^\*/, '').toLowerCase() === sid.toLowerCase()))
          cur.push('*' + sid);
        update[name] = cur;
      };
      seedRight('SeBatchLogonRight', batch.sid);
      seedRight('SeServiceLogonRight', svc.sid);
      WS.sec.updateUserRights(update);
      sec.logonTypesSeeded = true;
      WS.store.changed('security');
    }
    // Fixture share + report. Share ACL and NTFS DACL both grant
    // alice Read; Administrators keep Full for management.
    const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });
    WS.fs.withIdentitySync(system(), () => {
      WS.fs.mkdir('C:\\WinLab-Logon', null, { existOk: true });
      // Task 6 exports rights.inf here; secedit does not create dirs.
      WS.fs.mkdir('C:\\WinLab', null, { existOk: true });
      WS.fs.mkdir('C:\\WinLab-Logon\\Reports', null, { existOk: true });
      if (!WS.fs.exists('C:\\WinLab-Logon\\Reports\\report.txt'))
        WS.fs.writeFile('C:\\WinLab-Logon\\Reports\\report.txt',
          'WinLab Lab 22 report\r\nRead through the Reports share to observe a Network (type 3) logon.\r\n');
      if (!WS.fs.exists('C:\\WinLab-Logon\\batch.log'))
        WS.fs.writeFile('C:\\WinLab-Logon\\batch.log', '');
      const aces = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F'), ace(alice.sid, 'R')];
      WS.fs.setSecurity('C:\\WinLab-Logon\\Reports', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces });
      WS.fs.setSecurity('C:\\WinLab-Logon\\Reports\\report.txt', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces });
      const batchAces = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F'),
        ace(batch.sid, 'M'), ace(svc.sid, 'RX'), ace('S-1-5-32-545', 'R')];
      WS.fs.setSecurity('C:\\WinLab-Logon', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: batchAces });
      WS.fs.setSecurity('C:\\WinLab-Logon\\batch.log', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: batchAces });
    });
    if (WS.smb && !WS.smb.get('Reports')) {
      WS.smb.newShare({ name: 'Reports', path: 'C:\\WinLab-Logon\\Reports',
        description: 'WinLab Lab 22 read-only reports',
        access: [{ account: 'WS01\\alice', right: 'Read', type: 'Allow' },
          { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] });
    }
  }

  function seedLogonSession() {
    if (WS.evt && WS.evt.auditSubcategoryMode) {
      if (WS.evt.auditSubcategoryMode('Logon') === 0) WS.evt.setAuditSubcategory('Logon', 3);
      if (WS.evt.auditSubcategoryMode('Logoff') === 0)
        WS.evt.setAuditSubcategory('Logoff', 1);
    }
    const alice = WS.sam && WS.sam.users ? WS.sam.users().find(u => u.name.toLowerCase() === 'alice') : null;
    if (!alice) throw new Error('Missing SAM principals for ' + WS.context.labId);
    const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: false, ci: false, inherited: false });
    const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
    WS.fs.withIdentitySync(system(), () => {
      WS.fs.mkdir('C:\\WinLab-Session', null, { existOk: true });
      if (!WS.fs.exists('C:\\WinLab-Session\\UserScope.txt'))
        WS.fs.writeFile('C:\\WinLab-Session\\UserScope.txt',
          'UserScope: granted to the alice user SID; every alice logon can read this.\r\n');
      if (!WS.fs.exists('C:\\WinLab-Session\\LogonScope.txt'))
        WS.fs.writeFile('C:\\WinLab-Session\\LogonScope.txt',
          'LogonScope: granted only to the original alice logon SID.\r\n');
      WS.fs.setSecurity('C:\\WinLab-Session', null, { owner: BUILTIN_ADMINISTRATORS_SID,
        protected: true, aces: [...mgmt, { sid: 'S-1-5-32-545', type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }] });
      WS.fs.setSecurity('C:\\WinLab-Session\\UserScope.txt', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: [...mgmt, ace(alice.sid, 'R')] });
      WS.fs.setSecurity('C:\\WinLab-Session\\LogonScope.txt', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
          aces: mgmt });
    });
  }

  function seedImpersonation({ IMP_REPORT, IMP_EXE }) {
    const alice = WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
    const bob = WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    const doc = WS.sam.users().find(u => u.name.toLowerCase() === 'docservice');
    const admin = WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
    if (!alice || !bob || !doc || !admin) throw new Error('Missing SAM principals for ' + WS.context.labId);
    const ace = (sid, rights, oi, ci) => ({ sid, type: 'allow', rights,
      oi: !!oi, ci: !!ci, inherited: false });
    const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
    WS.fs.withIdentitySync(system(), () => {
      WS.fs.mkdir('C:\\WinLab-Impersonation', null, { existOk: true });
      if (!WS.fs.exists(IMP_REPORT))
        WS.fs.writeFile(IMP_REPORT, 'WinLab impersonation report: alice and DocService may read; bob may not.\r\n');
      if (!WS.fs.exists(IMP_EXE))
        WS.fs.writeFile(IMP_EXE, 'WinLab teaching document service.\r\n');
      WS.fs.setSecurity('C:\\WinLab-Impersonation', null, { owner: admin.sid, protected: true,
        aces: [...mgmt, ace('S-1-5-32-545', 'RX', true, true)] });
      WS.fs.setSecurity(IMP_REPORT, null, { owner: admin.sid, protected: true,
        aces: [...mgmt, ace(alice.sid, 'R'), ace(doc.sid, 'R')],
        saclProtected: true,
        sacl: [
          { sid: alice.sid, type: 'success', rights: 'RD', oi: false, ci: false, inherited: false },
          { sid: bob.sid, type: 'failure', rights: 'RD', oi: false, ci: false, inherited: false },
          { sid: doc.sid, type: 'success', rights: 'RD', oi: false, ci: false, inherited: false }
        ] });
      WS.fs.setSecurity(IMP_EXE, null, { owner: admin.sid, protected: true,
        aces: [...mgmt, ace('S-1-5-32-545', 'RX')] });
    });
    if (WS.evt && WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 3);
  }

  /** Lab 29/30: per-machine remote-access fixtures. WS01 is the client,
   * SERVER01 the RDP/WinRM target, FILE01 (Lab 30) the second-hop share.
   * Config lives in the machine 'remote.config' extension shared with
   * the host protocol handler; services/firewall/groups are the real
   * machine state the student inspects and changes. */
  function seedRemote() {
    const name = WS.sys.name.toUpperCase();
    if (WS.evt && WS.evt.setAuditSubcategory) {
      WS.evt.setAuditSubcategory('Logon', 3);
      WS.evt.setAuditSubcategory('Logoff', 1);
    }
    if (WS.fw && WS.fw.setNetworkCategory) WS.fw.setNetworkCategory('Private');
    const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });
    const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
    const user = n => WS.sam && WS.sam.users
      ? WS.sam.users().find(u => u.name.toLowerCase() === n) : null;
    if (name === 'WS01') {
      WS.fs.withIdentitySync(system(), () => {
        WS.fs.mkdir('C:\\WinLab-Redirect', null, { existOk: true });
        if (!WS.fs.exists('C:\\WinLab-Redirect\\hello.txt'))
          WS.fs.writeFile('C:\\WinLab-Redirect\\hello.txt',
            'WinLab redirection teaching file from WS01 drive T:\\r\\n');
      });
      if (WS.remote) WS.remote.updateConfig({
        winrm: { ...WS.remote.config().winrm, trustedHosts: '' } });
      return;
    }
    if (name === 'FILE01') {
      const shareUser = user('shareuser');
      if (!shareUser) throw new Error('Missing SAM principals for ' + WS.context.labId);
      WS.fs.withIdentitySync(system(), () => {
        WS.fs.mkdir('C:\\Share\\Public', null, { existOk: true });
        if (!WS.fs.exists('C:\\Share\\Public\\hello.txt'))
          WS.fs.writeFile('C:\\Share\\Public\\hello.txt',
            'WinLab FILE01 public teaching file.\\r\\n');
        WS.fs.setSecurity('C:\\Share', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
            aces: [...mgmt, ace(shareUser.sid, 'RX')] });
        WS.fs.setSecurity('C:\\Share\\Public', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
            aces: [...mgmt, ace(shareUser.sid, 'RX')] });
        WS.fs.setSecurity('C:\\Share\\Public\\hello.txt', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
            aces: [...mgmt, ace(shareUser.sid, 'R')] });
      });
      if (WS.smb && !WS.smb.get('Public')) {
        WS.smb.newShare({ name: 'Public', path: 'C:\\Share\\Public',
          description: 'WinLab Lab 30 second-hop teaching share',
          access: [{ account: 'FILE01\\shareuser', right: 'Read', type: 'Allow' },
            { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] });
      }
      if (WS.fw) WS.fw.setGroupEnabled('File and Printer Sharing', true);
      return;
    }
    // SERVER01
    const alice = user('alice');
    if (!alice) throw new Error('Missing SAM principals for ' + WS.context.labId);
    WS.fs.withIdentitySync(system(), () => {
      WS.fs.mkdir('C:\\WinLab-Remote', null, { existOk: true });
      WS.fs.mkdir('C:\\Users\\alice', null, { existOk: true });
      WS.fs.setSecurity('C:\\Users\\alice', null,
        { owner: alice.sid, protected: true, aces: [...mgmt, ace(alice.sid, 'M')] });
      WS.fs.setSecurity('C:\\WinLab-Remote', null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
          aces: [...mgmt, ace('S-1-5-32-545', 'RX')] });
    });
    if (WS.context.labId === 'windows-rdp') {
      if (WS.sys.setRemoteDesktop) WS.sys.setRemoteDesktop(true, true);
      if (WS.remote) WS.remote.updateConfig({
        rdp: { enabled: true, nla: true, redirectionAllowed: true, securityLayer: 2 } });
    } else {
      if (WS.fw && !WS.fw.find('WINRM-HTTPS-In-TCP').length) {
        WS.fw.newRule({ name: 'WINRM-HTTPS-In-TCP',
          displayName: 'Windows Remote Management (HTTPS-In)',
          group: 'Windows Remote Management', direction: 'Inbound',
          protocol: 'TCP', localPort: '5986', profile: 'Any', enabled: true });
      }
      if (WS.remote) {
        const cfg = WS.remote.config();
        WS.remote.updateConfig({ winrm: { ...cfg.winrm,
          listeners: cfg.winrm.listeners.map(l => ({ ...l,
            hostname: l.transport === 'HTTPS' ? 'SERVER01' : l.hostname,
            enabled: l.transport === 'HTTPS' })) } });
      }
    }
    if (WS.remote) WS.remote.publish();
  }

  function bindLogonScope(auth, previousAuth) {
    const sec = WS.store.machineDomain('security');
    if (sec.logonScopeBound && !previousAuth) return;
    const path = 'C:\\WinLab-Session\\LogonScope.txt';
    const logonSid = a => 'S-1-5-5-' + (a.highPart >>> 0) + '-' + (a.lowPart >>> 0);
    WS.fs.withIdentitySync(system(), () => {
      if (!WS.fs.exists(path)) return;
      // Rebind after the original logon ended: drop its logon-SID ACE
      // so only the new original logon can read LogonScope.txt.
      if (previousAuth) WS.fs.removeAccess(path, null, logonSid(previousAuth), 'allow');
      WS.fs.grantAccess(path, null, logonSid(auth), 'R');
      sec.logonScopeBound = true;
      WS.store.changed('security');
    });
  }

  /** Lab 05 Task 9 fixture: three pre-started test processes (two shells
   * with different command lines, one under bob), seeded once per boot
   * on first logon. Their tokens are built from the real SAM SIDs. */
  function onLogon(runtime, spawn) {
    if (runtime.fixtureSeeded) return;
    if (!WS.context || WS.context.labId !== 'windows-processes') return;
    runtime.fixtureSeeded = true;
    const mk = (name, title) => {
      const identity = WS.sec.samLogonIdentity(name);
      if (!identity) return;
      spawn({ image: 'cmd.exe', cmdLine: `cmd.exe /d /k title ${title}`, title,
        identity, user: name, fixture: true, parentPid: null });
    };
    mk('alice', 'WinLab-Review-1');
    mk('alice', 'WinLab-Review-2');
    mk('bob', 'WinLab-Review-3');
  }


  const seeds = new Map([
    ['windows-privileges', seedPrivileges],
    ['windows-logon-types', seedLogonTypes],
    ['windows-logon-session', seedLogonSession],
    ['windows-impersonation', seedImpersonation],
    ['windows-rdp', seedRemote],
    ['windows-winrm', seedRemote]
  ]);

  function initialize(context) {
    const id = WS.context.labId;
    const seed = seeds.get(id);
    if (!seed) return;
    const sec = WS.store.machineDomain('security');
    if (sec.fixtureCompleted !== id) {
      seed(context);
      sec.fixtureCompleted = id;
      WS.store.changed('security');
    }
    if (id === 'windows-logon-types') {
      for (const [key, username] of [['task:BatchReport', 'batchstudent'], ['service:WinLabReport', 'svcreport']]) {
        const machine = WS.kvm.machine();
        const names = [machine.id, machine.identity.computerName, machine.displayName].map(n => n.toLowerCase());
        const account = WS.context.credentials.find(c =>
          names.includes(c.machine.toLowerCase()) && c.username.toLowerCase() === username);
        if (!account) throw new Error('Missing configured account for ' + key);
        context.credentialVault.set(key, { username, password: account.password });
      }
    }
  }
  WS.labFixtures = Object.freeze({ initialize, bindLogonScope, onLogon });
})();
