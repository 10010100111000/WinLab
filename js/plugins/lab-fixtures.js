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

  function seedShareNtfs() {
    const users = WS.sam.users(), groups = WS.sam.groups();
    const byName = (list, n) => list.find(x => x.name.toLowerCase() === n);
    const alice = byName(users, 'alice'), bob = byName(users, 'bob');
    const readers = byName(groups, 'reportreaders'), editors = byName(groups, 'reporteditors');
    if (!alice || !bob || !readers || !editors)
      throw new Error('Missing SAM principals for ' + WS.context.labId);
    const ace = (sid, rights, oi = true, ci = true) => ({ sid, type: 'allow', rights,
      oi, ci, inherited: false });
    const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
    const sacl = [
      { sid: 'S-1-5-11', type: 'success', rights: 'RD,WD,DE', oi: true, ci: true, inherited: false },
      { sid: 'S-1-5-11', type: 'failure', rights: 'RD,WD,DE', oi: true, ci: true, inherited: false }
    ];
    const base = 'C:\\WinLab\\ShareLab';
    WS.fs.withIdentitySync(system(), () => {
      for (const dir of [base, base + '\\Reports', base + '\\Reports\\DeleteDemo', base + '\\Reports\\DeleteDemo\\ByFile', base + '\\Reports\\DeleteDemo\\ByParent',
        base + '\\CaseA', base + '\\CaseB', base + '\\CaseC'])
        WS.fs.mkdir(dir, null, { existOk: true });
      const file = (path, text) => { if (!WS.fs.exists(path)) WS.fs.writeFile(path, text); };
      file(base + '\\Reports\\notice.txt', 'WinLab Lab 27 notice: ReportReaders may read; ReportEditors may change.\r\n');
      file(base + '\\Reports\\draft.txt', 'WinLab Lab 27 draft with its own explicit DACL.\r\n');
      file(base + '\\Reports\\DeleteDemo\\ByFile\\delete-by-file.txt', 'DELETE is granted on this file itself.\r\n');
      file(base + '\\Reports\\DeleteDemo\\ByParent\\delete-by-parent.txt', 'FILE_DELETE_CHILD is granted on the parent directory.\r\n');
      file(base + '\\CaseA\\target.txt', 'Case A target.\r\n');
      file(base + '\\CaseB\\target.txt', 'Case B target.\r\n');
      file(base + '\\CaseC\\open.txt', 'Case C open file.\r\n');
      file(base + '\\CaseC\\restricted.txt', 'Case C restricted file.\r\n');
      const set = (path, aces, withSacl) => WS.fs.setSecurity(path, null,
        { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces,
          ...(withSacl ? { saclProtected: true, sacl } : {}) });
      set(base, [...mgmt, ace('S-1-5-32-545', 'RX')]);
      set(base + '\\Reports', [...mgmt, ace(readers.sid, 'RX'), ace(editors.sid, 'M')], true);
      set(base + '\\Reports\\notice.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'M', false, false)], true);
      set(base + '\\Reports\\draft.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'M', false, false)], true);
      // DeleteDemo: editors get FILE_DELETE_CHILD (DC) on the parent,
      // DELETE (DE) only on delete-by-file.txt.
      set(base + '\\Reports\\DeleteDemo', [...mgmt, ace(readers.sid, 'RX'),
        ace(editors.sid, 'RX')], true);
      // ByFile: no FILE_DELETE_CHILD on the parent; DELETE on the file.
      set(base + '\\Reports\\DeleteDemo\\ByFile', [...mgmt, ace(readers.sid, 'RX'),
        ace(editors.sid, 'RD,X', false, false)], true);
      set(base + '\\Reports\\DeleteDemo\\ByFile\\delete-by-file.txt',
        [...mgmt, ace(editors.sid, 'RD,DE', false, false)], true);
      // ByParent: FILE_DELETE_CHILD on the parent; no DELETE on the file.
      set(base + '\\Reports\\DeleteDemo\\ByParent', [...mgmt, ace(readers.sid, 'RX'),
        ace(editors.sid, 'RD,X,DC', false, false)], true);
      set(base + '\\Reports\\DeleteDemo\\ByParent\\delete-by-parent.txt',
        [...mgmt, ace(editors.sid, 'RD', false, false)], true);
      set(base + '\\CaseA', [...mgmt, ace(readers.sid, 'RX'), ace(editors.sid, 'M')], true);
      set(base + '\\CaseA\\target.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'M', false, false)], true);
      set(base + '\\CaseB', [...mgmt, ace(readers.sid, 'RX'), ace(editors.sid, 'RX')], true);
      set(base + '\\CaseB\\target.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'R', false, false)], true);
      set(base + '\\CaseC', [...mgmt, ace(readers.sid, 'RX'), ace(editors.sid, 'M')], true);
      set(base + '\\CaseC\\open.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'M', false, false)], true);
      set(base + '\\CaseC\\restricted.txt', [...mgmt, ace(readers.sid, 'R', false, false),
        ace(editors.sid, 'R', false, false)], true);
    });
    const host = WS.sys.name;
    const share = (name, path, editorsRight) => {
      if (WS.smb && !WS.smb.get(name)) WS.smb.newShare({ name, path,
        description: 'WinLab Lab 27 ' + name,
        access: [{ account: host + '\\ReportReaders', right: 'Read', type: 'Allow' },
          { account: host + '\\ReportEditors', right: editorsRight, type: 'Allow' },
          { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] });
    };
    share('Reports', base + '\\Reports', 'Change');
    share('CaseA', base + '\\CaseA', 'Read');
    share('CaseB', base + '\\CaseB', 'Change');
    share('CaseC', base + '\\CaseC', 'Change');
    if (WS.evt && WS.evt.setAuditSubcategory) {
      WS.evt.setAuditSubcategory('File Share', 3);
      WS.evt.setAuditSubcategory('Detailed File Share', 3);
      WS.evt.setAuditSubcategory('File System', 3);
      WS.evt.setAuditSubcategory('Logon', 3);
    }
    if (WS.smbLab) WS.smbLab.publish();
  }

  function seedRpc() {
    if (WS.evt && WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('Logon', 3);
    if (WS.rpcLab) WS.rpcLab.publish();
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
    ['windows-share-ntfs', seedShareNtfs],
    ['windows-rpc', seedRpc]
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
