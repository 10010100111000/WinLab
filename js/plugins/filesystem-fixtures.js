/* The default tree is created before SAM loads. Complete SID-dependent
 * descriptors once, then only republish observations on later boots. */
'use strict';
window.WS.createFilesystemFixtures = function ({
  D, F, changed, propagateInheritance,
  publishSdLab, publishDaclLab, publishSaclLab, publishInheritLab, publishMicLab
}) {
  const WS = window.WS;
  /** Lab 03 (windows-filesystem) seed: C:\WinLab\Filesystem plus the Task 10 review fixture (ordinary text,
   *  a double-extension file, a hidden file, a file with a named stream, a hard-link pair). The host preset
   *  cannot merge into os.fs at provision time — the default tree only exists here, created lazily by this
   *  initializer — so seeding is gated on the lab id and runs exactly when a fresh machine's fs state is
   *  first created; a lab reset re-provisions the machine, so the fixture is restored. The checker
   *  (host/src/engine/validation/FilesystemLabCheck.ts) verifies this fixture; keep the two in sync.
   *  File names are deliberately not disclosed in the lesson text. */
  function seedFilesystemLab(root, files) {
    const stamp = node => { node.created = '2026-01-15T09:00:00.000Z'; node.modified = '2026-01-15T09:00:00.000Z'; return node; };
    const summary = stamp(F('summary.txt', 'quarterly summary\r\n'));
    summary.streams = { origin: { name: 'origin', content: 'seeded training data\r\n' } };
    const ledgerId = 'lab03-review-ledger';
    files[ledgerId] = stamp({ type: 'file', content: 'ledger entry\r\n', attrs: 'A', links: 2 });
    const review = D('review',
      stamp(F('readme.txt', 'Review folder readme.\r\n')),
      stamp(F('statement.pdf.txt', 'plain text statement\r\n')),
      stamp(F('internal-notes.txt', 'internal review notes\r\n', 'H')),
      summary,
      { type: 'file', name: 'ledger.txt', fileId: ledgerId },
      { type: 'file', name: 'ledger-copy.txt', fileId: ledgerId });
    root.children.winlab = D('WinLab', D('Filesystem', review));
  }

  /** Lab 04 (windows-access) seed: C:\WinLab\Research (protected DACL,
   *  owner Administrators, SYSTEM/Administrators Full control, Users
   *  Read & execute inherited by note.txt) and the Task 9 review
   *  fixture C:\WinLab\Review. Only well-known SIDs are known at fs
   *  creation; Bob's ACEs on the review files are added by
   *  ensureLabFixtures() once the SAM projection resolves his real
   *  SID. The checker (host AccessLabCheck) verifies this fixture. */
  const ace = (sid, rights, oi, ci, inherited) =>
    ({ sid, type: 'allow', rights, oi: !!oi, ci: !!ci, inherited: !!inherited });
  const ADMIN_SID = 'S-1-5-32-544', SYSTEM_SID = 'S-1-5-18', USERS_SID = 'S-1-5-32-545';
  function seedAccessLab(root) {
    const note = F('note.txt', 'Research draft\r\n');
    note.security = { owner: ADMIN_SID, protected: false, aces: [
      ace(ADMIN_SID, 'F', false, false, true), ace(SYSTEM_SID, 'F', false, false, true),
      ace(USERS_SID, 'RX', false, false, true)] };
    const research = D('Research', note);
    research.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', true, true)] };
    const reviewFile = (name, content) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, protected: true, aces: [
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F')] };
      return f;
    };
    const old = F('old.txt', 'archived review content\r\n');
    old.security = { owner: ADMIN_SID, protected: false, aces: [
      ace(ADMIN_SID, 'F', false, false, true), ace(SYSTEM_SID, 'F', false, false, true)] };
    const archive = D('archive', old);
    archive.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true)] };
    const review = D('Review',
      reviewFile('public.txt', 'public review content\r\n'),
      reviewFile('draft.txt', 'draft review content\r\n'),
      archive);
    // Bob may list/traverse Review itself; his file ACEs are explicit
    // on public.txt (Read) and draft.txt (Modify), added after SAM
    // refresh. The Review ACE does not inherit to files (oi/ci false).
    review.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true)] };
    const winlab = D('WinLab', research, review);
    winlab.security = { owner: ADMIN_SID, protected: false, aces: [
      ace(ADMIN_SID, 'F', true, true, true), ace(SYSTEM_SID, 'F', true, true, true),
      ace(USERS_SID, 'RX', true, true, true)] };
    root.children.winlab = winlab;
  }

  /** Lab 06 (windows-uac) seed: C:\\WinLab\\Protected (SYSTEM and
   *  Administrators Full control, Users Read & execute, protected DACL)
   *  so a filtered admin token reads but cannot write, the elevated
   *  token writes. C:\\WinLab itself lets Users traverse/modify so
   *  Task 4 can create integrity.txt there. */
  function seedUacLab(root) {
    const prot = D('Protected');
    prot.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', true, true)] };
    const winlab = D('WinLab', prot);
    winlab.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'M', false, false)] };
    root.children.winlab = winlab;
  }
  /** Lab 07 (windows-services) seed: C:\\WinLab\\Service with the two
   * teaching service binaries. Administrators/SYSTEM Full, Users
   * Read & execute, protected DACL: Alice can read/execute the
   * program file but cannot modify it or its directory. */
  function seedServicesLab(root) {
    const exe = name => {
      const f = F(name, 'MZ WinLab teaching service binary\r\n');
      f.security = { owner: ADMIN_SID, protected: true, aces: [
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')] };
      return f;
    };
    const dir = D('Service', exe('WinLabDemo.exe'), exe('WinLabReport.exe'));
    dir.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', true, true)] };
    const winlab = D('WinLab', dir);
    winlab.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', true, true)] };
    root.children.winlab = winlab;
  }
  /** Lab 10 (windows-environment) seed: C:\\WinLab-Env teaching tree.
   *  Tools/Audit scripts are real .cmd files read by the batch engine;
   *  Users Modify on the teaching directories (alice can modify),
   *  System32 keeps its protected default DACL. */
  function seedEnvironmentLab(root) {
    const script = (name, label) => {
      const f = F(name, '@echo off\r\necho Report source: ' + label + '\r\n');
      f.security = { owner: ADMIN_SID, protected: true, aces: [
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'M')] };
      return f;
    };
    const check = label => {
      const f = F('winlab-check.cmd', '@echo off\r\necho Check source: ' + label + '\r\n');
      f.security = { owner: ADMIN_SID, protected: true, aces: [
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'M')] };
      return f;
    };
    const dir = (name, ...children) => {
      const d = D(name, ...children);
      d.security = { owner: ADMIN_SID, protected: true, aces: [
        ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
        ace(USERS_SID, 'M', true, true)] };
      return d;
    };
    const envDir = dir('WinLab-Env',
      dir('Work'), dir('ToolsA', script('winlab-report.cmd', 'ToolsA')),
      dir('ToolsB', script('winlab-report.cmd', 'ToolsB')),
      dir('Report Files'),
      dir('AuditA', check('AuditA')), dir('AuditB', check('AuditB')));
    root.children['winlab-env'] = envDir;
  }

  /** Lab 13 (windows-token) seed: C:\\WinLab-Token\\report.txt readable
   *  only via SYSTEM/Administrators until the learner grants
   *  WinLabReaders RX (Task 3); client-report.txt adds bob's ACE in
   *  ensureLabFixtures (impersonation demo, Task 7). No Users ACE:
   *  a filtered admin token (Administrators deny-only) cannot read. */
  function seedTokenLab(root) {
    const mk = (name, prot) => {
      const f = F(name, 'Training report\r\n');
      f.security = { owner: ADMIN_SID, protected: prot, aces: [
        ace(ADMIN_SID, 'F', false, false, !prot), ace(SYSTEM_SID, 'F', false, false, !prot)] };
      return f;
    };
    const dir = D('WinLab-Token', mk('report.txt', false), mk('client-report.txt', true));
    dir.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)] };
    root.children['winlab-token'] = dir;
  }
  /** Lab 14 (windows-privileges) seed: C:\WinLab-Privileges teaching
   *  tree. readme.txt is Users-readable (DACL grant, no privilege
   *  needed); Traverse grants Users nothing (no list, no traverse) but
   *  Known\note.txt grants Users R, so a known path is reachable only
   *  via the enabled SeChangeNotifyPrivilege traverse bypass;
   *  BackupDemo/RestoreDemo are SYSTEM/Administrators-only, readable
   *  or writable by bob only through backup/restore intent with the
   *  privilege enabled. */
  function seedPrivilegeLab(root) {
    const file = (name, content, aces) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, protected: true, aces };
      return f;
    };
    const adminOnly = [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F')];
    const known = D('Known', file('note.txt', 'Known-path note.\r\n',
      [...adminOnly, ace(USERS_SID, 'R')]));
    known.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true)] };
    const traverse = D('Traverse', known);
    traverse.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true)] };
    const dir = D('WinLab-Privileges',
      file('readme.txt', 'Privileges teaching directory.\r\n',
        [...adminOnly, ace(USERS_SID, 'RX')]),
      traverse,
      file('BackupDemo.txt', 'Backup demo document.\r\n', adminOnly.slice()),
      file('RestoreDemo.txt', 'Restore demo document.\r\n', adminOnly.slice()));
    dir.security = { owner: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)] };
    root.children['winlab-privileges'] = dir;
  }

  /** Lab 15 (windows-security-descriptor) seed: C:\WinLab-SD teaching
   *  files. report/audit share one DACL (SYSTEM/Administrators F,
   *  WinLabReaders R added in ensureLabFixtures once SAM resolves);
   *  audit adds a success-read SACL ACE for WinLabReaders; private has
   *  no ordinary-user grant; owner-test is owned by alice (ensure)
   *  with no alice data grant; inherit-test inherits the parent DACL
   *  unprotected so Task 8 can convert inherited ACEs to explicit. */
  function seedSdLab(root) {
    const file = (name, content, prot, extra) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: prot,
        aces: [ace(ADMIN_SID, 'F', false, false, !prot), ace(SYSTEM_SID, 'F', false, false, !prot)],
        saclProtected: false, sacl: [] };
      if (extra) extra(f);
      return f;
    };
    const dir = D('WinLab-SD',
      file('report.txt', 'Security descriptor report.\r\n', true),
      file('private.txt', 'Private document.\r\n', true),
      file('audit.txt', 'Audited document.\r\n', true),
      file('owner-test.txt', 'Owner test document.\r\n', true),
      file('inherit-test.txt', 'Inheritance test document.\r\n', false));
    dir.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)], saclProtected: false, sacl: [] };
    root.children['winlab-sd'] = dir;
  }
  /** Lab 16 (windows-dacl) seed: C:\\WinLab-DACL teaching files.
   *  report grants WinLabReaders R (ensure, once SAM resolves);
   *  narrow grants alice FILE_READ_DATA only (special RD, ensure);
   *  edit starts SYSTEM/Administrators only; handle grants alice R
   *  (ensure) for the open-handle experiment; review denies bob
   *  write-data, allows WinLabReaders R and bob R (ensure, canonical
   *  deny first). Parent lets Users traverse, not modify. */
  function seedDaclLab(root) {
    const file = (name, content) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true,
        aces: [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F')], saclProtected: false, sacl: [] };
      return f;
    };
    const dir = D('WinLab-DACL',
      file('report.txt', 'Quarterly training report\r\n'),
      file('narrow.txt', 'Narrow grant document.\r\n'),
      file('edit.txt', 'Editable DACL document.\r\n'),
      file('handle.txt', 'Handle document.\r\n'),
      file('review.txt', 'Review document.\r\n'));
    dir.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)], saclProtected: false, sacl: [] };
    root.children['winlab-dacl'] = dir;
  }
  /** Lab 17 (windows-sacl) seed: C:\WinLab-Audit teaching files.
   *  report/quiet/practice share one DACL (alice read-only, bob read+
   *  write, completed in ensureLabFixtures once SAM resolves);
   *  practice carries preset audit ACEs, report starts with none (the
   *  learner adds them), quiet never gets one. Parent lets Users
   *  traverse/read attributes, not delete children. */
  function seedSaclLab(root) {
    const file = (name, content) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true,
        aces: [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F')], saclProtected: true, sacl: [] };
      return f;
    };
    const dir = D('WinLab-Audit',
      file('report.txt', 'Quarterly report\r\n'),
      file('quiet.txt', 'Quiet document.\r\n'),
      file('practice.txt', 'Practice report.\r\n'));
    dir.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)], saclProtected: true, sacl: [] };
    root.children['winlab-audit'] = dir;
  }
  /** Lab 18 (windows-inheritance) seed skeleton: C:\WinLab-Inherit
   *  tree (Department/Flags/Source/Destination/DropBox/AuditDemo/
   *  AuditParent/CaseStudy). Only well-known SIDs exist at fs
   *  creation; ensureLabFixtures() writes the real descriptors once
   *  SAM resolves WinLabReaders/WinLabEditors/alice/bob, then runs
   *  the real propagation engine so inherited ACEs are computed,
   *  never hand-written. D:\Destination is seeded there too. */
  function seedInheritLab(root) {
    const flagsCase = name => D(name, F('direct.txt', name + ' direct.\r\n'),
      D('Sub', F('deep.txt', name + ' deep.\r\n'), D('Deep')));
    const dir = D('WinLab-Inherit',
      D('Department',
        D('Reports', F('january.txt', 'January report.\r\n')),
        D('Private', F('budget.txt', 'Budget.\r\n')),
        D('PrivateConvert', F('test.txt', 'Convert test.\r\n')),
        D('PrivateRemove', F('test.txt', 'Remove test.\r\n'))),
      D('Flags', flagsCase('Both'), flagsCase('FolderOnly'), flagsCase('FileOnly'),
        flagsCase('ChildrenOnly'), flagsCase('OneLevel')),
      D('Source', F('sample-copy.txt', 'Sample content.\r\n'),
        F('sample-move.txt', 'Sample content.\r\n'), F('sample-cross.txt', 'Sample content.\r\n')),
      D('Destination'),
      D('DropBox'),
      D('AuditDemo'),
      D('AuditParent', D('DaclChild', F('note.txt', 'Dacl child.\r\n')),
        D('SaclChild', F('note.txt', 'Sacl child.\r\n'))),
      D('CaseStudy',
        D('Current', F('report.txt', 'Current report.\r\n')),
        D('Legacy', F('report.txt', 'Legacy report.\r\n')),
        D('Restricted', F('report.txt', 'Restricted report.\r\n')),
        D('Drop', F('report.txt', 'Drop report.\r\n'))));
    root.children['winlab-inherit'] = dir;
  }
  /** Lab 19 (windows-mic) seed: C:\WinLab-MIC teaching files. Every
   *  file shares one DACL shape (SYSTEM/Administrators F, alice
   *  Modify completed in ensureLabFixtures once SAM resolves;
   *  denied-low/report-b give alice Read only) and differs only in
   *  its mandatory label: low/medium/high NW, private High NW+NR,
   *  unlabeled has no explicit label (effective Medium). report-a
   *  is High (MIC blocks alice's append), report-b Low read-only
   *  (DACL blocks), report-c Medium Modify (both allow). */
  function seedMicLab(root) {
    const file = (name, content, integrity, policy) => {
      const f = F(name, content);
      f.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true,
        aces: [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F')],
        saclProtected: true, sacl: [] };
      if (integrity) { f.security.integrity = integrity; f.security.integrityPolicy = policy; }
      return f;
    };
    const dir = D('WinLab-MIC',
      file('low.txt', 'Low report\r\n', 'Low', 1),
      file('medium.txt', 'Medium report\r\n', 'Medium', 1),
      file('high.txt', 'High report\r\n', 'High', 1),
      file('private.txt', 'Private report\r\n', 'High', 3),
      file('unlabeled.txt', 'Default report\r\n', null, null),
      file('denied-low.txt', 'Read-only low report\r\n', 'Low', 1),
      file('report-a.txt', 'Report A\r\n', 'High', 1),
      file('report-b.txt', 'Report B\r\n', 'Low', 1),
      file('report-c.txt', 'Report C\r\n', 'Medium', 1));
    dir.security = { owner: ADMIN_SID, group: ADMIN_SID, protected: true, aces: [
      ace(ADMIN_SID, 'F', true, true), ace(SYSTEM_SID, 'F', true, true),
      ace(USERS_SID, 'RX', false, false)],
      saclProtected: true, sacl: [], integrity: 'Medium', integrityPolicy: 1 };
    root.children['winlab-mic'] = dir;
  }
  function complete(rootNode) {
    if (WS.context && WS.context.labId === 'windows-token') {

      const client = rootNode.children['winlab-token']?.children['client-report.txt'];
      if (!client || client.labSeeded) return;
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      if (!bob) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      client.security.aces.push(ace(bob.sid, 'R'));
      client.labSeeded = true;
      changed();
      return;
    }

    if (WS.context && WS.context.labId === 'windows-security-descriptor') {

      const dir = rootNode.children['winlab-sd'];
      if (!dir || dir.labSeeded) return;
      // Lab 15 fixture policy: File System success auditing on.
      if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 1);
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!readers || !alice || !labadmin) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      for (const name of ['report.txt', 'audit.txt']) {
        const f = dir.children[name];
        f.security.owner = labadmin.sid;
        f.security.aces.push(ace(readers.sid, 'R'));
      }
      dir.children['audit.txt'].security.sacl = [
        { sid: readers.sid, type: 'success', rights: 'R', oi: false, ci: false, inherited: false }];
      dir.children['owner-test.txt'].security.owner = alice.sid;
      // inherit-test inherits parent ACEs; add readers inherit-only on
      // the parent so the child carries an inherited readers R ACE.
      dir.security.aces.push({ sid: readers.sid, type: 'allow', rights: 'R',
        oi: true, ci: false, io: true, inherited: false });
      const inherit = dir.children['inherit-test.txt'];
      inherit.security.owner = labadmin.sid;
      inherit.security.aces = [
        ace(ADMIN_SID, 'F', false, false, true), ace(SYSTEM_SID, 'F', false, false, true),
        ace(readers.sid, 'R', false, false, true)];
      const ev = WS.store.machineDomain('events');
      ev.auditPolicy = { ...(ev.auditPolicy || {}), AuditObjectAccess: 1 };

      dir.labSeeded = true;
      changed();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-dacl') {

      const dir = rootNode.children['winlab-dacl'];
      if (!dir || dir.labSeeded) return;
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      if (!readers || !alice || !bob) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      dir.children['report.txt'].security.aces.push(ace(readers.sid, 'R'));
      dir.children['narrow.txt'].security.aces.push(ace(alice.sid, 'RD'));
      dir.children['handle.txt'].security.aces.push(ace(alice.sid, 'R'));
      const review = dir.children['review.txt'];
      review.security.aces = [
        { sid: bob.sid, type: 'deny', rights: 'WD', oi: false, ci: false, inherited: false },
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'),
        ace(readers.sid, 'R'), ace(bob.sid, 'R')];
      dir.labSeeded = true;
      changed();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-sacl') {

      const dir = rootNode.children['winlab-audit'];
      if (!dir || dir.labSeeded) return;
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!alice || !bob || !labadmin) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      for (const name of ['report.txt', 'quiet.txt', 'practice.txt']) {
        const f = dir.children[name];
        f.security.owner = labadmin.sid;
        // alice: ReadData only (no ReadAttributes ACE yet — Task 8 adds
        // it); bob: read + write/append data.
        f.security.aces.push({ sid: alice.sid, type: 'allow', rights: 'RD,RC',
          oi: false, ci: false, inherited: false });
        f.security.aces.push({ sid: bob.sid, type: 'allow', rights: 'RD,WD,AD,RC',
          oi: false, ci: false, inherited: false });
      }
      // practice.txt preset audit rules for the Task 9 investigation.
      dir.children['practice.txt'].security.sacl = [
        { sid: alice.sid, type: 'success', rights: 'RD', oi: false, ci: false, inherited: false },
        { sid: alice.sid, type: 'failure', rights: 'WD,AD', oi: false, ci: false, inherited: false },
        { sid: bob.sid, type: 'success', rights: 'WD,AD', oi: false, ci: false, inherited: false }];
      // Initial effective policy: File System success+failure OFF.
      if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 0);

      dir.labSeeded = true;
      changed();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-inheritance') {

      const base = rootNode.children['winlab-inherit'];
      if (!base || base.labSeeded) return;
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const editors = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabeditors');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!readers || !editors || !alice || !bob || !labadmin) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      const A = (sid, rights, oi, ci, io, np) => ({ sid, type: 'allow', rights,
        oi: !!oi, ci: !!ci, io: !!io, np: !!np, inherited: false });
      const mgmt = () => [A(ADMIN_SID, 'F', true, true), A(SYSTEM_SID, 'F', true, true)];
      const sec = (aces, prot, sacl, saclProt) => ({ owner: labadmin.sid, group: ADMIN_SID,
        protected: !!prot, aces, saclProtected: !!saclProt, sacl: sacl || [] });
      const auditAce = (sid, rights, oi, ci) => ({ sid, type: 'success', rights,
        oi: !!oi, ci: !!ci, io: false, np: false, inherited: false });
      // Root: traverse for ordinary users, no data grant below root.
      base.security = sec([...mgmt(), A(USERS_SID, 'RX')], true);
      const dept = base.children.department;
      dept.security = sec([...mgmt(), A(readers.sid, 'RX', true, true)], true);
      // Flags cases: protected, management only; learner adds the
      // teaching rule per case and propagation computes the rest.
      const flags = base.children.flags;
      flags.security = sec([...mgmt(), A(USERS_SID, 'RX')], true);
      for (const name of ['both', 'folderonly', 'fileonly', 'childrenonly', 'onelevel'])
        flags.children[name].security = sec(mgmt(), true);
      const source = base.children.source;
      source.security = sec([...mgmt(), A(USERS_SID, 'RX')], true);
      for (const name of ['sample-copy.txt', 'sample-move.txt', 'sample-cross.txt'])
        source.children[name].security = sec([...mgmt(), A(readers.sid, 'R')], true);
      base.children.destination.security = sec(
        [...mgmt(), A(editors.sid, 'RX', true, true), A(USERS_SID, 'RX')], true);
      // DropBox: alice/bob may create (write, no read/list grant);
      // CREATOR OWNER (OI)(IO) Modify resolves to each file's owner.
      base.children.dropbox.security = sec([...mgmt(),
        A(alice.sid, 'W'), A(bob.sid, 'W'), A('S-1-3-0', 'M', true, false, true)], true);
      base.children.auditdemo.security = sec(
        [...mgmt(), A(readers.sid, 'RX', true, true), A(USERS_SID, 'RX')], true,
        [auditAce(readers.sid, 'RD', true, true)], true);
      const auditParent = base.children.auditparent;
      auditParent.security = sec([...mgmt(), A(readers.sid, 'RX', true, true), A(USERS_SID, 'RX', true, true)], true,
        [auditAce(readers.sid, 'RD', true, true)], true);
      const caseStudy = base.children.casestudy;
      caseStudy.security = sec([...mgmt(), A(readers.sid, 'RX', true, true)], true);
      caseStudy.children.legacy.security = sec([...mgmt(), A(editors.sid, 'RX', true, true)], true);
      caseStudy.children.restricted.security = sec(mgmt(), true);
      caseStudy.children.drop.security = sec([...mgmt(), A(readers.sid, 'RX', true, true)], true);
      // D: volume with its own Destination (editors rule) for the
      // cross-volume move: copy+delete, new object inherits there.
      const drives = WS.store.machineDomain('fs').drives;
      if (!drives.D) {
        const dRoot = D('');
        const dest = D('Destination');
        dest.security = sec([...mgmt(), A(editors.sid, 'RX', true, true), A(USERS_SID, 'RX')], true);
        dRoot.children.destination = dest;
        drives.D = dRoot;
      }
      // Every node carries a descriptor; inherited ACEs below the
      // explicitly configured ones are computed by the engine.
      const fill = node => {
        if (!node.security) node.security = sec([], false);
        if (node.type === 'dir' && node.children)
          for (const child of Object.values(node.children)) fill(child);
      };
      fill(base);
      propagateInheritance(base);
      // Initial File System audit policy: success only (Task 8).
      if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 1);

      base.labSeeded = true;
      changed();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-mic') {

      const dir = rootNode.children['winlab-mic'];
      if (!dir || dir.labSeeded) return;
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!alice || !bob || !labadmin) throw new Error('Required SAM principal missing for ' + WS.context.labId);
      dir.security.owner = labadmin.sid;
      for (const [name, rights] of [['low.txt', 'M'], ['medium.txt', 'M'], ['high.txt', 'M'],
          ['private.txt', 'M'], ['unlabeled.txt', 'M'], ['denied-low.txt', 'R'],
          ['report-a.txt', 'M'], ['report-b.txt', 'R'], ['report-c.txt', 'M']]) {
        const f = dir.children[name];
        f.security.owner = labadmin.sid;
        f.security.aces.push(ace(alice.sid, rights));
      }
      dir.labSeeded = true;
      changed();
      return;
    }
    if (!WS.context || WS.context.labId !== 'windows-access') return;

    const review = rootNode.children.winlab?.children.review;
    if (!review || review.labSeeded) return;
    const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    if (!bob) throw new Error('Required SAM principal missing for ' + WS.context.labId);
    review.security.aces.push(ace(bob.sid, 'RX', false, false));
    review.children['public.txt'].security.aces.push(ace(bob.sid, 'R', false, false));
    review.children['draft.txt'].security.aces.push(ace(bob.sid, 'M', false, false));
    review.labSeeded = true;
    changed();
  }

  const seeds = new Map([
    ['windows-filesystem', seedFilesystemLab],
    ['windows-access', seedAccessLab],
    ['windows-uac', seedUacLab],
    ['windows-services', seedServicesLab],
    ['windows-environment', seedEnvironmentLab],
    ['windows-token', seedTokenLab],
    ['windows-privileges', seedPrivilegeLab],
    ['windows-security-descriptor', seedSdLab],
    ['windows-dacl', seedDaclLab],
    ['windows-sacl', seedSaclLab],
    ['windows-inheritance', seedInheritLab],
    ['windows-mic', seedMicLab]
  ]);
  const publish = new Map([
    ['windows-security-descriptor', publishSdLab], ['windows-dacl', publishDaclLab],
    ['windows-sacl', publishSaclLab], ['windows-inheritance', publishInheritLab],
    ['windows-mic', publishMicLab]
  ]);
  return {
    seed(root, files) { seeds.get(WS.context?.labId)?.(root, files); },
    complete() {
      const id = WS.context?.labId;
      if (!seeds.has(id)) return;
      const fs = WS.store.machineDomain('fs');
      if (fs.fixtureCompleted !== id) {
        complete(fs.drives.C);
        fs.fixtureCompleted = id;
        changed();
      }
      publish.get(id)?.();
    }
  };
};
