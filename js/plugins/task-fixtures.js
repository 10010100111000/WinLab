/* Called after SAM initialization, never by task queries. */
window.WS.provisionTasks = function ({ state, changed, keyOf, normalizeDef, defaultSecurity,
  ADMIN_SID, SYSTEM_SID, USERS_SID, LOG, clone }) {
  const WS = window.WS;
  const st = state();
  if (WS.context && WS.context.labId === 'windows-logon-types') {
    if (st.logonTypesSeeded) return;
    const batch = WS.sam && WS.sam.user ? WS.sam.user('batchstudent') : null;
    if (!batch) throw new Error('Missing BatchReport principal');
    const task = normalizeDef({
      name: 'BatchReport', path: '\\WinLab\\', author: 'WS01\\labadmin',
      description: 'Lab 22 batch logon report (Password principal).',
      principal: { userId: 'WS01\\batchstudent', sid: batch.sid,
        logonType: 'Password', runLevel: 'Limited', credentialRef: 'task:BatchReport' },
      triggers: [{ type: 'Daily', at: '06:00', enabled: true }],
      actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
        arguments: '/d /c "echo %DATE% %TIME% batchstudent >> C:\\WinLab-Logon\\batch.log"',
        workingDirectory: 'C:\\WinLab-Logon' }],
      settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' }
    });
    task.security = defaultSecurity(batch.sid);
    // Teaching task: the filtered desktop token may start it;
    // the batch logon itself is still rights-checked as batchstudent.
    task.security.aces.push({ sid: USERS_SID, type: 'allow', rights: ['Read', 'Run'] });
    st.tasks[keyOf(task.path, task.name)] = task;
    st.logonTypesSeeded = true;
    changed();
    if (WS.sec && WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
    return;
  }
  if (!WS.context || WS.context.labId !== 'windows-scheduled-tasks' || st.seeded) return;
  const labadmin = WS.sam && WS.sam.user ? WS.sam.user('labadmin') : null;
  const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
  const bob = WS.sam && WS.sam.user ? WS.sam.user('bob') : null;
  if (!labadmin || !alice || !bob) throw new Error('Missing scheduled task principals');
  const system = {
    loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM', principalSid: SYSTEM_SID,
    accountAuthority: 'wellknown', tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
    uac: { currentToken: { tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'], denyOnlySids: [], integrityLevel: 'System', isElevated: true } }
  };
  const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });
  const seedDir = (path, owner, aces) => {
    WS.fs.mkdir(path, null, { existOk: true });
    WS.fs.setSecurity(path, null, { owner, protected: true, aces });
  };
  WS.fs.withIdentitySync(system, () => {
    WS.fs.mkdir('C:\\WinLab-Tasks', null, { existOk: true });
    WS.fs.setSecurity('C:\\WinLab-Tasks', null, {
      owner: ADMIN_SID, protected: true,
      aces: [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]
    });
    seedDir('C:\\WinLab-Tasks\\Daily', labadmin.sid,
      [ace(labadmin.sid, 'M'), ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]);
    seedDir('C:\\WinLab-Tasks\\Maintenance', ADMIN_SID,
      [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]);
    seedDir('C:\\WinLab-Tasks\\Inventory', ADMIN_SID,
      [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(alice.sid, 'M'), ace(USERS_SID, 'RX')]);
  });
  const cmd = 'C:\\Windows\\System32\\cmd.exe';
  const mk = (name, principal, at, dir, log, security) => normalizeDef({
    name, path: '\\WinLab\\', author: 'WS01\\labadmin',
    principal, triggers: [{ type: 'Daily', at, enabled: true }],
    actions: [{ execute: cmd, arguments: `/d /c "echo %DATE% %TIME% >> ${dir}\\${log}"`, workingDirectory: dir }],
    settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' },
    security
  });
  const daily = mk('DailyReport',
    { userId: 'WS01\\labadmin', sid: labadmin.sid, logonType: 'Interactive', runLevel: 'Limited' },
    '09:00', 'C:\\WinLab-Tasks\\Daily', 'report.log', null);
  daily.security = defaultSecurity(labadmin.sid);
  const maintenance = mk('MaintenanceReport',
    { userId: 'NT AUTHORITY\\SYSTEM', sid: SYSTEM_SID, logonType: 'ServiceAccount', runLevel: 'Highest' },
    '03:00', 'C:\\WinLab-Tasks\\Maintenance', 'report.log', null);
  maintenance.security = {
    owner: ADMIN_SID,
    aces: [
      { sid: ADMIN_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
      { sid: SYSTEM_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
      { sid: USERS_SID, type: 'allow', rights: ['Read'] }
    ]
  };
  const inventory = mk('InventoryCheck',
    { userId: 'NT AUTHORITY\\SYSTEM', sid: SYSTEM_SID, logonType: 'ServiceAccount', runLevel: 'Highest' },
    '07:15', 'C:\\WinLab-Tasks\\Inventory', 'inventory.log', null);
  inventory.security = clone(maintenance.security);
  for (const t of [daily, maintenance, inventory]) st.tasks[keyOf(t.path, t.name)] = t;
  if (WS.evt && WS.evt.setLogProps) WS.evt.setLogProps(LOG, { enabled: true });
  st.seeded = true;
  changed();
};
