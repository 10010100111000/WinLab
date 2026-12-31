/* File system + SMB shares.
 *   WS.fs  - a virtual file tree per drive letter (File Explorer, Notepad, dir/cd/type/copy, Get-ChildItem,
 *            New-Item, Set-Content...). Methods throw WS.fs.Error with a .code
 *            ('NotFound' | 'PathNotFound' | 'Exists' | 'NotEmpty' | 'NotADirectory' | 'IsADirectory' |
 *             'InvalidName' | 'AccessDenied' | 'NotReady'); the GUI/CLI turns that into its own wording.
 *   WS.smb - SMB shares (New-SmbShare, net share, the Sharing tab). Creating the first share installs
 *            the File Server role service, as on real Windows.
 *   WS.netuse - mapped network drives (net use, New-PSDrive -Persist, New-SmbMapping, Group Policy Drive Maps).
 *            Paths may be UNC (\\server\share\dir) or start with a mapped letter; both resolve to this server's
 *            shares (other hosts fail with 'NetPath' / 'NetName', as SMB does).
 * State: fs.drives[<LETTER>] = dir node; smb.shares[]; netuse.drives[] (see WS.netuse below).
 * Node: { type: 'dir'|'file', name, children: {lowercase name: node}, content?, size?, attrs?: 'HSRA', created, modified, accessed?, protect?, mount?, junction?, fileId?, streams? }
 *   mount: a volume mount point (a folder another volume is mounted in): the id of that volume's partition. Paths step
 *   through it into the volume's own tree (WS.storage.mountTarget), and info() reports it as `junction`. A mount point
 *   is not a directory junction; the two are modelled separately and never conflated.
 *   junction: a directory junction (reparse point): the absolute target path. The entry has no children of its own;
 *   path resolution steps through it into the target directory. Removing/renaming the entry never touches the target.
 *   streams: NTFS alternate data streams on a file: { lowercase name: { name, content } }. The unnamed default stream
 *   stays in `content`/`size`, so Length, hashing and ordinary reads only ever see the default stream.
 *   fileId: a hard-linked file. Directory entries carry only { type:'file', name, fileId }; the shared file record
 *   (content, size, attrs, timestamps, security, streams, link count) lives in fs.files[fileId], so every name reads
 *   and writes the same record and the whole state stays plain JSON (no shared object identity to lose in
 *   structuredClone/IndexedDB/JSON round-trips). A file is promoted to a record when its first hard link is created;
 *   the record is dropped when its last directory entry (tree or Recycle Bin) is permanently removed. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;

  class FsError extends Error { constructor(code, message, path) { super(message); this.code = code; this.path = path; } }

  /* ---------------- default C: drive ---------------- */
  const HOSTS = `# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
# This file contains the mappings of IP addresses to host names. Each
# entry should be kept on an individual line. The IP address should
# be placed in the first column followed by the corresponding host name.
# The IP address and the host name should be separated by at least one
# space.
#
# Additionally, comments (such as these) may be inserted on individual
# lines or following the machine name denoted by a '#' symbol.
#
# For example:
#
#      102.54.94.97     rhino.acme.com          # source server
#       38.25.63.10     x.acme.com              # x client host

# localhost name resolution is handled within DNS itself.
#	127.0.0.1       localhost
#	::1             localhost
`;
  const NETWORKS = `# Copyright (c) 1993-1999 Microsoft Corp.
#
# This file contains network name/network number mappings for
# local networks. Network numbers are recognized in dotted decimal form.
#
# Format:
#
# <network name>  <network number>     [aliases...]  [#<comment>]
#
# For example:
#
#    loopback     127
#    campus       284.122.107
#    london       284.122.108

loopback                 127
`;
  const LMHOSTS = `# Copyright (c) 1993-1999 Microsoft Corp.
#
# This is a sample LMHOSTS file used by the Microsoft TCP/IP for Windows.
#
# This file contains the mappings of IP addresses to computernames
# (NetBIOS) names.  Each entry should be kept on an individual line.
# The IP address should be placed in the first column followed by the
# corresponding computername. The address and the computername
# should be separated by at least one space or tab. The "#" character
# is generally used to denote the start of a comment (see the exceptions
# below).
`;
  const WIN_INI = '; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n';
  const SYSTEM_INI = '; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\nEGA80WOA.FON=EGA80WOA.FON\r\nEGA40WOA.FON=EGA40WOA.FON\r\nCGA80WOA.FON=CGA80WOA.FON\r\nCGA40WOA.FON=CGA40WOA.FON\r\n\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n\r\n[mci]\r\n';

  // tiny tree DSL: D(name, attrs?, ...children), F(name, sizeOrText, attrs?)
  const D = (name, attrs, ...children) => {
    if (typeof attrs !== 'string' && attrs != null) { children.unshift(attrs); attrs = ''; }
    const node = { type: 'dir', name, children: {} };
    if (attrs) node.attrs = attrs;
    for (const c of children.flat()) if (c) node.children[c.name.toLowerCase()] = c;
    return node;
  };
  const F = (name, sizeOrText, attrs) => {
    const node = { type: 'file', name, attrs: (attrs || '') + ((attrs || '').includes('A') ? '' : 'A') };
    if (typeof sizeOrText === 'string') node.content = sizeOrText; else { node.size = sizeOrText || 0; node.seedKey = `${name}:${node.size}`; }
    return node;
  };
  const profile = name => D(name,
    D('AppData', 'H', D('Local', D('Microsoft'), D('Temp')), D('LocalLow'), D('Roaming', D('Microsoft'))),
    D('Contacts'), D('Desktop'), D('Documents'), D('Downloads'), D('Favorites'), D('Links'), D('Music'),
    D('Pictures'), D('Saved Games'), D('Searches'), D('Videos'), F('NTUSER.DAT', 786432, 'H'));

  function defaultC() {
    // Registry hive files: SYSTEM/Administrators Full control only,
    // held open by the running system (readFile refuses with a
    // sharing violation) — metadata is visible, contents are not.
    const hive = (name, size) => {
      const f = F(name, size, 'HS');
      f.security = { owner: 'S-1-5-18', protected: true, aces: [
        { sid: 'S-1-5-18', type: 'allow', rights: 'F' },
        { sid: 'S-1-5-32-544', type: 'allow', rights: 'F' }] };
      return f;
    };
    const sys32 = D('System32',
      D('config', D('systemprofile', 'H'),
        hive('SAM', 262144), hive('SECURITY', 32768), hive('SYSTEM', 15728640),
        hive('SOFTWARE', 67108864), hive('DEFAULT', 524288)),
      D('drivers', D('etc', F('hosts', HOSTS), F('lmhosts.sam', LMHOSTS), F('networks', NETWORKS),
        F('protocol', '# Copyright (c) 1993-2006 Microsoft Corp.\r\n#\r\n# This file contains the Internet protocols as defined by RFC 1700\r\n# (Assigned Numbers).\r\n\r\nip       0     IP       # Internet protocol\r\nicmp     1     ICMP     # Internet control message protocol\r\ntcp      6     TCP      # Transmission control protocol\r\nudp      17    UDP      # User datagram protocol\r\n'),
        F('services', '# Copyright (c) 1993-2004 Microsoft Corp.\r\n#\r\n# This file contains port numbers for well-known services defined by IANA\r\n\r\nftp-data          20/tcp                           #FTP, data\r\nftp               21/tcp                           #FTP. control\r\nssh               22/tcp                           #SSH Remote Login Protocol\r\ntelnet            23/tcp\r\nsmtp              25/tcp    mail                   #Simple Mail Transfer Protocol\r\ndomain            53/tcp                           #Domain Name Server\r\ndomain            53/udp                           #Domain Name Server\r\nbootps            67/udp    dhcps                  #Bootstrap Protocol Server\r\nbootpc            68/udp    dhcpc                  #Bootstrap Protocol Client\r\nhttp              80/tcp    www www-http           #World Wide Web\r\nkerberos          88/tcp    krb5 kerberos-sec      #Kerberos\r\nldap             389/tcp                           #Lightweight Directory Access Protocol\r\nhttps            443/tcp    MCom                   #HTTP over TLS/SSL\r\nmicrosoft-ds     445/tcp\r\nms-wbt-server   3389/tcp                           #MS WBT Server\r\n'))),
      D('en-US'), D('GroupPolicy', 'H'), D('LogFiles'), D('spool', D('PRINTERS'), D('drivers')), D('Tasks'), D('wbem'),
      D('WindowsPowerShell', D('v1.0', F('powershell.exe', 455680), F('powershell_ise.exe', 233472), D('Modules'))),
      F('cmd.exe', 323584), F('notepad.exe', 360448), F('mmc.exe', 2125824), F('ServerManager.exe', 1294336), F('taskmgr.exe', 1622016),
      F('ipconfig.exe', 36864), F('ping.exe', 22528), F('nslookup.exe', 98304), F('netsh.exe', 94208), F('net.exe', 61440), F('sc.exe', 73728),
      F('hostname.exe', 13312), F('dism.exe', 204800), F('winver.exe', 8192), F('whoami.exe', 77824), F('systeminfo.exe', 90112), F('gpupdate.exe', 32768), F('shutdown.exe', 28672),
      F('tasklist.exe', 106496), F('where.exe', 45056), F('setx.exe', 49152), F('reg.exe', 73728), F('robocopy.exe', 135168), F('xcopy.exe', 49152), F('attrib.exe', 18432), F('fsutil.exe', 122880), F('sconfig.cmd', 1311), F('SConfig.ps1', 0),
      F('services.msc', 92745), F('compmgmt.msc', 113256), F('devmgmt.msc', 145059), F('diskmgmt.msc', 47662), F('eventvwr.msc', 145127),
      F('lusrmgr.msc', 144909), F('perfmon.msc', 145313), F('taskschd.msc', 144967), F('WF.msc', 113256), F('certmgr.msc', 63070),
      F('ncpa.cpl', 3584), F('sysdm.cpl', 81920), F('firewall.cpl', 2560), F('appwiz.cpl', 610304), F('timedate.cpl', 75776), F('inetcpl.cpl', 113664),
      F('ntoskrnl.exe', 12500248), F('kernel32.dll', 778240), F('user32.dll', 1830400), F('winlogon.exe', 905216), F('lsass.exe', 89448), F('svchost.exe', 57528));
    return D('',
      D('$Recycle.Bin', 'HS'),
      D('PerfLogs'),
      D('Program Files', D('Common Files'), D('Internet Explorer'), D('ModifiableWindowsApps'), D('Windows Defender'),
        D('Windows Defender Advanced Threat Protection'), D('Windows Mail'), D('Windows Media Player'), D('Windows NT'),
        D('Windows Photo Viewer'), D('WindowsApps', 'H'), D('WindowsPowerShell', D('Modules'), D('Scripts'))),
      D('Program Files (x86)', D('Common Files'), D('Internet Explorer'), D('Microsoft'), D('Windows Defender'), D('Windows Mail'),
        D('Windows Media Player'), D('Windows NT'), D('Windows Photo Viewer'), D('WindowsPowerShell')),
      D('ProgramData', 'H', D('Microsoft'), D('Packages'), D('regid.1991-06.com.microsoft'), D('USOPrivate'), D('USOShared')),
      D('Recovery', 'HS'),
      D('System Volume Information', 'HS'),
      D('Users', profile('Administrator'), D('Default', 'H', D('AppData', 'H'), D('Desktop'), D('Documents'), D('Downloads')),
        D('Public', D('Desktop', 'H'), D('Documents'), D('Downloads'), D('Music'), D('Pictures'), D('Videos'))),
      D('Windows', D('appcompat'), D('apppatch'), D('assembly'), D('Boot'), D('Cursors'), D('debug'), D('Fonts'), D('Globalization'), D('Help'),
        D('IME'), D('INF'), D('Logs'), D('Media'), D('Microsoft.NET'), D('Panther'), D('PolicyDefinitions'), D('Prefetch'), D('Provisioning'),
        D('Registration'), D('Resources'), D('SchCache'), D('schemas'), D('security'), D('ServiceProfiles'), D('servicing'), D('Setup'),
        D('SoftwareDistribution'), D('Speech'), D('System'), sys32, D('SystemApps'), D('SystemResources'), D('SysWOW64', D('WindowsPowerShell', D('v1.0', F('powershell.exe', 380928)))), D('Tasks'), D('Temp'),
        D('tracing'), D('Web', D('Wallpaper', D('Windows', F('img0.jpg', 452168), F('img19.jpg', 391246), F('img20.jpg', 418903), F('img21.jpg', 405517)))), D('WinSxS'),
        F('explorer.exe', 5345280), F('HelpPane.exe', 1068544), F('notepad.exe', 360448), F('regedit.exe', 371712),
        F('win.ini', WIN_INI), F('system.ini', SYSTEM_INI), F('bfsvc.exe', 103936)));
  }
  /** Folders that cannot be deleted or renamed (Access is denied). */
  const PROTECTED = ['c:\\windows', 'c:\\program files', 'c:\\program files (x86)', 'c:\\users', 'c:\\programdata', 'c:\\users\\administrator', 'c:\\recovery', 'c:\\system volume information', 'c:\\$recycle.bin'];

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
  WS.store.init('fs', s => {
    const files = {};
    const c = defaultC();
    if (WS.context && WS.context.labId === 'windows-filesystem') seedFilesystemLab(c, files);
    if (WS.context && WS.context.labId === 'windows-access') seedAccessLab(c);
    if (WS.context && WS.context.labId === 'windows-uac') seedUacLab(c);
    if (WS.context && WS.context.labId === 'windows-services') seedServicesLab(c);
    if (WS.context && WS.context.labId === 'windows-environment') seedEnvironmentLab(c);
    if (WS.context && WS.context.labId === 'windows-token') seedTokenLab(c);
    if (WS.context && WS.context.labId === 'windows-privileges') seedPrivilegeLab(c);
    if (WS.context && WS.context.labId === 'windows-security-descriptor') seedSdLab(c);
    if (WS.context && WS.context.labId === 'windows-dacl') seedDaclLab(c);
    if (WS.context && WS.context.labId === 'windows-sacl') seedSaclLab(c);
    if (WS.context && WS.context.labId === 'windows-inheritance') seedInheritLab(c);
    if (WS.context && WS.context.labId === 'windows-mic') seedMicLab(c);
    // Preset local accounts (labadmin, alice, ...) have real profile
    // folders under C:\Users, matching USERPROFILE from first sign-in.
    const users = c.children.users;
    const machineName = WS.context && WS.context.machine
      && ((WS.context.machine.identity && WS.context.machine.identity.computerName) || WS.context.machine.id);
    for (const cred of (WS.context && WS.context.credentials) || []) {
      if (machineName && cred.machine && cred.machine.toLowerCase() !== String(machineName).toLowerCase()) continue;
      const name = String(cred.username || '').trim();
      if (!name || /^(administrator|default|public|guest|defaultaccount|wdagutilityaccount)$/i.test(name)) continue;
      if (!users.children[name.toLowerCase()]) users.children[name.toLowerCase()] = profile(name);
    }
    s.fs = { drives: { C: c }, files };
  });
  /** The shared file-record table (hard links); created lazily for state saved before it existed. */
  const fileTable = () => { const d = WS.store.machineDomain('fs'); return d.files || (d.files = {}); };
  /** The data-bearing node behind a directory entry: the shared record for a hard link, else the entry itself. */
  const deref = node => (node && node.fileId ? fileTable()[node.fileId] || node : node);

  /* ---------------- paths ---------------- */
  const ENV = identity => {
    if (WS.env) {
      const built = WS.env.build(identity || currentIdentity() || WS.session);
      const out = { ...built };
      // Internal callers historically read upper-case keys.
      for (const [k, v] of Object.entries(built)) if (!(k.toUpperCase() in out)) out[k.toUpperCase()] = v;
      return out;
    }
    return {};
  };
  /** Expand %VAR% against an explicit process environment when given. */
  const expandEnv = (str, env) => {
    const source = env || ENV();
    return String(str).replace(/%([^%]+)%/g, (m, k) => {
      const key = Object.keys(source).find(x => x.toUpperCase() === k.toUpperCase());
      return key ? source[key] : m;
    });
  };

  /** parse('..\\x', 'C:\\Users') -> { drive: 'C', parts: ['x'] }  (also accepts / separators) */
  function parse(path, cwd) {
    let p = String(path == null ? '' : path).trim().replace(/\//g, '\\');
    if (/^"(.*)"$/.test(p)) p = p.slice(1, -1);
    p = expandEnv(p);
    let drive, rest;
    const m = p.match(/^([A-Za-z]):(.*)$/);
    const unc = p.match(/^\\\\([^\\]+)(?:\\([^\\]*))?(.*)$/);
    const base = cwd ? parse(cwd) : { drive: 'C', parts: [] };
    if (unc) { drive = `\\\\${unc[1]}\\${unc[2] || ''}`; rest = unc[3] || '\\'; }
    else if (m) {
      drive = m[1].toUpperCase(); rest = m[2];
      if (!rest.startsWith('\\')) { // "C:foo" relative to that drive's cwd: treat as root-relative unless same drive
        rest = (base.drive === drive ? '\\' + base.parts.join('\\') + '\\' : '\\') + rest;
      }
    } else if (p.startsWith('\\')) { drive = base.drive; rest = p; }
    else { drive = base.drive; rest = '\\' + base.parts.join('\\') + '\\' + p; }
    const parts = [];
    for (const seg of rest.split('\\')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') { parts.pop(); continue; }
      parts.push(seg.replace(/[. ]+$/, '') || seg);
    }
    // NTFS stream syntax: file.txt:training (or file.txt:training:$DATA) names a stream of the final file
    let stream = null;
    if (parts.length) {
      const sm = parts[parts.length - 1].match(/^(.+?):([^:\\]+?)(?::\$DATA)?$/i);
      if (sm) { parts[parts.length - 1] = sm[1]; stream = sm[2]; }
    }
    return { drive, parts, stream };
  }
  /** C:\dir, or \\server\share\dir for a UNC "drive" (parse() keeps \\server\share in drive). */
  const fmt = ({ drive, parts }) => (drive.length > 1 ? drive + (parts.length ? '\\' + parts.join('\\') : '') : drive + ':\\' + parts.join('\\'));
  /** Canonical full path with the real casing of existing items. */
  function full(path, cwd) {
    const p = parse(path, cwd);
    const out = [];
    let node;
    try { node = root(p.drive); } catch (e) { node = null; }
    if (p.drive.length > 1 && node) { const sh = uncParts(p.drive); const real = WS.smb.get(sh.share); if (real) p.drive = `\\\\${sh.server}\\${real.name}`; }
    for (const seg of p.parts) {
      const c = node && node.type === 'dir' && node.children ? node.children[seg.toLowerCase()] : null;
      out.push(c ? c.name : seg);
      try { node = enter(c, p); } catch (e) { node = null; }
    }
    return fmt({ drive: p.drive, parts: out }) + (p.stream ? ':' + p.stream : '');
  }

  function root(drive) {
    if (drive.length > 1) return remoteRoot(drive);
    const r = WS.store.machineDomain('fs').drives[drive];
    if (!r) {
      const m = mappedDrive(drive);
      if (m) return remoteRoot(m.remote);
      if (WS.storage && WS.storage.isCdrom(drive)) throw new FsError('NotReady', 'The device is not ready.', drive + ':\\');
      throw new FsError('NoDrive', `Cannot find drive. A drive with the name '${drive}' does not exist.`, drive + ':\\');
    }
    return r;
  }
  /** A mount point leads into the mounted volume's root; a mount whose volume is gone is an ordinary empty folder.
   *  A junction leads into its target directory (resolved afresh, so renaming the target's parents is seen at once).
   *  Reparse chains are depth-limited: a junction loop fails instead of recursing forever. */
  function enter(node, p, depth = 0) {
    if (!node) return node;
    if (node.junction) {
      if (depth > 32) throw new FsError('ReparseLoop', 'The name of the file cannot be resolved by the system.', fmt(p));
      const w = walk(node.junction, null, depth + 1);
      if (!w.node || w.node.type !== 'dir') throw notFound(parse(node.junction), false);
      return w.node;
    }
    if (!node.mount || !WS.storage || !WS.storage.mountTarget) return node;
    const t = WS.storage.mountTarget(node.mount);
    if (t === 'offline') throw new FsError('NotReady', 'The device is not ready.', fmt(p));
    if (t === 'raw') throw new FsError('NotReady', 'The volume does not contain a recognized file system.\nPlease make sure that all required file system drivers are loaded and that the volume is not corrupted.', fmt(p));
    return t || node;
  }
  /** -> { p, node, parent, entry, missingParent? }
   *  node is the resolved data node (a junction's target directory, a mount's volume root, a hard link's shared
   *  record); entry is the raw final directory entry when it differs from node (mount, junction or hard link), so
   *  rename/remove/attrib act on the name the path actually names. A junction whose target is gone still resolves
   *  to its entry (broken: true): Get-Item can inspect it, listing it fails as not found. */
  function walk(path, cwd, depth = 0) {
    const p = parse(path, cwd);
    let node = root(p.drive), parent = null, entry = null;
    for (let i = 0; i < p.parts.length; i++) {
      if (node.type !== 'dir' || !node.children) return { p, node: null, parent: null, missingParent: true };
      parent = node;
      entry = node.children[p.parts[i].toLowerCase()];
      if (!entry) return { p, node: null, parent: i === p.parts.length - 1 ? parent : null, missingParent: i < p.parts.length - 1 };
      const last = i === p.parts.length - 1;
      if (entry.fileId) { node = deref(entry); continue; }
      try { node = enter(entry, { drive: p.drive, parts: p.parts.slice(0, i + 1) }, depth); }
      catch (e) {
        if (last && entry.junction && e instanceof FsError && (e.code === 'NotFound' || e.code === 'PathNotFound'))
          return { p, node: entry, parent, entry, broken: true };
        throw e;
      }
    }
    const isEntry = entry && (entry.fileId || entry.junction || (entry.mount && node !== entry));
    return { p, node, parent, entry: isEntry ? entry : null };
  }
  const INVALID = /[<>:"/\\|?*\x00-\x1f]/;
  const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
  function checkName(name) {
    if (!name || INVALID.test(name) || RESERVED.test(name) || /^\.+$/.test(name)) throw new FsError('InvalidName', 'The filename, directory name, or volume label syntax is incorrect.', name);
  }
  const isProtected = (p) => PROTECTED.includes(fmt(p).toLowerCase());
  const touch = node => { node.modified = new Date().toISOString(); };
  const notFound = (p, file) => new FsError(file ? 'NotFound' : 'PathNotFound', `Cannot find path '${fmt(p)}' because it does not exist.`, fmt(p));
  const changed = () => WS.store.changed('fs');

  const byteLen = text => new Blob([text == null ? '' : text]).size;
  /** Default-stream length only: alternate streams never count towards Length. A junction contributes 0 (its
   *  target's bytes belong to the target tree, and following it could loop). */
  function sizeOf(node) {
    node = deref(node);
    if (!node) return 0;
    if (node.type === 'file') return node.size != null ? node.size : node.content != null ? byteLen(node.content) : 0;
    if (!node.children) return 0;
    return Object.values(node.children).reduce((a, c) => a + (c.junction ? 0 : sizeOf(c)), 0);
  }
  /** Named streams of a file node/record: [{ name, length }] (the default stream is not listed here). */
  const namedStreams = node => Object.values((deref(node) || {}).streams || {})
    .map(s => ({ name: s.name, length: byteLen(s.content) })).sort((a, b) => a.name.localeCompare(b.name));
  /** info(node, path, entry?): entry is the raw directory entry when node is the resolved target/record, so the
   *  name, link type and (for a junction) timestamps describe the name the path names, while size/attrs/timestamps
   *  of a hard link describe the shared record. `junction` stays the volume-mount target (Explorer); a directory
   *  junction reports linkType 'Junction' with linkTarget, a hard link linkType 'HardLink' with all its names. */
  function info(node, path, entry) {
    const data = deref(node);
    const name = (entry && entry.name) || node.name || path;
    const type = (entry && entry.type) || node.type;
    const attrs = (entry && entry.junction ? entry.attrs : data.attrs) || '';
    const created = (entry && entry.junction ? entry.created : data.created) || WS.sys.view().installDate;
    const modified = (entry && entry.junction ? entry.modified : data.modified) || created;
    const mountEntry = entry && entry.mount ? entry : node.mount ? node : null;
    return { type, name, path, size: type === 'file' ? sizeOf(data) : 0, created, modified,
      accessed: data.accessed || modified,
      attrs, hidden: /H/.test(attrs), system: /S/.test(attrs), readOnly: /R/.test(attrs),
      extension: type === 'file' && name.includes('.') ? name.slice(name.lastIndexOf('.')) : '',
      junction: mountEntry && WS.storage && WS.storage.mountTargetPath ? WS.storage.mountTargetPath(mountEntry.mount) : null,
      linkType: entry && entry.junction ? 'Junction' : entry && entry.fileId ? 'HardLink' : mountEntry ? 'Junction' : null,
      linkTarget: entry && entry.junction ? [entry.junction]
        : entry && entry.fileId ? hardlinkPaths(entry.fileId)
        : mountEntry && WS.storage && WS.storage.mountTargetPath ? [WS.storage.mountTargetPath(mountEntry.mount)] : null,
      streams: type === 'file' ? namedStreams(data) : [] };
  }
  /** Every directory-entry path naming a shared file record, across lettered drives and mounted volumes.
   *  Junctions are not followed (their target entries are reached by their real paths). */
  function hardlinkPaths(fileId) {
    const out = [];
    const seenMounts = new Set();
    const scan = (dir, base) => {
      for (const c of Object.values(dir.children || {})) {
        const p = base + '\\' + c.name;
        if (c.fileId === fileId) out.push(p);
        else if (c.type === 'dir' && !c.junction) {
          if (c.mount && WS.storage && WS.storage.mountTarget) {
            if (seenMounts.has(c.mount)) continue;
            seenMounts.add(c.mount);
            let t = null; try { t = WS.storage.mountTarget(c.mount); } catch (e) { t = null; }
            if (t && typeof t === 'object') scan(t, p);
          } else if (c.children) scan(c, p);
        }
      }
    };
    for (const [letter, tree] of Object.entries(WS.store.machineDomain('fs').drives)) scan(tree, letter + ':');
    return out.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  }

  /* ---------------- NTFS security descriptors ----------------
   * node.security = { owner: sid, protected: bool, aces: [{ sid, type: 'allow'|'deny',
   * rights: 'F'|'M'|'RX'|'R'|'W', oi, ci, io, np, inherited }],
   * saclProtected: bool, sacl: [{ sid, type: 'success'|'failure', rights, oi, ci, io, np,
   * inherited }] }. Nodes from the default
   * tree carry no descriptor and are unrestricted (their real ACLs are not
   * modelled); every node created at runtime gets one by inheritance, and
   * icacls edits it. Access checks run against the current identity: the
   * desktop session by default, or a runas identity inside withIdentity(). */
  let identityOverride = null;
  const currentIdentity = () => identityOverride || WS.session || null;
  async function withIdentity(identity, fn) {
    const previous = identityOverride;
    identityOverride = identity || null;
    try { return await fn(); } finally { identityOverride = previous; }
  }
  /* Synchronous variant for seeding/audit hooks that run inside another
   * identity's access check: the async form yields at await and would
   * leak the seeding identity into the caller's requireAccess. */
  function withIdentitySync(identity, fn) {
    const previous = identityOverride;
    identityOverride = identity || null;
    try { return fn(); } finally { identityOverride = previous; }
  }
  // Basic rights as access-mask bundles: every bundle carries
  // READ_CONTROL (Read permissions); only Full control carries
  // WRITE_DAC (Change permissions) and WRITE_OWNER. Modify is not
  // Full control precisely because it lacks those two.
  const RIGHTS_COVER = { F: ['read', 'write', 'execute', 'delete', 'readControl', 'writeDac'],
    M: ['read', 'write', 'execute', 'delete', 'readControl'],
    RX: ['read', 'execute', 'readControl'], R: ['read', 'readControl'], W: ['write', 'readControl'] };
  // Special (advanced) permission codes, as icacls names them. An ACE
  // rights value is either a basic bundle (F/M/RX/R/W) or a comma list
  // of these codes (e.g. 'WD,AD'); the list is stored as-is, never
  // rounded up to a bundle. Each code covers exactly one coarse bit,
  // and a coarse request is decided by its defining code: write data
  // (WD) for Write, so denying WA alone does not block writing a file
  // and denying WD,AD does not deny Read.
  const SPECIAL_COVER = { RD: 'read', REA: 'read', RA: 'read', X: 'execute',
    WD: 'write', AD: 'write', WEA: 'write', WA: 'write',
    DE: 'delete', DC: 'delete', RC: 'readControl', WDAC: 'writeDac', WO: 'writeDac' };
  const REQUEST_CODE = { read: 'RD', write: 'WD', execute: 'X', delete: 'DE',
    readControl: 'RC', writeDac: 'WDAC' };
  const isSpecialRights = rights => typeof rights === 'string' && rights.includes(',');
  function aceCovers(ace, right) {
    if (!isSpecialRights(ace.rights))
      return (RIGHTS_COVER[ace.rights] || []).includes(right);
    return ace.rights.split(',').includes(REQUEST_CODE[right]);
  }
  const coverOf = rights => isSpecialRights(rights)
    ? [...new Set(rights.split(',').map(code => SPECIAL_COVER[code]).filter(Boolean))]
    : (RIGHTS_COVER[rights] || []);
  function tokenOf(identity) {
    const token = identity && identity.uac && identity.uac.currentToken;
    const sids = (token && token.tokenSids) || (identity && identity.tokenSids)
      || (identity && identity.principalSid ? [identity.principalSid] : []);
    const denyOnly = new Set(((token && token.denyOnlySids) || []).map(s => s.toLowerCase()));
    return { enabled: new Set(sids.map(s => s.toLowerCase()).filter(s => !denyOnly.has(s))),
      denyOnly, all: new Set(sids.map(s => s.toLowerCase())) };
  }
  /** Real access check: deny ACEs match enabled and deny-only SIDs, allow
   * ACEs only enabled ones; the owner always holds READ_CONTROL/WRITE_DAC. */
  function accessAllowed(node, right, identity) {
    const sec = node && node.security;
    if (!sec) return true;
    const id = identity || currentIdentity();
    if (!id || !id.principalSid) return true;
    // Mandatory Integrity Control, evaluated before the DACL (and
    // before owner-implicit WRITE_DAC): a token below the object's
    // mandatory label is blocked for the access classes the label
    // policy names — NW (0x1, the default) write/delete/WRITE_DAC,
    // NR (0x2) read, NX (0x4) execute. An object with no explicit
    // label is treated as Medium/NW, which is what stops Low code
    // modifying unlabeled objects; READ_CONTROL (label query) is
    // not a read-data access and is not blocked here.
    {
      const rank = { Untrusted: 0, Low: 1, Medium: 2, High: 3, System: 4 };
      const tokenIl = (id.uac && id.uac.currentToken && id.uac.currentToken.integrityLevel)
        || id.integrityLevel || 'Medium';
      const objectIl = sec.integrity || 'Medium';
      const policy = sec.integrityPolicy == null ? 1 : sec.integrityPolicy;
      const bit = right === 'read' ? 2 : right === 'execute' ? 4
        : (right === 'write' || right === 'delete' || right === 'writeDac') ? 1 : 0;
      if (bit && (policy & bit)
        && (rank[tokenIl] == null ? 2 : rank[tokenIl]) < (rank[objectIl] == null ? 2 : rank[objectIl]))
        return false;
    }
    if ((right === 'readControl' || right === 'writeDac')
      && sec.owner && sec.owner.toLowerCase() === id.principalSid.toLowerCase()) return true;
    const token = tokenOf(id);
    // A group-owned object (owner Administrators) still lets a member
    // read the DACL with a filtered token; changing it needs the
    // enabled group (elevation), so writeDac is not granted here.
    if (right === 'readControl' && sec.owner && token.all.has(sec.owner.toLowerCase())) return true;
    // Canonical DACL order: explicit deny, explicit allow, then
    // inherited deny/allow by generation. The check stops at the
    // first ACE that decides the requested right, so an explicit
    // allow is not undone by an inherited deny, and a deny of Write
    // never blocks Read (rights are checked per requested bit).
    const ordered = [...(sec.aces || [])].sort((a, b) =>
      (a.inherited ? 1 : 0) - (b.inherited ? 1 : 0)
      || (a.type === 'deny' ? 0 : 1) - (b.type === 'deny' ? 0 : 1));
    for (const ace of ordered) {
      if (ace.io) continue; // (IO) inherit-only: applies to children, not this object
      if (!aceCovers(ace, right)) continue;
      const sid = ace.sid.toLowerCase();
      if (ace.type === 'deny' && token.all.has(sid)) return false;
      if (ace.type === 'allow' && token.enabled.has(sid)) return true;
    }
    // Administrators enabled in the token (elevated) can always read the DACL.
    if ((right === 'readControl' || right === 'writeDac') && token.enabled.has('s-1-5-32-544')) return true;
    return false;
  }
  function requireAccess(node, right, p) {
    if (!accessAllowed(node, right)) throw new FsError('AccessDenied', `Access to the path '${fmt(p)}' is denied.`, fmt(p));
  }
  /** Enabled privilege in the caller's captured token, if any. */
  function privilegeEnabled(name) {
    const id = currentIdentity();
    const token = id && id.uac && id.uac.currentToken;
    const privilege = token && (token.privileges || []).find(p => p.name === name);
    return !!(privilege && privilege.enabled);
  }
  /**
   * Directory traverse check on opening a known path: each ancestor
   * directory needs FILE_TRAVERSE (execute) unless the token holds the
   * enabled SeChangeNotifyPrivilege, which skips traversal checks
   * (it grants neither listing nor target access). Ancestors without a
   * modelled descriptor are unrestricted, as elsewhere.
   */
  function requireTraverse(p) {
    if (!p || !Array.isArray(p.parts) || p.parts.length < 2) return;
    if (privilegeEnabled('SeChangeNotifyPrivilege')) return;
    let node = root(p.drive);
    for (let i = 0; i < p.parts.length - 1; i++) {
      const entry = node && node.children && node.children[p.parts[i].toLowerCase()];
      if (!entry) return;
      node = deref(entry);
      if (node && node.security && !accessAllowed(node, 'execute'))
        throw new FsError('AccessDenied', `Access to the path '${fmt(p)}' is denied.`, fmt(p));
      try { node = enter(entry, { drive: p.drive, parts: p.parts.slice(0, i + 1) }); }
      catch (e) { return; }
    }
  }
  /**
   * Backup/restore intent (FILE_FLAG_BACKUP_SEMANTICS): with the
   * matching privilege enabled, the open overrides the target DACL for
   * read (SeBackupPrivilege) or write (SeRestorePrivilege) only.
   * Ordinary opens are always evaluated against the DACL.
   */
  function backupIntentAllowed(right, opts) {
    if (!opts || !opts.backupSemantics) return false;
    return privilegeEnabled(right === 'write' ? 'SeRestorePrivilege' : 'SeBackupPrivilege');
  }
  const defaultAces = () => [
    { sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true, inherited: true },
    { sid: 'S-1-5-18', type: 'allow', rights: 'F', oi: true, ci: true, inherited: true },
    { sid: 'S-1-5-32-545', type: 'allow', rights: 'RX', oi: true, ci: true, inherited: true },
    { sid: 'S-1-5-11', type: 'allow', rights: 'M', oi: true, ci: true, inherited: true }
  ];
  /** ACE inheritance (MS-DTYP ComputeInheritedAclFromParent): a file
   *  takes OI ACEs as effective entries with propagation flags
   *  cleared; a directory takes CI ACEs (flags kept unless NP clears
   *  them) and OI-only ACEs as inherit-only carriers so they can
   *  still reach files below — an OI+NP ACE does not enter a
   *  directory at all. IO is cleared on the effective copy. An
   *  effective CREATOR OWNER (S-1-3-0) copy is substituted with the
   *  child owner's SID; an inherit-only carrier keeps the
   *  placeholder for the next level. Same rules for DACL and SACL. */
  function inheritAces(list, isDir, ownerSid) {
    const out = [];
    for (const ace of list || []) {
      if (!isDir) {
        if (!ace.oi) continue;
        out.push({ sid: ace.sid === 'S-1-3-0' && ownerSid ? ownerSid : ace.sid,
          type: ace.type, rights: ace.rights,
          oi: false, ci: false, io: false, np: false, inherited: true });
      } else if (ace.ci) {
        const effective = !ace.io || ace.np;
        out.push({ sid: ace.sid === 'S-1-3-0' && ownerSid && effective ? ownerSid : ace.sid,
          type: ace.type, rights: ace.rights,
          oi: ace.np ? false : !!ace.oi, ci: ace.np ? false : true,
          io: false, np: false, inherited: true });
      } else if (ace.oi && !ace.np) {
        out.push({ sid: ace.sid, type: ace.type, rights: ace.rights,
          oi: true, ci: false, io: true, np: false, inherited: true });
      }
    }
    return out;
  }
  function inheritSecurity(parent, isDir) {
    const creator = (currentIdentity() && currentIdentity().principalSid) || 'S-1-5-18';
    const source = parent && parent.security ? parent.security.aces : defaultAces();
    const saclSource = parent && parent.security ? parent.security.sacl : [];
    return { owner: creator, protected: false, aces: inheritAces(source, isDir, creator),
      saclProtected: false, sacl: inheritAces(saclSource, isDir, creator) };
  }
  function securityOf(path, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.security) return { node: w.node, security: w.node.security, path: full(path, cwd) };
    return { node: w.node, path: full(path, cwd),
      security: { owner: 'S-1-5-32-544', protected: false, aces: defaultAces() } };
  }
  const SDDL_RIGHTS = { F: 'FA', M: '0x1301bf', RX: '0x1200a9', R: '0x120089', W: '0x100116' };
  const SPECIAL_MASK = { RD: 0x1, WD: 0x2, AD: 0x4, REA: 0x8, WEA: 0x10, X: 0x20,
    DC: 0x40, RA: 0x80, WA: 0x100, DE: 0x10000, RC: 0x20000, WDAC: 0x40000, WO: 0x80000 };
  const sddlRights = rights => SDDL_RIGHTS[rights]
    || '0x' + rights.split(',').reduce((mask, code) => mask | (SPECIAL_MASK[code] || 0), 0).toString(16);
  function sddlOf(security) {
    const flags = ace => `${ace.oi ? 'OI' : ''}${ace.ci ? 'CI' : ''}${ace.np ? 'NP' : ''}${ace.io ? 'IO' : ''}${ace.inherited ? 'ID' : ''}`;
    const aces = (security.aces || []).map(ace =>
      `(${ace.type === 'deny' ? 'D' : 'A'};${flags(ace)};${sddlRights(ace.rights)};;;${ace.sid})`).join('');
    const sacl = (security.sacl || []).map(ace =>
      `(AU;${flags(ace)}${ace.type === 'both' ? 'SAFA' : ace.type === 'failure' ? 'FA' : 'SA'};${sddlRights(ace.rights)};;;${ace.sid})`).join('');
    // The mandatory label is a SYSTEM_MANDATORY_LABEL_ACE in the
    // SACL: (ML;;<policy>;;;<integrity SID alias>). No explicit
    // label serializes as no ML ACE (effective Medium), which is
    // distinct from an explicit Medium label.
    const labelAlias = { Low: 'LW', Medium: 'ME', High: 'HI', System: 'SI' }[security.integrity];
    const policy = security.integrityPolicy == null ? 1 : security.integrityPolicy;
    const policyText = `${policy & 1 ? 'NW' : ''}${policy & 2 ? 'NR' : ''}${policy & 4 ? 'NX' : ''}` || '0x0';
    const label = labelAlias ? `(ML;;${policyText};;;${labelAlias})` : '';
    return `O:${security.owner || 'S-1-5-32-544'}G:${security.group || 'S-1-5-32-544'}D:${security.protected ? 'P' : ''}${aces}`
      + (sacl || label || security.saclProtected ? `S:${security.saclProtected ? 'P' : ''}${label}${sacl}` : '');
  }
  const WELL_KNOWN_NAMES = {
    'S-1-1-0': 'Everyone', 'S-1-5-11': 'NT AUTHORITY\\Authenticated Users',
    'S-1-5-18': 'NT AUTHORITY\\SYSTEM', 'S-1-5-19': 'NT AUTHORITY\\LOCAL SERVICE',
    'S-1-5-20': 'NT AUTHORITY\\NETWORK SERVICE', 'S-1-5-32-544': 'BUILTIN\\Administrators',
    'S-1-5-32-545': 'BUILTIN\\Users', 'S-1-5-32-546': 'BUILTIN\\Guests',
    'S-1-3-0': 'CREATOR OWNER', 'S-1-3-1': 'CREATOR GROUP'
  };
  /** SID -> display name; an unresolvable SID (deleted account) stays numeric, as icacls shows it. */
  function sidName(sid) {
    if (WELL_KNOWN_NAMES[sid]) return WELL_KNOWN_NAMES[sid];
    if (WS.sam) {
      const user = WS.sam.users().find(u => u.sid.toLowerCase() === sid.toLowerCase());
      if (user) return `${WS.sys.name}\\${user.name}`;
      const group = WS.sam.groups().find(g => g.sid.toLowerCase() === sid.toLowerCase());
      if (group) return `${group.builtin ? 'BUILTIN' : WS.sys.name}\\${group.name}`;
    }
    return sid;
  }

  /* ---------------- Lab 15 security-descriptor teaching state ----------------
   * Audit of real operations on C:\WinLab-SD (reads/writes/Get-Acl/
   * inspector demos) with the caller's captured token facts, published
   * as lab.sd for the checker. SACL success ACEs generate 4663 only
   * when the AuditObjectAccess policy, the ACE and the actual access
   * all match; the SACL never grants access. */
  const sdAudit = [];
  let sdDemos = {};
  const isSdPath = path => /^C:\\WinLab-SD\\/i.test(String(path || ''));
  function publishSdLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-security-descriptor') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const rawSec = name => {
        try { const w = walk('C:\\WinLab-SD\\' + name); return w.node ? JSON.parse(JSON.stringify(w.node.security || null)) : null; }
        catch (e) { return null; }
      };
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [];
      let events = [];
      try { events = (WS.evt.list('Security') || []).filter(e => e.id === 4663)
        .map(e => ({ id: e.id, message: e.message })); } catch (e) {}
      m.setVolatile('lab.sd', { audit: sdAudit.slice(-300), users, groups, demos: sdDemos, events,
        report: rawSec('report.txt'), private: rawSec('private.txt'), auditFile: rawSec('audit.txt'),
        ownerTest: rawSec('owner-test.txt'), inheritTest: rawSec('inherit-test.txt') });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordSd(action, detail, ok, extra) {
    if (!WS.context || WS.context.labId !== 'windows-security-descriptor') return;
    const id = currentIdentity() || {};
    const token = id.uac && id.uac.currentToken;
    sdAudit.push({ action, detail: detail || null, ok: !!ok, at: new Date().toISOString(),
      principalName: id.principalName || id.user || null, principalSid: id.principalSid || null,
      tokenSids: (token && token.tokenSids) || id.tokenSids || [],
      denyOnlySids: (token && token.denyOnlySids) || [],
      integrityLevel: (token && token.integrityLevel) || null,
      isElevated: !!(token && token.isElevated), ...(extra || {}) });
    if (sdAudit.length > 500) sdAudit.splice(0, sdAudit.length - 500);
    publishSdLab();
  }
  /** After a successful/failed data access on a Lab 15 file: record it
   *  and, on success, emit 4663 when a SACL success ACE matches the
   *  caller's token and the AuditObjectAccess policy allows success. */
  function sdAccessHook(path, right, ok) {
    if (!isSdPath(path)) return;
    recordSd(right === 'write' ? 'write' : 'read', path, ok);
    // 4663 generation itself lives in the shared SACL audit engine
    // (saclAccessHook); this hook only records the Lab 15 operation.
  }
  const SDDL_ALIASES = { BA: 'S-1-5-32-544', BU: 'S-1-5-32-545', SY: 'S-1-5-18',
    WD: 'S-1-1-0', AU: 'S-1-5-11', CO: 'S-1-3-0', BG: 'S-1-5-32-546',
    LS: 'S-1-5-19', NS: 'S-1-5-20', AN: 'S-1-5-7', IU: 'S-1-5-4',
    LW: 'S-1-16-4096', ME: 'S-1-16-8192', HI: 'S-1-16-12288', SI: 'S-1-16-16384' };
  const SDDL_MASKS = { FA: 0x1f01ff, FR: 0x120089, FW: 0x120116, FX: 0x1200a0,
    GA: 0x10000000, GR: 0x80000000, GW: 0x40000000, GX: 0x20000000,
    RC: 0x20000, WD: 0x40000, WO: 0x80000, DE: 0x10000, SD: 0x10000,
    CC: 0x1, DC: 0x2, LC: 0x4, SW: 0x8, RP: 0x10, WP: 0x20, DT: 0x40,
    LO: 0x80, CR: 0x100, NW: 0x1, NR: 0x2, NX: 0x4 };
  const sidFromSddl = v => SDDL_ALIASES[v] || (/^S-\d+(-\d+)+$/i.test(v) ? v.toUpperCase() : null);
  /** Parse an SDDL string (O:/G:/D:/S:) into components. Invalid input
   *  throws; absent sections stay null (never invented defaults). */
  function parseSddl(text) {
    const src = String(text || '').trim();
    if (!src) throw new Error('The security descriptor string is invalid.');
    const sections = {};
    const re = /([OGDS]):/g; let m; const marks = [];
    while ((m = re.exec(src))) marks.push({ key: m[1], at: m.index, body: m.index + 2 });
    if (!marks.length || marks[0].at !== 0) throw new Error('The security descriptor string is invalid.');
    marks.forEach((mark, i) => {
      sections[mark.key] = src.slice(mark.body, i + 1 < marks.length ? marks[i + 1].at : undefined);
    });
    const parseAcl = body => {
      if (body == null) return null;
      const paren = body.indexOf('(');
      const flags = paren < 0 ? body : body.slice(0, paren);
      if (!/^(P|AI|AR)*$/.test(flags)) throw new Error('The security descriptor string is invalid.');
      const aces = [];
      const aceRe = /\(([^()]*)\)/g; let a; let consumed = paren < 0 ? body.length : paren;
      while ((a = aceRe.exec(body))) {
        consumed = a.index + a[0].length;
        const f = a[1].split(';');
        if (f.length !== 6) throw new Error('The security descriptor string is invalid.');
        const sid = sidFromSddl(f[5]);
        if (!sid || !/^(A|D|AU|ML)$/.test(f[0])) throw new Error('The security descriptor string is invalid.');
        let mask = 0;
        if (/^0x[0-9a-f]+$/i.test(f[2])) mask = parseInt(f[2], 16) >>> 0;
        else {
          if (f[2].length % 2) throw new Error('The security descriptor string is invalid.');
          for (let i = 0; i < f[2].length; i += 2) {
            const code = f[2].slice(i, i + 2).toUpperCase();
            if (!(code in SDDL_MASKS)) throw new Error('The security descriptor string is invalid.');
            mask = (mask | SDDL_MASKS[code]) >>> 0;
          }
        }
        aces.push({ aceType: f[0] === 'A' ? 'AccessAllowed' : f[0] === 'D' ? 'AccessDenied'
            : f[0] === 'AU' ? 'SystemAudit' : 'SystemMandatoryLabel',
          aceFlags: f[1], accessMask: mask, objectType: f[3] || null,
          inheritedObjectType: f[4] || null, sid });
      }
      if (consumed !== body.length) throw new Error('The security descriptor string is invalid.');
      return { flags, protected: flags.includes('P'), autoInherited: flags.includes('AI'), aces };
    };
    const owner = sections.O != null ? sidFromSddl(sections.O) : null;
    const group = sections.G != null ? sidFromSddl(sections.G) : null;
    if ((sections.O != null && !owner) || (sections.G != null && !group))
      throw new Error('The security descriptor string is invalid.');
    const dacl = parseAcl(sections.D), sacl = parseAcl(sections.S);
    let control = 0x8000;
    if (dacl) control |= 0x0004; if (sacl) control |= 0x0010;
    if (dacl && dacl.protected) control |= 0x1000;
    if (sacl && sacl.protected) control |= 0x2000;
    if (dacl && dacl.autoInherited) control |= 0x0400;
    if (sacl && sacl.autoInherited) control |= 0x0800;
    return { owner, group, dacl, sacl, controlFlags: control, sddl: src };
  }
  const sidBytes = sid => {
    const parts = String(sid).split('-').slice(1).map(Number);
    const out = [parts[0], parts.length - 2, 0, 0,
      (parts[1] >>> 24) & 255, (parts[1] >>> 16) & 255, (parts[1] >>> 8) & 255, parts[1] & 255];
    for (const sub of parts.slice(2)) out.push(sub & 255, (sub >>> 8) & 255, (sub >>> 16) & 255, (sub >>> 24) & 255);
    return out;
  };
  const sidFromBytes = (bytes, at) => {
    const rev = bytes[at], count = bytes[at + 1];
    const auth = ((bytes[at + 4] << 24) | (bytes[at + 5] << 16) | (bytes[at + 6] << 8) | bytes[at + 7]) >>> 0;
    const subs = [];
    for (let i = 0; i < count; i++) {
      const o = at + 8 + i * 4;
      subs.push(((bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0));
    }
    return `S-${rev}-${auth}` + (subs.length ? '-' + subs.join('-') : '');
  };
  /** Self-relative binary form: 20-byte header (revision, sbz1,
   *  control, owner/group/sacl/dacl offsets), then ACLs and SIDs. */
  function sddlBinary(parsed) {
    const aclBytes = acl => {
      if (!acl) return [];
      const aces = acl.aces.map(a => {
        const sid = sidBytes(a.sid);
        const size = 8 + sid.length;
        const type = a.aceType === 'AccessAllowed' ? 0 : a.aceType === 'AccessDenied' ? 1
          : a.aceType === 'SystemAudit' ? 2 : 0x11;
        let flags = 0;
        if (a.aceFlags.includes('OI')) flags |= 1;
        if (a.aceFlags.includes('CI')) flags |= 2;
        if (a.aceFlags.includes('NP')) flags |= 4;
        if (a.aceFlags.includes('IO')) flags |= 8;
        if (a.aceFlags.includes('ID')) flags |= 0x10;
        if (a.aceFlags.includes('SA')) flags |= 0x40;
        if (a.aceFlags.includes('FA')) flags |= 0x80;
        return [type, flags, size & 255, (size >>> 8) & 255,
          a.accessMask & 255, (a.accessMask >>> 8) & 255, (a.accessMask >>> 16) & 255,
          (a.accessMask >>> 24) & 255, ...sid];
      });
      const size = 8 + aces.reduce((n, a) => n + a.length, 0);
      return [2, 0, size & 255, (size >>> 8) & 255, aces.length & 255,
        (aces.length >>> 8) & 255, 0, 0, ...aces.flat()];
    };
    const sacl = aclBytes(parsed.sacl), dacl = aclBytes(parsed.dacl);
    const owner = parsed.owner ? sidBytes(parsed.owner) : [];
    const group = parsed.group ? sidBytes(parsed.group) : [];
    const saclAt = sacl.length ? 20 : 0;
    const daclAt = dacl.length ? 20 + sacl.length : 0;
    const ownerAt = owner.length ? 20 + sacl.length + dacl.length : 0;
    const groupAt = group.length ? ownerAt + owner.length : 0;
    const u16 = v => [v & 255, (v >>> 8) & 255];
    const u32 = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
    return [1, 0, ...u16(parsed.controlFlags), ...u32(ownerAt), ...u32(groupAt),
      ...u32(saclAt), ...u32(daclAt), ...sacl, ...dacl, ...owner, ...group];
  }
  function parseBinarySd(bytes) {
    const b = Array.from(bytes || [], x => Number(x) & 255);
    if (b.length < 20 || b[0] !== 1) throw new Error('The security descriptor is invalid.');
    const u16 = at => b[at] | (b[at + 1] << 8);
    const u32 = at => (b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24)) >>> 0;
    const aclAt = at => {
      if (!at) return null;
      const count = u16(at + 4); const aces = []; let cur = at + 8;
      for (let i = 0; i < count; i++) {
        const size = u16(cur + 2);
        aces.push({ aceType: b[cur], aceFlags: b[cur + 1], accessMask: u32(cur + 4),
          sid: sidFromBytes(b, cur + 8) });
        cur += size;
      }
      return { aces };
    };
    return { revision: b[0], controlFlags: u16(2),
      owner: u32(4) ? sidFromBytes(b, u32(4)) : null,
      group: u32(8) ? sidFromBytes(b, u32(8)) : null,
      sacl: aclAt(u32(12)), dacl: aclAt(u32(16)),
      offsets: { owner: u32(4), group: u32(8), sacl: u32(12), dacl: u32(16) } };
  }
  /** Task 5 virtual objects: absent / NULL / empty DACL are three
   *  distinct states; only the empty DACL fails the DACL check for a
   *  non-owner requesting FILE_READ_DATA. */
  function sdVirtualDemo() {
    const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    const objects = [
      { name: 'absent-dacl', daclPresent: false, daclPointer: 'absent', aceCount: null, readAllowed: true },
      { name: 'null-dacl', daclPresent: true, daclPointer: 'null', aceCount: null, readAllowed: true },
      { name: 'empty-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false }
    ];
    sdDemos = { ...sdDemos, virtual: { subject: bob ? bob.sid : null, objects } };
    recordSd('virtual-demo', 'absent/null/empty', true);
    return sdDemos.virtual;
  }
  function sdSddlDemo() {
    const parsed = parseSddl('O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)');
    let invalidRejected = false;
    try { parseSddl('O:ZZD:P(A;;FA;;;SY)'); } catch (e) { invalidRejected = true; }
    const bytes = sddlBinary(parsed);
    const round = parseBinarySd(bytes);
    sdDemos = { ...sdDemos, sddl: { owner: parsed.owner, group: parsed.group,
      controlFlags: parsed.controlFlags, aceCount: parsed.dacl.aces.length, invalidRejected },
      binary: { length: bytes.length, revision: round.revision, controlFlags: round.controlFlags,
        offsets: round.offsets, owner: round.owner, group: round.group,
        daclAceCount: round.dacl ? round.dacl.aces.length : null } };
    recordSd('sddl-demo', parsed.sddl, true);
    return { parsed, bytes, round, invalidRejected };
  }
  /* ---------------- Lab 16 DACL access-check engine ----------------
   * Sequential AccessCheck over the ACEs in their stored order (never
   * re-sorted here: canonical order is an editing property, the check
   * itself walks the list as written). Explicit-mask requests shrink
   * RemainingAccess bit by bit; a matching deny that intersects the
   * still-unsatisfied remainder denies at once; the check grants as
   * soon as the remainder reaches zero, so later ACEs are not read.
   * Allow ACEs match enabled SIDs only; deny ACEs also match
   * deny-only SIDs; disabled non-deny-only SIDs match neither.
   * Inherit-only ACEs do not apply to the object itself.
   * MAXIMUM_ALLOWED (0x02000000) computes the granted set instead:
   * allow bits accumulate, deny bits block only bits not yet granted.
   * Generic bits are expanded through the object type's mapping
   * (MapGenericMask) before the walk. */
  const BUNDLE_MASK = { F: 0x1f01ff, M: 0x1301bf, RX: 0x1200a9, R: 0x120089, W: 0x120116 };
  const aceMask = rights => BUNDLE_MASK[rights]
    || String(rights).split(',').reduce((m, c) => m | (SPECIAL_MASK[c] || 0), 0);
  const GENERIC_MAPPING = {
    file: { read: 0x120089, write: 0x120116, execute: 0x1200a0, all: 0x1f01ff },
    registry: { read: 0x20019, write: 0x20006, execute: 0x20019, all: 0xf003f },
    service: { read: 0x2008d, write: 0x20002, execute: 0x20170, all: 0xf01ff }
  };
  const MAXIMUM_ALLOWED = 0x02000000;
  function mapGenericMask(mask, objectType) {
    const map = GENERIC_MAPPING[objectType] || GENERIC_MAPPING.file;
    let out = mask & 0x0fffffff;
    if (mask & 0x80000000) out |= map.read;
    if (mask & 0x40000000) out |= map.write;
    if (mask & 0x20000000) out |= map.execute;
    if (mask & 0x10000000) out |= map.all;
    return out >>> 0;
  }
  /** aces: [{sid,type:'allow'|'deny',mask,io,inherited}];
   * token: {enabled:[sid], denyOnly:[sid]}. Returns the decision and
   * a per-ACE trace (matched, remaining before/after, outcome). */
  function accessCheck(aces, token, requestMask, objectType) {
    const enabled = new Set((token.enabled || []).map(s => s.toLowerCase()));
    const denyOnly = new Set((token.denyOnly || []).map(s => s.toLowerCase()));
    const trace = [];
    if (requestMask & MAXIMUM_ALLOWED) {
      let granted = 0, blocked = 0;
      (aces || []).forEach((a, i) => {
        const sid = String(a.sid).toLowerCase();
        const matched = !a.io && (a.type === 'deny'
          ? enabled.has(sid) || denyOnly.has(sid) : enabled.has(sid));
        if (matched && a.type === 'deny') blocked |= a.mask & ~granted;
        if (matched && a.type === 'allow') granted |= a.mask & ~blocked;
        trace.push({ index: i, type: a.type, sid: a.sid, mask: a.mask, matched,
          granted: granted >>> 0, outcome: matched ? a.type : 'skip' });
      });
      const specific = mapGenericMask(requestMask & ~MAXIMUM_ALLOWED, objectType);
      const ok = (granted & specific) === specific;
      return { granted: ok, grantedMask: granted >>> 0, remaining: (specific & ~granted) >>> 0, trace };
    }
    let remaining = mapGenericMask(requestMask, objectType);
    let granted = false, decidedAt = -1;
    for (let i = 0; i < (aces || []).length; i++) {
      const a = aces[i];
      const sid = String(a.sid).toLowerCase();
      const matched = !a.io && (a.type === 'deny'
        ? enabled.has(sid) || denyOnly.has(sid) : enabled.has(sid));
      const before = remaining;
      let outcome = 'skip';
      if (matched && a.type === 'deny' && (a.mask & remaining)) {
        outcome = 'deny'; decidedAt = i;
        trace.push({ index: i, type: a.type, sid: a.sid, mask: a.mask, matched,
          remainingBefore: before >>> 0, remainingAfter: remaining >>> 0, outcome });
        break;
      }
      if (matched && a.type === 'allow') {
        remaining &= ~a.mask;
        outcome = remaining === 0 ? 'grant' : 'partial';
      } else if (matched) outcome = 'no-intersect';
      trace.push({ index: i, type: a.type, sid: a.sid, mask: a.mask, matched,
        remainingBefore: before >>> 0, remainingAfter: remaining >>> 0, outcome });
      if (remaining === 0) { granted = true; decidedAt = i; break; }
    }
    return { granted, grantedMask: (mapGenericMask(requestMask, objectType) & ~remaining) >>> 0,
      remaining: remaining >>> 0, decidedAt, trace };
  }
  /** Canonical DACL order: explicit deny, explicit allow, inherited
   * deny, inherited allow. Editing tools write this order; the access
   * check does not depend on it. */
  function isCanonical(aces) {
    const rank = a => (a.inherited ? 2 : 0) + (a.type === 'deny' ? 0 : 1);
    let last = -1;
    for (const a of aces || []) { const r = rank(a); if (r < last) return false; last = r; }
    return true;
  }

  /* Lab 16 audit + observer demos, published as lab.dacl. Demos run
   * the engine above over ACE lists built from the real SAM SIDs and
   * the fixture descriptors; nothing is a stored answer. */
  const daclAudit = [];
  let daclDemos = {};
  const isDaclPath = path => /^C:\\WinLab-DACL\\/i.test(String(path || ''));
  function publishDaclLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-dacl') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const rawSec = name => {
        try { const w = walk('C:\\WinLab-DACL\\' + name); return w.node ? JSON.parse(JSON.stringify(w.node.security || null)) : null; }
        catch (e) { return null; }
      };
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [];
      m.setVolatile('lab.dacl', { audit: daclAudit.slice(-300), users, groups, demos: daclDemos,
        report: rawSec('report.txt'), narrow: rawSec('narrow.txt'), edit: rawSec('edit.txt'),
        handle: rawSec('handle.txt'), review: rawSec('review.txt') });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordDacl(action, detail, ok, extra) {
    if (!WS.context || WS.context.labId !== 'windows-dacl') return;
    const id = currentIdentity() || {};
    const token = id.uac && id.uac.currentToken;
    daclAudit.push({ action, detail: detail || null, ok: !!ok, at: new Date().toISOString(),
      principalName: id.principalName || id.user || null, principalSid: id.principalSid || null,
      tokenSids: (token && token.tokenSids) || id.tokenSids || [],
      denyOnlySids: (token && token.denyOnlySids) || [],
      isElevated: !!(token && token.isElevated), ...(extra || {}) });
    if (daclAudit.length > 500) daclAudit.splice(0, daclAudit.length - 500);
    publishDaclLab();
  }
  function daclAccessHook(path, right, ok) {
    if (!isDaclPath(path)) return;
    recordDacl(right === 'write' ? 'write' : 'read', path, ok);
  }

  /* ---------------- SACL object-access auditing (Lab 17) ----------------
   * Real audit generation: an event is written only when the File
   * System advanced audit subcategory allows the outcome AND a SACL
   * audit ACE on the object matches the subject (principal or any
   * token group SID, deny-only included — auditing records the
   * subject, it does not grant) and the requested access mask.
   * Handle request -> 4656 (success or failure); actual use of a
   * granted right -> 4663 (success only, never for a denial);
   * DACL change -> 4670 when a success WRITE_DAC audit ACE matches.
   * The SACL never changes the DACL decision. */
  const AUDIT_MASKS = { read: 0x1, write: 0x2, append: 0x6, delete: 0x10000, writeDac: 0x40000 };
  const AUDIT_ACCESS_NAMES = { read: 'ReadData (or ListDirectory)',
    write: 'WriteData (or AddFile)', append: 'WriteData (or AddFile)\n\t\t\t\tAppendData (or AddSubdirectory or CreatePipeInstance)',
    delete: 'DELETE', writeDac: 'WRITE_DAC' };
  const saclAudit = [];
  const isSaclPath = path => /^C:\\WinLab-Audit\\/i.test(String(path || ''));
  function publishSaclLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-sacl') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const rawSec = name => {
        try { const w = walk('C:\\WinLab-Audit\\' + name); return w.node ? JSON.parse(JSON.stringify(w.node.security || null)) : null; }
        catch (e) { return null; }
      };
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      let events = [];
      try {
        events = (WS.evt.list('Security') || [])
          .filter(e => [4656, 4663, 4670].includes(e.id))
          .map(e => ({ id: e.id, record: e.record, level: e.level, message: e.message, data: e.data || null }));
      } catch (e) {}
      m.setVolatile('lab.sacl', { audit: saclAudit.slice(-400), users, events,
        policy: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File System') : null,
        report: rawSec('report.txt'), quiet: rawSec('quiet.txt'), practice: rawSec('practice.txt') });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordSacl(action, detail, ok, extra) {
    if (!WS.context || WS.context.labId !== 'windows-sacl') return;
    const id = currentIdentity() || {};
    const token = id.uac && id.uac.currentToken;
    saclAudit.push({ action, detail: detail || null, ok: !!ok, at: new Date().toISOString(),
      principalName: id.principalName || id.user || null, principalSid: id.principalSid || null,
      isElevated: !!(token && token.isElevated),
      policy: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File System') : null,
      ...(extra || {}) });
    if (saclAudit.length > 600) saclAudit.splice(0, saclAudit.length - 600);
    publishSaclLab();
  }
  /** Matching audit ACEs for this subject/outcome/mask, or []. */
  function auditMatches(node, outcome, mask) {
    const sacl = (node && node.security && node.security.sacl) || [];
    if (!sacl.length) return [];
    const token = tokenOf(currentIdentity());
    return sacl.filter(ace => !ace.io
      && (ace.type === outcome || ace.type === 'both')
      && token.all.has(String(ace.sid).toLowerCase())
      && (aceMask(ace.rights) & mask) !== 0);
  }
  /** Emit the object-access audit event for one phase of an operation.
   *  Returns the event id written, or null when policy/ACE do not match. */
  function emitObjectAudit(path, node, right, ok, phase) {
    try {
      if (!node || !node.security || !WS.evt || !WS.evt.audit) return null;
      const outcome = ok ? 'success' : 'failure';
      const mask = AUDIT_MASKS[right] || 0x1;
      if (!auditMatches(node, outcome, mask).length) return null;
      const id = currentIdentity() || {};
      const eventId = phase === 'use' ? 4663 : 4656;
      const entry = WS.evt.audit(eventId, 'File System',
        eventId === 4663 ? 'An attempt was made to access an object.'
          : 'A handle to an object was requested.', [
          ['Object', [['Object Server', 'Security'], ['Object Type', 'File'],
            ['Object Name', path], ['Handle ID', ok ? '0x4a8' : '0x0']]],
          ['Access Request Information', [['Accesses', AUDIT_ACCESS_NAMES[right] || right],
            ['Access Mask', '0x' + mask.toString(16)]]]
        ], outcome, {
          SubjectUserSid: id.principalSid || '-', SubjectUserName: id.principalName || id.user || '-',
          SubjectDomainName: WS.sys.name,
          SubjectLogonId: id.authenticationId
            ? '0x' + (((BigInt(id.authenticationId.highPart >>> 0) << 32n)
              | BigInt(id.authenticationId.lowPart >>> 0)).toString(16)) : '-',
          ObjectType: 'File', ObjectName: path,
          HandleId: ok ? '0x4a8' : '0x0', AccessMask: '0x' + mask.toString(16),
          AccessList: AUDIT_ACCESS_NAMES[right] || right,
          ProcessName: id.auditProcessName || 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
        });
      return entry ? eventId : null;
    } catch (e) { return null; }
  }
  /** Hook for Lab 17 fixture operations: record the real operation
   *  (with the policy in force and events it produced) for the
   *  checker, and generate audit events through the engine above. */
  function saclAccessHook(path, right, ok, node) {
    const events = [];
    if (node) {
      const req = emitObjectAudit(path, node, right, ok, 'request');
      if (req) events.push(req);
      if (ok) {
        const use = emitObjectAudit(path, node, right, true, 'use');
        if (use) events.push(use);
      }
    }
    if (isSaclPath(path))
      recordSacl(right === 'read' ? 'read' : 'write', path, ok, { right, events });
    if (isInheritPath(path))
      recordInherit(right === 'read' ? 'read' : 'write', path, ok, { right, events });
    if (isMicPath(path))
      recordMic(right === 'read' ? 'read' : 'write', path, ok, { right });
    if (events.length) { publishSaclLab(); publishSdLab(); publishDaclLab(); publishInheritLab(); }
    return events;
  }

  /* ---------------- Lab 18 inheritance teaching state ----------------
   * Operation audit + full descriptor tree of C:\WinLab-Inherit and
   * D:\Destination, published as lab.inherit for the checker. The
   * descriptors are the real engine state after propagation. */
  const inheritAudit = [];
  let inheritDemos = {};
  const isInheritPath = path => /^[CD]:\\(WinLab-Inherit|Destination)(\\|$)/i.test(String(path || ''));
  function publishInheritLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-inheritance') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const tree = {};
      const collect = (node, path) => {
        if (!node) return;
        tree[path.toLowerCase()] = node.security
          ? JSON.parse(JSON.stringify(node.security)) : null;
        if (node.type === 'dir' && node.children)
          for (const child of Object.values(node.children))
            if (!child.junction && !child.mount)
              collect(deref(child), path + '\\' + child.name);
      };
      try { collect(walk('C:\\WinLab-Inherit').node, 'C:\\WinLab-Inherit'); } catch (e) {}
      try { collect(walk('D:\\Destination').node, 'D:\\Destination'); } catch (e) {}
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [];
      let events = [];
      try {
        events = (WS.evt.list('Security') || [])
          .filter(e => [4656, 4663, 4670].includes(e.id))
          .map(e => ({ id: e.id, record: e.record, level: e.level, data: e.data || null }));
      } catch (e) {}
      m.setVolatile('lab.inherit', { audit: inheritAudit.slice(-400), users, groups,
        tree, events, demos: inheritDemos,
        policy: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File System') : null });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordInherit(action, detail, ok, extra) {
    if (!WS.context || WS.context.labId !== 'windows-inheritance') return;
    const id = currentIdentity() || {};
    const token = id.uac && id.uac.currentToken;
    inheritAudit.push({ action, detail: detail || null, ok: !!ok, at: new Date().toISOString(),
      principalName: id.principalName || id.user || null, principalSid: id.principalSid || null,
      isElevated: !!(token && token.isElevated),
      policy: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File System') : null,
      ...(extra || {}) });
    if (inheritAudit.length > 600) inheritAudit.splice(0, inheritAudit.length - 600);
    publishInheritLab();
  }
  /** Task 3 observer: explicit Allow Alice READ stored before an
   *  inherited Deny WinLabReaders READ, run through the real
   *  sequential access-check engine (Lab 16). */
  function inheritDemo() {
    const alice = samUser('alice'), readers = samGroup('winlabreaders');
    if (!alice || !readers) throw new FsError('NotFound', 'SAM fixtures are not ready yet.');
    const token = subjectToken('alice');
    const aces = [
      { sid: alice.sid, type: 'allow', mask: 0x1, inherited: false },
      { sid: readers.sid, type: 'deny', mask: 0x1, inherited: true }];
    const result = { read: accessCheck(aces, token, 0x1, 'file'),
      readWrite: accessCheck(aces, token, 0x3, 'file'),
      denyFirst: accessCheck([...aces].reverse(), token, 0x1, 'file') };
    inheritDemos = { ...inheritDemos, order: JSON.parse(JSON.stringify(result)) };
    recordInherit('demo-order', 'explicit-allow-vs-inherited-deny', true);
    return result;
  }
  const samUser = name => WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === name);
  const samGroup = name => WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === name);
  /** Token facts for a fixture subject from real SAM membership. */
  function subjectToken(name) {
    const user = samUser(name);
    if (!user) return null;
    const groups = (WS.sam.groups() || [])
      .filter(g => (g.memberSids || []).some(s => s.toLowerCase() === user.sid.toLowerCase()))
      .map(g => g.sid);
    return { sid: user.sid, enabled: [user.sid, USERS_SID, 'S-1-5-11', ...groups], denyOnly: [] };
  }
  /* ---------------- Lab 19 MIC teaching state ----------------
   * Operation audit + real descriptors/contents of C:\WinLab-MIC,
   * published as lab.mic. MIC Probe runs real read/append through
   * readFile/writeFile under a teaching identity whose token carries
   * the stated integrity level (alice Low; bob High for the DACL
   * contrast) — the same accessAllowed engine decides, and a denied
   * append never changes content. */
  const micAudit = [];
  let micDemos = {};
  const isMicPath = path => /^C:\\WinLab-MIC\\/i.test(String(path || ''));
  const IL_RID = { Untrusted: 0, Low: 4096, Medium: 8192, High: 12288, System: 16384 };
  function publishMicLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-mic') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const tree = {}, contents = {};
      const collect = (node, path) => {
        if (!node) return;
        tree[path.toLowerCase()] = node.security
          ? JSON.parse(JSON.stringify(node.security)) : null;
        if (node.type === 'file') contents[path.toLowerCase()] = node.content != null ? node.content : null;
        if (node.type === 'dir' && node.children)
          for (const child of Object.values(node.children))
            if (!child.junction && !child.mount)
              collect(deref(child), path + '\\' + child.name);
      };
      try { collect(walk('C:\\WinLab-MIC').node, 'C:\\WinLab-MIC'); } catch (e) {}
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [];
      m.setVolatile('lab.mic', { audit: micAudit.slice(-400), users, groups,
        tree, contents, demos: micDemos });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordMic(action, detail, ok, extra) {
    if (!WS.context || WS.context.labId !== 'windows-mic') return;
    const id = currentIdentity() || {};
    const token = id.uac && id.uac.currentToken;
    micAudit.push({ action, detail: detail || null, ok: !!ok, at: new Date().toISOString(),
      principalName: id.principalName || id.user || null, principalSid: id.principalSid || null,
      tokenSids: (token && token.tokenSids) || id.tokenSids || [],
      denyOnlySids: (token && token.denyOnlySids) || [],
      integrityLevel: (token && token.integrityLevel) || id.integrityLevel || null,
      integrityRid: IL_RID[(token && token.integrityLevel) || id.integrityLevel] ?? null,
      isElevated: !!(token && token.isElevated), ...(extra || {}) });
    if (micAudit.length > 600) micAudit.splice(0, micAudit.length - 600);
    publishMicLab();
  }
  /** Teaching identity: real SAM user/groups, token integrity level
   *  set explicitly (a Low process for alice; bob High only as an
   *  observer contrast — bob cannot obtain it himself). */
  function micIdentity(name, level) {
    const user = samUser(name);
    if (!user) throw new FsError('NotFound', 'SAM fixtures are not ready yet.');
    const groups = (WS.sam.groups() || [])
      .filter(g => (g.memberSids || []).some(s => s.toLowerCase() === user.sid.toLowerCase()))
      .map(g => g.sid);
    const tokenSids = [...new Set([user.sid, USERS_SID, 'S-1-5-11', ...groups])];
    return { principalName: user.name, user: user.name, principalSid: user.sid,
      tokenSids, integrityLevel: level,
      uac: { currentToken: { tokenSids, denyOnlySids: [], integrityLevel: level,
        isElevated: level === 'High', mandatoryPolicy: 1, privileges: [] } } };
  }
  /** MIC Probe batch. kind: 'low' (alice Low read/append matrix),
   *  'bob-high' (DACL contrast), 'execute' (NW vs NW+NX image
   *  object, access request only), 'tokens' (token facts + UIPI
   *  boundary from IL ranks). Returns lines for the GUI. */
  async function micProbe(kind) {
    const lines = [];
    const attempt = async (identity, label, path, mode) => {
      let ok = true, text = '';
      await withIdentity(identity, async () => {
        try {
          if (mode === 'read') text = readFile(path).trim().split(/\r?\n/)[0];
          else writeFile(path, label + ' append\r\n', null, { append: true });
        } catch (e) { ok = false; text = 'Access is denied.'; }
      });
      recordMic(mode === 'read' ? 'probe-read' : 'probe-write', path, ok,
        { probe: label, principalName: identity.principalName,
          principalSid: identity.principalSid, integrityLevel: identity.integrityLevel,
          integrityRid: IL_RID[identity.integrityLevel], isElevated: identity.integrityLevel === 'High' });
      lines.push(`${label} ${mode} ${path} -> ${ok ? 'ALLOWED' : 'DENIED'}${mode === 'read' && ok ? ' (' + text + ')' : ''}`);
      return ok;
    };
    if (kind === 'low') {
      const low = micIdentity('alice', 'Low');
      lines.push(`Teaching process: alice ${low.principalSid} integrity Low S-1-16-4096`);
      for (const f of ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt'])
        await attempt(low, 'alice-Low', 'C:\\WinLab-MIC\\' + f, 'read');
      for (const f of ['low.txt', 'medium.txt', 'high.txt', 'unlabeled.txt'])
        await attempt(low, 'alice-Low', 'C:\\WinLab-MIC\\' + f, 'append');
    } else if (kind === 'bob-high') {
      const bobHigh = micIdentity('bob', 'High');
      lines.push(`Teaching token (observer contrast only): bob ${bobHigh.principalSid} integrity High S-1-16-12288`);
      await attempt(bobHigh, 'bob-High', 'C:\\WinLab-MIC\\low.txt', 'read');
      await attempt(bobHigh, 'bob-High', 'C:\\WinLab-MIC\\low.txt', 'append');
    } else if (kind === 'execute') {
      const alice = samUser('alice');
      const image = policy => ({ type: 'file', name: 'teaching-image.exe', security: {
        owner: ADMIN_SID, protected: true, integrity: 'High', integrityPolicy: policy,
        aces: [{ sid: alice.sid, type: 'allow', rights: 'RX', oi: false, ci: false, inherited: false }] } });
      const run = (level, policy) =>
        accessAllowed(image(policy), 'execute', micIdentity('alice', level));
      micDemos = { ...micDemos, execute: {
        nwMedium: run('Medium', 1), nxMedium: run('Medium', 5),
        nxLow: run('Low', 5), nxHigh: run('High', 5) } };
      lines.push('Teaching image object: High label, alice DACL RX (execute access request only, no process created)');
      lines.push('  NW    + Medium execute -> ' + (micDemos.execute.nwMedium ? 'ALLOWED' : 'DENIED'));
      lines.push('  NW+NX + Medium execute -> ' + (micDemos.execute.nxMedium ? 'ALLOWED' : 'DENIED'));
      lines.push('  NW+NX + Low    execute -> ' + (micDemos.execute.nxLow ? 'ALLOWED' : 'DENIED'));
      lines.push('  NW+NX + High   execute -> ' + (micDemos.execute.nxHigh ? 'ALLOWED' : 'DENIED'));
      recordMic('probe-execute', 'teaching-image.exe', true, { probe: 'execute' });
    } else if (kind === 'tokens') {
      const low = micIdentity('alice', 'Low'), med = micIdentity('alice', 'Medium');
      const cur = currentIdentity() || {};
      const curToken = cur.uac && cur.uac.currentToken;
      micDemos = { ...micDemos,
        tokens: [
          { name: 'alice', sid: low.principalSid, integrityLevel: 'Low', integrityRid: 4096 },
          { name: 'alice', sid: med.principalSid, integrityLevel: 'Medium', integrityRid: 8192 },
          { name: cur.principalName || cur.user, sid: cur.principalSid,
            integrityLevel: (curToken && curToken.integrityLevel) || 'Medium',
            integrityRid: IL_RID[(curToken && curToken.integrityLevel) || 'Medium'] }],
        uipi: { lowToHighMessageBlocked: IL_RID.Low < IL_RID.High,
          highToLowMessageBlocked: IL_RID.High < IL_RID.Low } };
      for (const t of micDemos.tokens)
        lines.push(`Token: ${t.name} ${t.sid} integrity ${t.integrityLevel} S-1-16-${t.integrityRid}`);
      lines.push('UIPI boundary (teaching observer): Low window -> High window message blocked;');
      lines.push('High -> Low is not blocked by UIPI. UIPI is not a file DACL rule.');
      recordMic('probe-tokens', 'token-facts', true, { probe: 'tokens' });
    } else throw new FsError('InvalidName', 'Unknown MIC probe: ' + kind);
    publishMicLab();
    return lines;
  }
  const fileAces = name => {
    const w = walk('C:\\WinLab-DACL\\' + name);
    return ((w.node && w.node.security && w.node.security.aces) || [])
      .map(a => ({ sid: a.sid, type: a.type, mask: aceMask(a.rights), io: !!a.io, inherited: !!a.inherited }));
  };
  /** Observer scenarios. Each returns engine traces the GUI renders
   * and the checker asserts; ACE lists come from SAM + fixtures. */
  function daclDemo(kind) {
    const alice = samUser('alice'), bob = samUser('bob'), readers = samGroup('winlabreaders');
    if (!alice || !bob || !readers) throw new FsError('NotFound', 'SAM fixtures are not ready yet.');
    const aliceToken = subjectToken('alice'), bobToken = subjectToken('bob');
    const A = (sid, mask) => ({ sid, type: 'allow', mask });
    const Dn = (sid, mask) => ({ sid, type: 'deny', mask });
    let result;
    if (kind === 'mask') {
      const aces = fileAces('narrow.txt');
      result = { combined: 0x1 | 0x2,
        readOnly: accessCheck(aces, aliceToken, 0x1, 'file'),
        readWrite: accessCheck(aces, aliceToken, 0x3, 'file'),
        reportAces: fileAces('report.txt') };
    } else if (kind === 'generic') {
      const aces = fileAces('narrow.txt');
      result = { mapping: GENERIC_MAPPING,
        narrowReadData: accessCheck(aces, aliceToken, 0x1, 'file'),
        narrowGenericRead: accessCheck(aces, aliceToken, 0x80000000, 'file'),
        reportGenericRead: accessCheck(fileAces('report.txt'), aliceToken, 0x80000000, 'file') };
    } else if (kind === 'manual') {
      const base = [A(readers.sid, 0x1), A(alice.sid, 0x2), A(bob.sid, 0x4)];
      result = {
        twoAllows: accessCheck(base, aliceToken, 0x3, 'file'),
        denySecond: accessCheck([base[0], Dn(alice.sid, 0x2), base[2]], aliceToken, 0x3, 'file'),
        wrongBit: accessCheck([base[0], A(alice.sid, 0x4), base[2]], aliceToken, 0x3, 'file'),
        readOnly: accessCheck([base[0], Dn(alice.sid, 0x2), base[2]], aliceToken, 0x1, 'file') };
    } else if (kind === 'order') {
      const orderA = [Dn(alice.sid, 0x2), A(readers.sid, 0x3)];
      const orderB = [A(readers.sid, 0x3), Dn(alice.sid, 0x2)];
      const run = aces => ({ r1: accessCheck(aces, aliceToken, 0x1, 'file'),
        r2: accessCheck(aces, aliceToken, 0x2, 'file'),
        r3: accessCheck(aces, aliceToken, 0x3, 'file') });
      result = { orderA: run(orderA), orderB: run(orderB),
        reportCanonical: isCanonical(fileAces('report.txt')) };
    } else if (kind === 'group-attr') {
      const group = readers.sid;
      const allowOnly = [A(group, 0x1)];
      const denyThenAllow = [Dn(group, 0x1), A(alice.sid, 0x1)];
      const mk = attrs => ({ enabled: [alice.sid, ...(attrs === 'enabled' ? [group] : [])],
        denyOnly: attrs === 'denyOnly' ? [group] : [] });
      result = {};
      for (const attrs of ['enabled', 'disabled', 'denyOnly'])
        result[attrs] = { allowOnly: accessCheck(allowOnly, mk(attrs), 0x1, 'file'),
          denyThenAllow: accessCheck(denyThenAllow, mk(attrs), 0x1, 'file') };
    } else if (kind === 'maximum') {
      const aces = fileAces('narrow.txt');
      result = { explicit: accessCheck(aces, aliceToken, 0x3, 'file'),
        maximum: accessCheck(aces, aliceToken, MAXIMUM_ALLOWED, 'file') };
    } else if (kind === 'types') {
      result = { mapping: GENERIC_MAPPING,
        semantics: { file: 'FILE_WRITE_DATA', registry: 'KEY_SET_VALUE', service: 'SERVICE_CHANGE_CONFIG' } };
    } else if (kind === 'review') {
      const aces = fileAces('review.txt');
      const run = token => ({ read: accessCheck(aces, token, 0x1, 'file'),
        write: accessCheck(aces, token, 0x2, 'file'),
        readWrite: accessCheck(aces, token, 0x3, 'file') });
      result = { alice: run(aliceToken), bob: run(bobToken), aces };
    } else throw new FsError('InvalidName', 'Unknown DACL demo: ' + kind);
    daclDemos = { ...daclDemos, [kind]: JSON.parse(JSON.stringify(result)) };
    recordDacl('demo-' + kind, kind, true);
    return result;
  }
  /** Push inheritable ACEs down: unprotected children replace their
   * inherited ACEs with the parent's inheritable ones, recursively. */
  function propagateInheritance(node) {
    if (node.type !== 'dir' || !node.security) return;
    for (const entry of Object.values(node.children)) {
      const child = deref(entry); // a hard link's descriptor lives on the shared record
      if (!child.security) continue;
      const isDir = entry.type === 'dir';
      if (!child.security.protected)
        child.security.aces = [...child.security.aces.filter(ace => !ace.inherited),
          ...inheritAces(node.security.aces, isDir, child.security.owner)];
      if (!child.security.saclProtected)
        child.security.sacl = [...(child.security.sacl || []).filter(ace => !ace.inherited),
          ...inheritAces(node.security.sacl, isDir, child.security.owner)];
      if (!entry.junction) propagateInheritance(child);
    }
  }
  /** icacls mutations. Each requires WRITE_DAC on the object. */
  function modifySecurity(path, cwd, change) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (!w.node.security) w.node.security = securityOf(path, cwd).security;
    requireAccess(w.node, 'writeDac', w.p);
    const oldSddl = sddlOf(w.node.security);
    const oldDacl = JSON.stringify({ owner: w.node.security.owner,
      protected: w.node.security.protected, aces: w.node.security.aces });
    change(w.node, w);
    propagateInheritance(w.node);
    changed();
    const newSddl = sddlOf(w.node.security);
    const newDacl = JSON.stringify({ owner: w.node.security.owner,
      protected: w.node.security.protected, aces: w.node.security.aces });
    // 4670: permissions changed, when the DACL really changed, a
    // success WRITE_DAC audit ACE matches the actor and the File
    // System subcategory allows success auditing.
    let event4670 = null;
    if (oldDacl !== newDacl && auditMatches(w.node, 'success', AUDIT_MASKS.writeDac).length) {
      const id = currentIdentity() || {};
      const entry = WS.evt.audit(4670, 'File System',
        'Permissions on an object were changed.', [
          ['Object', [['Object Server', 'Security'], ['Object Type', 'File'],
            ['Object Name', fmt(w.p)], ['Handle ID', '0x4a8']]],
          ['Permissions Change', [['Original Security Descriptor', oldSddl],
            ['New Security Descriptor', newSddl]]]
        ], 'success', {
          SubjectUserSid: id.principalSid || '-', SubjectUserName: id.principalName || id.user || '-',
          SubjectDomainName: WS.sys.name, ObjectType: 'File', ObjectName: fmt(w.p),
          HandleId: '0x4a8', AccessMask: '0x40000', OldSd: oldSddl, NewSd: newSddl,
          ProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
        });
      if (entry) event4670 = 4670;
    }
    if (isSaclPath(fmt(w.p)) && oldSddl !== newSddl)
      recordSacl('security-edit', fmt(w.p), true,
        { events: event4670 ? [event4670] : [], oldSddl, newSddl });
    if (isInheritPath(fmt(w.p)) && oldSddl !== newSddl)
      recordInherit('security-edit', fmt(w.p), true, { oldSddl, newSddl });
    if (isMicPath(fmt(w.p)) && oldSddl !== newSddl)
      recordMic('security-edit', fmt(w.p), true, { oldSddl, newSddl,
        integrity: w.node.security.integrity || null,
        integrityPolicy: w.node.security.integrityPolicy ?? null });
    else if (event4670) publishSaclLab();
    return w.node.security;
  }

  function stat(path, cwd) {
    try { const w = walk(path, cwd); return w.node ? info(w.node, full(path, cwd), w.entry) : null; }
    catch (e) { if (e instanceof FsError) return null; throw e; }
  }
  function list(path, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (!w.node || w.broken) throw notFound(w.p);
    requireTraverse(w.p);
    requireAccess(w.node, 'read', w.p);
    if (w.node.type !== 'dir') return [info(w.node, fmt(w.p), w.entry)];
    const base = full(path, cwd).replace(/\\$/, '');
    return Object.values(w.node.children || {})
      .filter(c => opts.hidden || !/[HS]/.test((c.junction ? c.attrs : deref(c).attrs) || ''))
      .map(c => info(c.fileId || c.junction || c.mount ? deref(c) : c, base + '\\' + c.name, c.fileId || c.junction || c.mount ? c : null))
      .sort((a, b) => (a.type === b.type ? 0 : a.type === 'dir' ? -1 : 1) || a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  }
  /** mkdir creates missing parents (New-Item -ItemType Directory and cmd's md both do). */
  function mkdir(path, cwd, opts = {}) {
    const p = parse(path, cwd);
    let node = root(p.drive);
    let created = false;
    for (let i = 0; i < p.parts.length; i++) {
      const seg = p.parts[i];
      let next = node.children[seg.toLowerCase()];
      if (!next) {
        checkName(seg);
        requireAccess(node, 'write', { drive: p.drive, parts: p.parts.slice(0, i) });
        next = node.children[seg.toLowerCase()] = { type: 'dir', name: seg, children: {}, created: new Date().toISOString(),
          security: inheritSecurity(node, true) };
        touch(node); created = true;
      } else if (next.type !== 'dir') throw new FsError('Exists', `An item with the specified name ${fmt({ drive: p.drive, parts: p.parts.slice(0, i + 1) })} already exists.`, fmt(p));
      node = enter(next, { drive: p.drive, parts: p.parts.slice(0, i + 1) });
    }
    if (!created && !opts.existOk) throw new FsError('Exists', `An item with the specified name ${full(path, cwd)} already exists.`, fmt(p));
    changed();
    return stat(path, cwd);
  }
  /** A stream name as typed ('training', ':$DATA', '$DATA') -> { named, key, name }; the unnamed default stream
   *  is not named. Invalid names throw InvalidName, as NTFS rejects them. */
  function streamName(stream) {
    if (stream == null || stream === '' || stream === ':$DATA' || stream === '$DATA') return { named: false, key: null, name: ':$DATA' };
    const name = String(stream).replace(/:\$DATA$/i, '');
    if (!name || /[\\/:*?"<>|\x00-\x1f]/.test(name)) throw new FsError('InvalidName', 'The filename, directory name, or volume label syntax is incorrect.', String(stream));
    return { named: true, key: name.toLowerCase(), name };
  }

  /* ---------------- open handles / sharing ----------------
   * A handle opened with FileShare.None blocks every other open of the
   * file (read or write) until Dispose, exactly the sharing violation
   * .NET raises; this is distinct from a DACL denial. Handles are
   * volatile runtime state, keyed by canonical path. */
  const openHandles = new Map(); // path -> [{ id, access, share, ownerPid }]
  let handleSeq = 0;
  const handleKey = (path, cwd) => full(path, cwd).toLowerCase();
  function requireSharing(path, cwd, access) {
    const list = openHandles.get(handleKey(path, cwd)) || [];
    for (const h of list) {
      const share = String(h.share || 'None').toLowerCase();
      const blocked = share === 'none'
        || (access === 'read' && !/read|readwrite/.test(share))
        || (access === 'write' && !/write|readwrite/.test(share));
      if (blocked) throw new FsError('SharingViolation',
        `The process cannot access the file '${full(path, cwd)}' because it is being used by another process.`,
        full(path, cwd));
    }
  }
  function openHandle(path, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireTraverse(w.p);
    const openRight = opts.access === 'write' ? 'write' : 'read';
    if (!backupIntentAllowed(openRight, opts) && !accessAllowed(w.node, openRight)) {
      emitObjectAudit(fmt(w.p), w.node, openRight, false, 'request');
      if (isSaclPath(fmt(w.p))) recordSacl('handle-open', fmt(w.p), false, { right: openRight, events: [] });
    }
    if (!backupIntentAllowed(openRight, opts))
      requireAccess(w.node, openRight, w.p);
    requireSharing(path, cwd, opts.access === 'write' ? 'write' : 'read');
    const handle = { id: ++handleSeq, path: full(path, cwd), access: opts.access || 'read',
      share: opts.share || 'None', ownerPid: opts.ownerPid || null };
    const key = handleKey(path, cwd);
    if (!openHandles.has(key)) openHandles.set(key, []);
    openHandles.get(key).push(handle);
    if (WS.proc && WS.proc.recordEvent) WS.proc.recordEvent({ type: 'file-handle-open',
      path: handle.path, share: handle.share, ownerPid: handle.ownerPid });
    if (isDaclPath(handle.path)) recordDacl('handle-open', handle.path, true);
    // Opening a handle is a request (4656), not yet a use (4663).
    const reqEvent = emitObjectAudit(handle.path, w.node, openRight, true, 'request');
    if (isSaclPath(handle.path))
      recordSacl('handle-open', handle.path, true, { right: openRight, events: reqEvent ? [reqEvent] : [] });
    return handle;
  }
  function closeHandle(handle) {
    if (!handle) return false;
    const key = handle.path.toLowerCase();
    const list = openHandles.get(key) || [];
    const i = list.findIndex(h => h.id === handle.id);
    if (i < 0) return false;
    list.splice(i, 1);
    if (!list.length) openHandles.delete(key);
    if (WS.proc && WS.proc.recordEvent) WS.proc.recordEvent({ type: 'file-handle-close',
      path: handle.path, share: handle.share, ownerPid: handle.ownerPid });
    return true;
  }

  /** Read one byte through an already-open handle. The handle's
   * granted access was decided at open time; later DACL edits do not
   * revoke it. A disposed handle reads nothing. */
  function readHandleByte(handle, offset) {
    const list = openHandles.get(String(handle && handle.path || '').toLowerCase()) || [];
    if (!handle || !list.some(h => h.id === handle.id))
      throw new FsError('AccessDenied', 'Cannot access a disposed file.', handle && handle.path);
    if (handle.access === 'write')
      throw new FsError('AccessDenied', 'Stream does not support reading.', handle.path);
    const w = walk(handle.path);
    const bytes = new TextEncoder().encode(w.node && w.node.content != null ? w.node.content : '');
    const i = offset || 0;
    const value = i < bytes.length ? bytes[i] : -1;
    if (isDaclPath(handle.path)) recordDacl('handle-read', handle.path, value >= 0);
    const useEvent = emitObjectAudit(handle.path, w.node, 'read', true, 'use');
    if (isSaclPath(handle.path))
      recordSacl('handle-read', handle.path, value >= 0, { right: 'read', events: useEvent ? [useEvent] : [] });
    return value;
  }
  function readFile(path, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireTraverse(w.p);
    if (isSdPath(fmt(w.p)) && !backupIntentAllowed('read', opts) && !accessAllowed(w.node, 'read'))
      sdAccessHook(fmt(w.p), 'read', false);
    if (isDaclPath(fmt(w.p)) && !backupIntentAllowed('read', opts) && !accessAllowed(w.node, 'read'))
      daclAccessHook(fmt(w.p), 'read', false);
    if (!backupIntentAllowed('read', opts) && !accessAllowed(w.node, 'read')) {
      saclAccessHook(fmt(w.p), 'read', false, w.node);
      if (/^C:\\WinLab-Session\\/i.test(fmt(w.p)) && WS.sec && WS.sec.recordLogonSession)
        WS.sec.recordLogonSession('read', fmt(w.p), false, currentIdentity());
      if (/^C:\\WinLab-Impersonation\\report\.txt$/i.test(fmt(w.p)) && WS.sec && WS.sec.recordImpersonation)
        WS.sec.recordImpersonation('direct-read', fmt(w.p), false, currentIdentity());
    }
    if (!backupIntentAllowed('read', opts)) requireAccess(w.node, 'read', w.p);
    // Running-system hive files are held open exclusively: even an
    // administrator who passes the DACL cannot read the contents.
    if (/^c:\\windows\\system32\\config\\(sam|security|system|software|default)$/i.test(fmt(w.p))) {
      if (WS.sam && WS.sam.note) WS.sam.note('hive-file-read', fmt(w.p), false);
      throw new FsError('SharingViolation',
        `The process cannot access the file '${fmt(w.p)}' because it is being used by another process.`, fmt(w.p));
    }
    if (!opts.handle) requireSharing(path, cwd, 'read');
    const sn = streamName(opts.stream != null ? opts.stream : w.p.stream);
    let text;
    if (sn.named) {
      const s = (w.node.streams || {})[sn.key];
      if (!s) throw new FsError('StreamNotFound', `Could not find stream '${sn.name}' of file '${fmt(w.p)}'.`, fmt(w.p));
      text = s.content;
    } else text = w.node.content != null ? w.node.content : '';
    w.node.accessed = new Date().toISOString(); // last-access time; not a persisted change on its own
    sdAccessHook(fmt(w.p), 'read', true);
    daclAccessHook(fmt(w.p), 'read', true);
    saclAccessHook(fmt(w.p), 'read', true, w.node);
    if (/^C:\\WinLab-Session\\/i.test(fmt(w.p)) && WS.sec && WS.sec.recordLogonSession)
      WS.sec.recordLogonSession('read', fmt(w.p), true, currentIdentity());
    if (/^C:\\WinLab-Impersonation\\report\.txt$/i.test(fmt(w.p)) && WS.sec && WS.sec.recordImpersonation)
      WS.sec.recordImpersonation('direct-read', fmt(w.p), true, currentIdentity());
    return text;
  }
  /** The file's streams for Get-Item -Stream: the default stream first (':$DATA'), then named streams. */
  function listStreams(path, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireAccess(w.node, 'read', w.p);
    return [{ name: ':$DATA', length: sizeOf(w.node) }, ...namedStreams(w.node)];
  }
  function removeStream(path, stream, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    const sn = streamName(stream);
    if (!sn.named) throw new FsError('NotSupported', 'Removing the default data stream is not supported in the lab simulator; remove the file instead.', fmt(w.p));
    if (!w.node.streams || !w.node.streams[sn.key]) throw new FsError('StreamNotFound', `Could not find stream '${sn.name}' of file '${fmt(w.p)}'.`, fmt(w.p));
    if (/R/.test(w.node.attrs || '')) throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireAccess(w.node, 'write', w.p);
    delete w.node.streams[sn.key];
    if (!Object.keys(w.node.streams).length) delete w.node.streams;
    touch(w.node);
    changed();
  }
  /** Deterministic bytes for a seeded stand-in file that carries only a size (system binaries):
   *  a xorshift stream seeded by the file's seed key (its seeded name + size, preserved by copy),
   *  so Length, Format-Hex and Get-FileHash all describe the same real bytes on every read, a copy
   *  hashes identically to its source, and different seeded files hash differently. Executables
   *  carry the MZ header. The hash is the real SHA256 of these bytes, never a patterned stand-in. */
  function seededBytes(node) {
    const size = node.size || 0;
    const key = node.seedKey || `${node.name || ''}:${size}`;
    let state = U.hashStr(key) || 0x9e3779b9;
    const out = new Uint8Array(size);
    for (let i = 0; i < size; i++) {
      state ^= state << 13; state ^= state >>> 17; state ^= state << 5; state >>>= 0;
      out[i] = (state >>> 24) & 0xff;
    }
    if (size >= 2 && /\.(exe|dll|sys|ocx|cpl|scr)$/i.test(node.name || '')) { out[0] = 0x4d; out[1] = 0x5a; }
    return out;
  }
  /** The real bytes of a stream (UTF-8 for text content, matching Length; seeded bytes for
   *  size-only stand-in files). */
  function readBytes(path, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    const sn = streamName(opts.stream != null ? opts.stream : w.p.stream);
    if (!sn.named && w.node.content == null && w.node.size) {
      requireAccess(w.node, 'read', w.p);
      w.node.accessed = new Date().toISOString();
      return seededBytes(w.entry && w.entry.fileId ? { ...w.node, name: w.entry.name } : w.node);
    }
    return new TextEncoder().encode(readFile(path, cwd, opts));
  }
  /** writeFile(path, text, cwd, { append, noClobber, size, stream }) - the parent folder must exist. Writing a
   *  named stream creates the file (empty default stream) when it does not exist yet, as Set-Content -Stream does. */
  function writeFile(path, text, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (w.missingParent || !w.parent && !w.node) throw new FsError('PathNotFound', `Could not find a part of the path '${fmt(w.p)}'.`, fmt(w.p));
    if (w.node && w.node.type === 'dir') throw new FsError('IsADirectory', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    if (w.node && opts.noClobber && !opts.stream) throw new FsError('Exists', `The file '${fmt(w.p)}' already exists.`, fmt(w.p));
    if (w.node && /R/.test(w.node.attrs || '')) throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireTraverse(w.p);
    if (w.node && isSdPath(fmt(w.p)) && !backupIntentAllowed('write', opts) && !accessAllowed(w.node, 'write'))
      sdAccessHook(fmt(w.p), 'write', false);
    if (w.node && isDaclPath(fmt(w.p)) && !backupIntentAllowed('write', opts) && !accessAllowed(w.node, 'write'))
      daclAccessHook(fmt(w.p), 'write', false);
    if (w.node && !backupIntentAllowed('write', opts) && !accessAllowed(w.node, 'write'))
      saclAccessHook(fmt(w.p), opts.append ? 'append' : 'write', false, w.node);
    if (w.node && !backupIntentAllowed('write', opts)) requireAccess(w.node, 'write', w.p);
    if (w.node && !opts.handle) requireSharing(path, cwd, 'write');
    let node = w.node;
    if (!node) {
      const name = w.p.parts[w.p.parts.length - 1];
      checkName(name);
      requireAccess(w.parent, 'write', { drive: w.p.drive, parts: w.p.parts.slice(0, -1) });
      node = w.parent.children[name.toLowerCase()] = { type: 'file', name, content: '', attrs: 'A', created: new Date().toISOString(),
        security: inheritSecurity(w.parent, false) };
      touch(w.parent);
    }
    const sn = streamName(opts.stream != null ? opts.stream : w.p.stream);
    if (sn.named) {
      node.streams = node.streams || {};
      const cur = node.streams[sn.key];
      node.streams[sn.key] = { name: cur ? cur.name : sn.name, content: opts.append && cur ? cur.content + text : String(text) };
    } else {
      node.content = opts.append ? (node.content != null ? node.content : '') + text : String(text);
      delete node.size;
      if (opts.size) node.size = opts.size; // a stand-in file whose real size is larger than its text (memory dumps)
    }
    touch(node);
    changed();
    daclAccessHook(fmt(w.p), 'write', true);
    if (w.node) saclAccessHook(fmt(w.p), opts.append ? 'append' : 'write', true, node);
    return stat(path, cwd);
  }
  /** Drop one directory entry's claim on a shared record; the record goes when its last name does. */
  function releaseEntry(entry) {
    if (!entry) return;
    if (entry.fileId) {
      const rec = fileTable()[entry.fileId];
      if (rec && --rec.links <= 0) delete fileTable()[entry.fileId];
    } else if (entry.type === 'dir' && entry.children && !entry.junction && !entry.mount) {
      for (const c of Object.values(entry.children)) releaseEntry(c);
    }
  }
  /** Delete needs DELETE on the object or Delete Child (Modify/Full
   *  control) on the parent directory; either one is enough. */
  function requireDelete(w) {
    if (!w.node.security && !(w.parent && w.parent.security)) return;
    if (accessAllowed(w.node, 'delete')) return;
    if (w.parent && accessAllowed(w.parent, 'delete')) return;
    throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
  }
  function remove(path, cwd, opts = {}) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.p.stream) { removeStream(path, w.p.stream, cwd); return; } // del file.txt:training deletes the stream only
    requireDelete(w);
    const entry = w.entry || w.node;
    const entryAttrs = entry.junction ? entry.attrs : w.node.attrs;
    if (!w.p.parts.length || isProtected(w.p) || /S/.test(entryAttrs || '')) throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    // a junction/mount entry is removed as a name only; its target tree is never deleted through it
    if (!w.entry && w.node.type === 'dir' && Object.keys(w.node.children || {}).length && !opts.recursive) throw new FsError('NotEmpty', `The directory is not empty.`, fmt(w.p));
    delete w.parent.children[w.p.parts[w.p.parts.length - 1].toLowerCase()];
    releaseEntry(entry);
    touch(w.parent);
    changed();
    if (entry.mount) WS.store.changed('storage'); // removing a mount point removes that access path
  }

  /* ---------------- Recycle Bin (Explorer's Delete; Remove-Item and del still delete permanently, as on Windows) ---------------- */
  const bin = () => (WS.store.machineDomain('fs').recycle = WS.store.machineDomain('fs').recycle || []);
  function recycle(path, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (w.entry && w.entry.mount) { remove(path, cwd); return null; }
    requireDelete(w);
    const entry = w.entry || w.node; // a junction/hard link recycles as its own name; the target/record stays
    if (!w.p.parts.length || isProtected(w.p) || /S/.test((entry.junction ? entry.attrs : w.node.attrs) || '')) throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    const origin = fmt({ drive: w.p.drive, parts: w.p.parts.slice(0, -1) });
    const item = { id: U.guid(), name: entry.name, origin, type: entry.type, size: entry.junction ? 0 : sizeOf(w.node), deleted: new Date().toISOString(), node: entry };
    bin().push(item);
    delete w.parent.children[w.p.parts[w.p.parts.length - 1].toLowerCase()];
    touch(w.parent);
    changed();
    return item;
  }
  /** Restore to the original location (re-creating missing folders); a name now in use there throws Exists. */
  function restore(id) {
    const item = bin().find(x => x.id === id);
    if (!item) throw new FsError('NotFound', 'The item is no longer in the Recycle Bin.', id);
    const target = (item.origin.endsWith('\\') ? item.origin : item.origin + '\\') + item.name;
    if (stat(target)) throw new FsError('Exists', `There is already a file or folder with the name "${item.name}" in ${item.origin}.`, target);
    if (!/^[A-Z]:\\?$/i.test(item.origin)) mkdir(item.origin, null, { existOk: true });
    const w = walk(item.origin);
    w.node.children[item.name.toLowerCase()] = item.node;
    touch(w.node);
    WS.store.machineDomain('fs').recycle = bin().filter(x => x !== item);
    changed();
    return target;
  }
  function emptyRecycle(ids) {
    for (const item of bin()) if (!ids || ids.includes(item.id)) releaseEntry(item.node);
    WS.store.machineDomain('fs').recycle = ids ? bin().filter(x => !ids.includes(x.id)) : [];
    changed();
  }
  function rename(path, newName, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    if (!w.p.parts.length || isProtected(w.p)) throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
    requireDelete(w);
    checkName(newName);
    const key = w.p.parts[w.p.parts.length - 1].toLowerCase();
    if (newName.toLowerCase() !== key && w.parent.children[newName.toLowerCase()]) throw new FsError('Exists', `Cannot create a file when that file already exists.`, newName);
    const item = w.entry || w.node;
    delete w.parent.children[key];
    item.name = newName;
    w.parent.children[newName.toLowerCase()] = item;
    touch(w.parent);
    changed();
  }
  /** A standalone copy of a directory entry: a hard link materializes into an independent file (content,
   *  streams, attrs and descriptor copied, as Copy-Item does); a junction copies as a junction entry. */
  function cloneEntry(entry) {
    if (entry.fileId) {
      const rec = U.deepClone(deref(entry));
      delete rec.links;
      return { ...rec, type: 'file', name: entry.name };
    }
    const clone = U.deepClone(entry);
    if (clone.type === 'dir' && clone.children && !clone.junction && !clone.mount)
      for (const k of Object.keys(clone.children)) clone.children[k] = cloneEntry(clone.children[k]);
    return clone;
  }
  const sameVolume = (a, b) => !!a && !!b && a.letter === b.letter && a.mount === b.mount;
  /** copy/move: dst may be an existing folder (item goes inside it) or a new path. Moving a hard-link name
   *  within its volume keeps the link; moving it to another volume is copy+delete and breaks it. Moving a
   *  junction moves the entry only. Copying always creates independent files. */
  function transfer(src, dst, cwd, move, opts = {}) {
    const s = walk(src, cwd);
    if (!s.node) throw notFound(s.p, true);
    if (s.p.stream && !move) { // copying a named stream copies its content into the destination file
      const text = readFile(src, cwd);
      const d0 = walk(dst, cwd);
      const destPath = d0.node && d0.node.type === 'dir' ? fmt(d0.p) + '\\' + (s.entry || s.node).name : fmt(d0.p);
      if (stat(destPath) && !opts.force) throw new FsError('Exists', `An item with the specified name ${destPath} already exists.`, destPath);
      writeFile(destPath, text);
      return;
    }
    const sEntry = s.entry || s.node;
    if (move && (isProtected(s.p) || !s.p.parts.length || (s.entry && s.entry.mount))) throw new FsError('AccessDenied', `Access to the path '${fmt(s.p)}' is denied.`, fmt(s.p));
    if (sEntry.type === 'dir' && !sEntry.junction && !move && !opts.recursive && Object.keys(s.node.children || {}).length) opts.shallow = true;
    let d = walk(dst, cwd);
    let parent, name, dstPath;
    if (d.node && d.node.type === 'dir' && !d.broken) { parent = d.node; name = sEntry.name; dstPath = fmt(d.p) + '\\' + name; }
    else if (d.parent) { parent = d.parent; name = d.p.parts[d.p.parts.length - 1]; dstPath = fmt(d.p); }
    else throw new FsError('PathNotFound', `Could not find a part of the path '${fmt(d.p)}'.`, fmt(d.p));
    checkName(name);
    const srcFull = fmt(s.p).toLowerCase();
    if (sEntry.type === 'dir' && !sEntry.junction && (dstPath.toLowerCase() + '\\').startsWith(srcFull + '\\') && dstPath.toLowerCase() !== srcFull)
      throw new FsError('InvalidName', 'The destination folder is a subfolder of the source folder.', fmt(d.p));
    const existing = parent.children[name.toLowerCase()];
    if (existing && (existing === sEntry || (existing.fileId && existing.fileId === sEntry.fileId) && !move)) {
      if (move) return;
      throw new FsError('Exists', `Cannot overwrite the item ${dstPath} with itself.`, name);
    }
    if (existing && !opts.force) throw new FsError('Exists', `An item with the specified name ${dstPath} already exists.`, name);
    let placed;
    if (move && sameVolume(WS.fs.volumeOf(src, cwd), WS.fs.volumeOf(dstPath))) {
      placed = sEntry; // same-volume move renames the entry; links and junctions ride along
      placed.name = name;
    } else {
      placed = cloneEntry(s.entry && s.entry.mount ? s.node : sEntry); // copying a mount point copies the volume's contents
      placed.name = name;
      delete placed.mount;
      if (opts.shallow && placed.children) placed.children = {};
      if (!move) placed.created = new Date().toISOString();
      // A copy (and a cross-volume move, which is copy+delete) is a
      // new object: it inherits the destination parent's inheritable
      // ACEs and is owned by the creator, it does not clone the
      // source descriptor (robocopy /COPYALL is the explicit
      // exception and does not go through here). A same-volume move
      // above keeps the original descriptor untouched. Only modelled
      // descriptors are rebuilt; unmodelled trees stay unmodelled.
      if (!opts.preserveSecurity && (placed.security || parent.security)) {
        const rebuild = (node, parentNode) => {
          node.security = inheritSecurity(parentNode, node.type === 'dir');
          if (node.type === 'dir' && node.children)
            for (const child of Object.values(node.children))
              if (!child.junction && !child.mount) rebuild(deref(child), node);
        };
        rebuild(placed, parent);
      }
    }
    if (existing && existing !== sEntry) releaseEntry(existing);
    parent.children[name.toLowerCase()] = placed;
    touch(parent);
    if (move) {
      delete s.parent.children[s.p.parts[s.p.parts.length - 1].toLowerCase()];
      if (placed !== sEntry) releaseEntry(sEntry); // cross-volume move: the old name's claim ends
      touch(s.parent);
    }
    changed();
    if (isInheritPath(fmt(s.p)) || isInheritPath(dstPath))
      recordInherit(move ? 'move' : 'copy', fmt(s.p) + ' -> ' + dstPath, true,
        { sameVolume: sameVolume(WS.fs.volumeOf(src, cwd), WS.fs.volumeOf(dstPath)) });
  }
  function setAttrs(path, attrs, cwd) {
    const w = walk(path, cwd);
    if (!w.node) throw notFound(w.p, true);
    // a junction's attributes live on its entry; a hard link's on the shared record (w.node)
    const target = w.entry && w.entry.junction ? w.entry : w.node;
    target.attrs = [...new Set(String(attrs).toUpperCase().replace(/[^HSRA]/g, ''))].join('');
    changed();
  }
  /** The parent directory node + final name for a link being created; the parent must exist. */
  function linkParent(path, cwd) {
    const w = walk(path, cwd);
    if (w.node) throw new FsError('Exists', `An item with the specified name ${full(path, cwd)} already exists.`, fmt(w.p));
    if (!w.parent) throw new FsError('PathNotFound', `Could not find a part of the path '${fmt(w.p)}'.`, fmt(w.p));
    const name = w.p.parts[w.p.parts.length - 1];
    checkName(name);
    requireAccess(w.parent, 'write', { drive: w.p.drive, parts: w.p.parts.slice(0, -1) });
    return { parent: w.parent, name };
  }
  /** New-Item -ItemType HardLink: another directory entry for the same file record, on the same volume only. */
  function createHardLink(linkPath, targetPath, cwd) {
    const t = walk(targetPath, cwd);
    if (!t.node) throw notFound(t.p, true);
    if (t.node.type === 'dir') throw new FsError('AccessDenied', `Access to the path '${fmt(t.p)}' is denied.`, fmt(t.p));
    if (!sameVolume(WS.fs.volumeOf(linkPath, cwd), WS.fs.volumeOf(targetPath, cwd)))
      throw new FsError('CrossVolume', 'The system cannot move the file to a different disk drive.', fmt(parse(linkPath, cwd)));
    const { parent, name } = linkParent(linkPath, cwd);
    let entry = t.entry || t.node;
    if (!entry.fileId) {
      // promote the file to a shared record; its entry keeps only the name
      const fileId = U.guid();
      const { name: _n, ...data } = entry;
      fileTable()[fileId] = { ...data, type: 'file', links: 1 };
      for (const k of Object.keys(entry)) delete entry[k];
      Object.assign(entry, { type: 'file', name: _n, fileId });
    }
    fileTable()[entry.fileId].links++;
    parent.children[name.toLowerCase()] = { type: 'file', name, fileId: entry.fileId };
    touch(parent);
    changed();
    return stat(linkPath, cwd);
  }
  /** New-Item -ItemType Junction: a reparse-point entry naming an existing directory (any local volume). */
  function createJunction(linkPath, targetPath, cwd) {
    const t = walk(targetPath, cwd);
    if (!t.node || t.broken) throw notFound(t.p, false);
    if (t.node.type !== 'dir') throw new FsError('NotADirectory', `The target '${fmt(t.p)}' is not a directory.`, fmt(t.p));
    const { parent, name } = linkParent(linkPath, cwd);
    parent.children[name.toLowerCase()] = { type: 'dir', name, junction: full(targetPath, cwd),
      created: new Date().toISOString(), modified: new Date().toISOString(), security: inheritSecurity(parent, true) };
    touch(parent);
    changed();
    return stat(linkPath, cwd);
  }

  /** Called by WS.storage when a volume is formatted or gets a letter. */
  const newRoot = () => D('', D('System Volume Information', 'HS'), D('$RECYCLE.BIN', 'HS'));
  function createDrive(letter) {
    WS.store.machineDomain('fs').drives[letter] = newRoot();
    changed();
  }
  function moveDrive(from, to) { const d = WS.store.machineDomain('fs').drives; d[to] = d[from]; delete d[from]; changed(); }
  function removeDrive(letter) { delete WS.store.machineDomain('fs').drives[letter]; changed(); }

  /** Create C:\Users\<name> profile folder if missing (first sign-in of a
   *  local account created after provisioning, or a save from before
   *  preset profiles were seeded). Returns the profile path. */
  function ensureProfile(name) {
    const clean = String(name || '').trim().split('\\').pop();
    if (!clean || /^(default|public)$/i.test(clean)) return null;
    let users;
    try { users = walk('C:\\Users').node; } catch (e) { return null; }
    if (!users || users.type !== 'dir') return null;
    const key = clean.toLowerCase();
    if (!users.children[key]) { users.children[key] = profile(clean); changed(); }
    return 'C:\\Users\\' + users.children[key].name;
  }

  /** Lab fixtures that need real SAM SIDs, completed after the SAM
   *  projection loads (js/main.js). Idempotent: Bob's review ACEs are
   *  seeded once, marked on the Review node; later DACL edits by the
   *  learner are never overwritten. A save from before the fixture
   *  existed gets the whole tree seeded here. */
  function ensureLabFixtures() {
    if (WS.context && WS.context.labId === 'windows-privileges') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (rootNode && !rootNode.children['winlab-privileges']) {
        seedPrivilegeLab(rootNode); changed();
      }
      return;
    }
    if (WS.context && WS.context.labId === 'windows-token') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-token']) { seedTokenLab(rootNode); changed(); }
      const client = rootNode.children['winlab-token'].children['client-report.txt'];
      if (!client || client.labSeeded) return;
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      if (!bob) return;
      client.security.aces.push(ace(bob.sid, 'R'));
      client.labSeeded = true;
      changed();
      return;
    }

    if (WS.context && WS.context.labId === 'windows-security-descriptor') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-sd']) { seedSdLab(rootNode); changed(); }
      const dir = rootNode.children['winlab-sd'];
      // Lab 15 fixture policy: File System success auditing on.
      try {
        if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 1);
      } catch (e) {}
      if (dir.labSeeded) { publishSdLab(); return; }
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!readers || !alice || !labadmin) return;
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
      try {
        const ev = WS.store.machineDomain('events');
        ev.auditPolicy = { ...(ev.auditPolicy || {}), AuditObjectAccess: 1 };
      } catch (e) {}
      dir.labSeeded = true;
      changed(); publishSdLab();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-dacl') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-dacl']) { seedDaclLab(rootNode); changed(); }
      const dir = rootNode.children['winlab-dacl'];
      if (dir.labSeeded) { publishDaclLab(); return; }
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      if (!readers || !alice || !bob) return;
      dir.children['report.txt'].security.aces.push(ace(readers.sid, 'R'));
      dir.children['narrow.txt'].security.aces.push(ace(alice.sid, 'RD'));
      dir.children['handle.txt'].security.aces.push(ace(alice.sid, 'R'));
      const review = dir.children['review.txt'];
      review.security.aces = [
        { sid: bob.sid, type: 'deny', rights: 'WD', oi: false, ci: false, inherited: false },
        ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'),
        ace(readers.sid, 'R'), ace(bob.sid, 'R')];
      dir.labSeeded = true;
      changed(); publishDaclLab();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-sacl') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-audit']) { seedSaclLab(rootNode); changed(); }
      const dir = rootNode.children['winlab-audit'];
      if (dir.labSeeded) { publishSaclLab(); return; }
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!alice || !bob || !labadmin) return;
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
      try {
        if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 0);
      } catch (e) {}
      dir.labSeeded = true;
      changed(); publishSaclLab();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-inheritance') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-inherit']) { seedInheritLab(rootNode); changed(); }
      const base = rootNode.children['winlab-inherit'];
      if (base.labSeeded) { publishInheritLab(); return; }
      const readers = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabreaders');
      const editors = WS.sam && WS.sam.groups().find(g => g.name.toLowerCase() === 'winlabeditors');
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!readers || !editors || !alice || !bob || !labadmin) return;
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
      try {
        if (WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 1);
      } catch (e) {}
      base.labSeeded = true;
      changed(); publishInheritLab();
      return;
    }
    if (WS.context && WS.context.labId === 'windows-mic') {
      let rootNode;
      try { rootNode = walk('C:\\').node; } catch (e) { return; }
      if (!rootNode) return;
      if (!rootNode.children['winlab-mic']) { seedMicLab(rootNode); changed(); }
      const dir = rootNode.children['winlab-mic'];
      if (dir.labSeeded) { publishMicLab(); return; }
      const alice = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const labadmin = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!alice || !bob || !labadmin) return;
      dir.security.owner = labadmin.sid;
      for (const [name, rights] of [['low.txt', 'M'], ['medium.txt', 'M'], ['high.txt', 'M'],
          ['private.txt', 'M'], ['unlabeled.txt', 'M'], ['denied-low.txt', 'R'],
          ['report-a.txt', 'M'], ['report-b.txt', 'R'], ['report-c.txt', 'M']]) {
        const f = dir.children[name];
        f.security.owner = labadmin.sid;
        f.security.aces.push(ace(alice.sid, rights));
      }
      dir.labSeeded = true;
      changed(); publishMicLab();
      return;
    }
    if (!WS.context || WS.context.labId !== 'windows-access') return;
    let rootNode;
    try { rootNode = walk('C:\\').node; } catch (e) { return; }
    if (!rootNode) return;
    if (!rootNode.children.winlab) { seedAccessLab(rootNode); changed(); }
    const review = rootNode.children.winlab.children.review;
    if (!review || review.labSeeded) return;
    const bob = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    if (!bob) return;
    review.security.aces.push(ace(bob.sid, 'RX', false, false));
    review.children['public.txt'].security.aces.push(ace(bob.sid, 'R', false, false));
    review.children['draft.txt'].security.aces.push(ace(bob.sid, 'M', false, false));
    review.labSeeded = true;
    changed();
  }

  WS.fs = {
    ensureProfile, ensureLabFixtures,
    Error: FsError, parse, full, format: fmt, expandEnv, env: ENV, stat, exists: (p, cwd) => !!stat(p, cwd), isDir: (p, cwd) => { const s = stat(p, cwd); return !!s && s.type === 'dir'; },
    list, mkdir, readFile, writeFile, remove, rename, copy: (s, d, cwd, o) => transfer(s, d, cwd, false, o), move: (s, d, cwd, o) => transfer(s, d, cwd, true, o),
    setAttrs, listStreams, removeStream, readBytes, createHardLink, createJunction, openHandle, closeHandle, readHandleByte,
    /** All names of the file at a path (fsutil hardlink list); a file with one name lists just itself. */
    hardlinkList: (path, cwd) => {
      const w = walk(path, cwd);
      if (!w.node) throw notFound(w.p, true);
      if (w.node.type === 'dir') throw new FsError('AccessDenied', `Access to the path '${fmt(w.p)}' is denied.`, fmt(w.p));
      const self = full(path, cwd);
      if (!w.entry || !w.entry.fileId) return [self];
      const paths = hardlinkPaths(w.entry.fileId);
      // Symmetric from every name, and a file whose other names are gone
      // (or outside the scanned trees) still lists itself, as fsutil does.
      if (!paths.some(p => p.toLowerCase() === self.toLowerCase())) paths.push(self);
      return paths.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
    },
    du: (path, cwd) => { const w = walk(path, cwd); return w.node && !w.broken ? sizeOf(w.entry && w.entry.junction ? w.entry : w.node) : 0; },
    /** Recursive { files, folders, size } for Properties: metadata counts,
     * consistent with du() even when the DACL denies listing the folder. */
    treeStats: (path, cwd) => {
      const w = walk(path, cwd);
      if (!w.node) return { files: 0, folders: 0, size: 0 };
      let files = 0, folders = 0;
      const count = node => { for (const c of Object.values(node.children || {})) { if (c.type === 'dir') { folders++; count(c); } else files++; } };
      if (w.node.type === 'dir') count(w.node);
      return { files, folders, size: sizeOf(w.node) };
    },
    withIdentity, withIdentitySync, currentIdentity, accessAllowed,
    /** { path, owner, protected, aces } for icacls / Get-Acl / Explorer Security tab.
     *  Reading a DACL requires READ_CONTROL, as on Windows: a principal
     *  with no ACE on the object cannot inspect its security descriptor. */
    getSecurity: (path, cwd, opts) => {
      const r = securityOf(path, cwd);
      const wantAudit = !!(opts && opts.audit);
      try {
        if (r.node.security) requireAccess(r.node, 'readControl', parse(path, cwd));
        // ACCESS_SYSTEM_SECURITY: the privilege must be held by the
        // token (elevated administrators hold SeSecurityPrivilege,
        // disabled until adjusted; a filtered token's deny-only
        // Administrators does not confer it).
        const auditPriv = (() => {
          const id = currentIdentity();
          const token = id && id.uac && id.uac.currentToken;
          const held = token && (token.privileges || [])
            .some(pr => pr.name === 'SeSecurityPrivilege');
          return privilegeEnabled('SeSecurityPrivilege')
            || (held && tokenOf(id).enabled.has('s-1-5-32-544'));
        })();
        if (wantAudit && !auditPriv)
          throw new FsError('AccessDenied',
            'Attempted to perform an unauthorized operation.', fmt(parse(path, cwd)));
      } catch (e) {
        if (isSdPath(r.path)) recordSd(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, false);
        if (isDaclPath(r.path)) recordDacl('get-acl', r.path, false);
        if (isSaclPath(r.path)) recordSacl(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, false);
        if (isInheritPath(r.path)) recordInherit(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, false);
        if (isMicPath(r.path)) recordMic(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, false);
        throw e;
      }
      if (isSdPath(r.path)) recordSd(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, true);
      if (isDaclPath(r.path)) recordDacl('get-acl', r.path, true);
      if (isSaclPath(r.path)) recordSacl(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, true);
      if (isInheritPath(r.path)) recordInherit(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, true);
      if (isMicPath(r.path)) recordMic(wantAudit ? 'get-acl-audit' : 'get-acl', r.path, true);
      const out = { path: r.path, ...r.security };
      if (!wantAudit) delete out.sacl;
      return out;
    },
    recordSd, publishSdLab, parseSddl, sddlBinary, parseBinarySd, sdVirtualDemo, sdSddlDemo,
    recordDacl, publishDaclLab, daclDemo, accessCheck, mapGenericMask, isCanonical, aceMask,
    recordSacl, publishSaclLab,
    recordInherit, publishInheritLab, inheritDemo,
    recordMic, publishMicLab, micProbe,
    /** Effective access for a principal: the rights the DACL grants the
     *  given token SIDs (user + groups), evaluated by the same access
     *  check real I/O uses. Owner implicit READ_CONTROL/WRITE_DAC and
     *  enabled Administrators are included; privileges, integrity level
     *  and share permissions are not part of this calculation. */
    effectiveAccess: (path, cwd, sids, principalSid) => {
      const r = securityOf(path, cwd);
      const identity = { principalSid: principalSid || (sids || [])[0], tokenSids: sids || [] };
      const rights = {};
      for (const right of ['read', 'write', 'execute', 'delete', 'readControl', 'writeDac'])
        rights[right] = accessAllowed(r.node, right, identity);
      return rights;
    },
    sddl: (path, cwd) => sddlOf(securityOf(path, cwd).security),
    sidName,
    /** icacls /inheritance:r — protect the DACL and drop inherited ACEs. */
    removeInheritance: (path, cwd) => modifySecurity(path, cwd, node => {
      node.security.protected = true;
      node.security.aces = node.security.aces.filter(ace => !ace.inherited);
    }),
    /** icacls /grant[:r] *SID:(OI)(CI)RX — replace or add an allow ACE. */
    grantAccess: (path, cwd, sid, rights, oi, ci, replace, io, np) => modifySecurity(path, cwd, node => {
      if (replace) node.security.aces = node.security.aces.filter(ace =>
        !(ace.type === 'allow' && ace.sid.toLowerCase() === sid.toLowerCase() && !ace.inherited));
      // /grant without :r merges into an existing explicit allow ACE
      // for the same principal and inheritance flags: the wider bundle
      // wins, a narrower grant changes nothing.
      const existing = !replace && node.security.aces.find(ace =>
        ace.type === 'allow' && !ace.inherited && ace.sid.toLowerCase() === sid.toLowerCase()
        && !!ace.oi === !!oi && !!ace.ci === !!ci && !!ace.io === !!io);
      if (existing) {
        // Special-code grants merge code by code (RA added to RD,RC is
        // a real change even though both cover coarse 'read').
        if (isSpecialRights(rights) || isSpecialRights(existing.rights)
          || (!RIGHTS_COVER[rights] && !RIGHTS_COVER[existing.rights])) {
          const merged = [...new Set([...String(existing.rights).split(','),
            ...String(rights).split(',')])].join(',');
          if (merged !== existing.rights) existing.rights = merged;
          return;
        }
        const cover = r => coverOf(r);
        if (cover(rights).every(r => cover(existing.rights).includes(r))) return;
        if (cover(existing.rights).every(r => cover(rights).includes(r))) { existing.rights = rights; return; }
      }
      node.security.aces.push({ sid, type: 'allow', rights, oi: !!oi, ci: !!ci, io: !!io, np: !!np, inherited: false });
    }),
    /** icacls /deny[:r] *SID:(OI)(CI)W — add or replace a deny ACE. */
    denyAccess: (path, cwd, sid, rights, oi, ci, replace, io, np) => modifySecurity(path, cwd, node => {
      if (replace) node.security.aces = node.security.aces.filter(ace =>
        !(ace.type === 'deny' && ace.sid.toLowerCase() === sid.toLowerCase() && !ace.inherited));
      node.security.aces.push({ sid, type: 'deny', rights, oi: !!oi, ci: !!ci, io: !!io, np: !!np, inherited: false });
    }),
    /** icacls /remove[:g|:d] principal — drop explicit ACEs for a SID
     *  (kind 'allow' | 'deny' | null for both). Inherited ACEs cannot be
     *  removed on the child; they belong to the parent. */
    removeAccess: (path, cwd, sid, kind) => modifySecurity(path, cwd, node => {
      node.security.aces = node.security.aces.filter(ace =>
        ace.inherited || ace.sid.toLowerCase() !== sid.toLowerCase()
        || (kind && ace.type !== kind));
    }),
    /** Inheritance switch, as in Advanced Security Settings and
     *  icacls /inheritance:e|d|r: 'enable' re-inherits from the parent,
     *  'disable-convert' protects the DACL and turns inherited ACEs
     *  into explicit ones (permissions stay), 'disable-remove'
     *  protects it and drops inherited ACEs. */
    setInheritance: (path, cwd, mode) => modifySecurity(path, cwd, (node, w) => {
      if (mode === 'enable') {
        node.security.protected = false;
        const fresh = inheritSecurity(w.parent, node.type === 'dir');
        node.security.aces = [...node.security.aces.filter(ace => !ace.inherited), ...fresh.aces];
      } else if (mode === 'disable-convert') {
        node.security.protected = true;
        node.security.aces = node.security.aces.map(ace => ({ ...ace, inherited: false }));
      } else if (mode === 'disable-remove') {
        node.security.protected = true;
        node.security.aces = node.security.aces.filter(ace => !ace.inherited);
      } else throw new FsError('InvalidName', `Unknown inheritance mode: ${mode}`, fmt(w.p));
    }),
    /** icacls /setintegritylevel [(OI)(CI)]L|M|H — writes the
     *  SYSTEM_MANDATORY_LABEL_ACE, not the DACL; icacls can only set
     *  the NW policy. Requires WRITE_DAC (via modifySecurity, whose
     *  MIC check also blocks a below-label caller), and assigning a
     *  label above the caller's own integrity level needs the
     *  relabel privilege. (OI)/(CI) propagate the label to child
     *  files/containers. */
    setIntegrityLevel: (path, cwd, level, flags) => {
      const rank = { Low: 1, Medium: 2, High: 3, System: 4 };
      const id = currentIdentity() || {};
      const tokenIl = (id.uac && id.uac.currentToken && id.uac.currentToken.integrityLevel)
        || id.integrityLevel || 'Medium';
      if ((rank[level] || 2) > (rank[tokenIl] || 2)
        && !privilegeEnabled('SeRelabelPrivilege'))
        throw new FsError('AccessDenied',
          `Access to the path '${full(path, cwd)}' is denied.`, full(path, cwd));
      return modifySecurity(path, cwd, node => {
        node.security.integrity = level;
        node.security.integrityPolicy = 1;
        if (node.type === 'dir' && flags && (flags.oi || flags.ci)) {
          const apply = parent => {
            for (const child of Object.values(parent.children || {})) {
              const target = deref(child);
              if (!target.security) continue;
              if ((target.type === 'file' && flags.oi)
                || (target.type === 'dir' && flags.ci)) {
                target.security.integrity = level;
                target.security.integrityPolicy = 1;
              }
              if (target.type === 'dir') apply(target);
            }
          };
          apply(node);
        }
      });
    },
    /** icacls /reset — drop explicit ACEs and re-inherit from the parent. */
    resetSecurity: (path, cwd) => modifySecurity(path, cwd, (node, w) => {
      const fresh = inheritSecurity(w.parent, node.type === 'dir');
      node.security = { ...node.security, owner: node.security.owner || fresh.owner, protected: false, aces: fresh.aces };
    }),
    /** Advanced Security Settings commit: replace owner, explicit DACL
     *  and SACL entries and both inheritance switches in one WRITE_DAC
     *  operation. Inherited entries are recomputed from the parent when
     *  inheritance is on, exactly as the dialog's OK/Apply does. */
    setSecurity: (path, cwd, next) => modifySecurity(path, cwd, (node, w) => {
      const isDir = node.type === 'dir';
      const fresh = inheritSecurity(w.parent, isDir);
      const explicit = list => (list || []).filter(ace => !ace.inherited)
        .map(ace => ({ sid: ace.sid, type: ace.type, rights: ace.rights,
          oi: isDir ? !!ace.oi : false, ci: isDir ? !!ace.ci : false, io: isDir ? !!ace.io : false,
          np: isDir ? !!ace.np : false, inherited: false }));
      node.security = {
        owner: next.owner || node.security.owner,
        protected: !!next.protected,
        aces: [...explicit(next.aces), ...(next.protected ? [] : fresh.aces)],
        // sacl: null means the caller could not read the SACL
        // (no ACCESS_SYSTEM_SECURITY); preserve it untouched.
        saclProtected: next.sacl == null ? !!node.security.saclProtected : !!next.saclProtected,
        sacl: next.sacl == null ? (node.security.sacl || [])
          : [...explicit(next.sacl), ...(next.saclProtected ? [] : fresh.sacl)]
      };
    }),
    /** "Replace all child object permission/auditing entries..." —
     *  every descendant drops its explicit entries and protection and
     *  re-inherits from this object. kind: 'dacl' | 'sacl'. */
    replaceChildEntries: (path, cwd, kind) => modifySecurity(path, cwd, node => {
      const walkChildren = parent => {
        if (parent.type !== 'dir') return;
        for (const entry of Object.values(parent.children)) {
          const child = deref(entry);
          if (child.security) {
            if (kind === 'sacl') { child.security.saclProtected = false; child.security.sacl = (child.security.sacl || []).filter(a => a.inherited); }
            else { child.security.protected = false; child.security.aces = child.security.aces.filter(a => a.inherited); }
          }
          if (!entry.junction) walkChildren(child);
        }
      };
      walkChildren(node);
    }),
    /** Owner tab "Replace owner on subcontainers and objects". */
    setOwnerRecursive: (path, cwd, sid) => modifySecurity(path, cwd, node => {
      const apply = n => {
        if (n.security) n.security.owner = sid;
        if (n.type === 'dir') for (const entry of Object.values(n.children))
          if (!entry.junction) apply(deref(entry));
      };
      apply(node);
    }),
    drives: () => Object.keys(WS.store.machineDomain('fs').drives).sort(),
    /** A local volume or a mapped network drive (cd, Set-Location, Explorer). */
    hasDrive: l => !!WS.store.machineDomain('fs').drives[String(l).toUpperCase()] || !!mappedDrive(String(l).toUpperCase()),
    createDrive, moveDrive, removeDrive, newRoot, nodeSize: sizeOf,
    /** The folder node at a path, not following a mount point there (WS.storage mounts volumes on it).
     *  A junction is not a real folder and cannot host a mount point. -> node | null */
    folderNode: (path, cwd) => { try { const w = walk(path, cwd); if (w.entry && w.entry.junction) return null; return w.entry || (w.node && w.node.type === 'dir' ? w.node : null); } catch (e) { return null; } },
    /** Which volume holds a path: { letter } or { mount: partition id } for a path inside a mounted volume.
     *  A junction steps onto its target's volume. */
    volumeOf(path, cwd, depth = 0) {
      const p = parse(path, cwd);
      if (p.drive.length > 1 || depth > 32) return null;
      if (!WS.store.machineDomain('fs').drives[p.drive]) return null; // mapped network drive: no local volume
      let node = root(p.drive), at = { letter: p.drive };
      for (let i = 0; i < p.parts.length; i++) {
        const c = node && node.type === 'dir' && node.children ? node.children[p.parts[i].toLowerCase()] : null;
        if (!c) break;
        if (c.junction) return WS.fs.volumeOf(c.junction + (i + 1 < p.parts.length ? '\\' + p.parts.slice(i + 1).join('\\') : ''), null, depth + 1);
        if (c.mount) at = { mount: c.mount };
        try { node = enter(c, p); } catch (e) { break; }
      }
      return at;
    },
    recycle, restore, emptyRecycle, recycleBin: () => bin().map(({ node, ...x }) => x),
    /** Used by models (IIS, AD DS) to lay down folders/files without caring whether they exist. */
    ensureDir: path => mkdir(path, null, { existOk: true }),
    ensureFile: (path, text) => { if (!stat(path)) { mkdir(path.replace(/\\[^\\]+$/, ''), null, { existOk: true }); writeFile(path, text); } }
  };

  /* ================================================================ SMB shares */
  WS.store.init('smb', s => {
    s.smb = { shares: [
      { name: 'ADMIN$', path: 'C:\\Windows', description: 'Remote Admin', special: true, access: [] },
      { name: 'C$', path: 'C:\\', description: 'Default share', special: true, access: [] },
      { name: 'IPC$', path: '', description: 'Remote IPC', special: true, access: [] }
    ] };
  });
  const SH = () => WS.store.machineDomain('smb').shares;
  const ieq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const RIGHTS = ['Full', 'Change', 'Read'];
  const findShare = name => SH().find(s => ieq(s.name, name)) || null;

  /** newShare({ name, path, description, fullAccess[], changeAccess[], readAccess[], noAccess[] | access[], folderEnumerationMode, cachingMode, concurrentUserLimit (0 = maximum), encryptData }) */
  function newShare(o) {
    const name = String(o.name || '').trim();
    if (!name || name.length > 80 || /[\\/[\]:|<>+=;,?*"]/.test(name)) return { ok: false, error: 'The share name contains invalid characters.' };
    if (findShare(name)) return { ok: false, code: 'Exists', error: 'The name has already been shared.' };
    const st = stat(o.path);
    if (!st) return { ok: false, code: 'PathNotFound', error: 'The system cannot find the file specified.' };
    if (st.type !== 'dir') return { ok: false, error: 'The device or directory does not exist.' };
    // o.access (the GUI permission editors) gives the full list: [{ account, right, type }]
    const access = (o.access || []).map(e => ({ account: e.account, right: RIGHTS.find(x => ieq(x, e.right)) || 'Read', type: ieq(e.type || 'Allow', 'Deny') ? 'Deny' : 'Allow' }));
    for (const [key, right] of [['fullAccess', 'Full'], ['changeAccess', 'Change'], ['readAccess', 'Read']]) for (const a of [].concat(o[key] || [])) access.push({ account: a, right, type: 'Allow' });
    for (const a of [].concat(o.noAccess || [])) access.push({ account: a, right: 'Full', type: 'Deny' });
    if (!access.length) access.push({ account: 'Everyone', right: 'Read', type: 'Allow' });
    const share = { name, path: st.path, description: o.description || '', special: false, access, folderEnumerationMode: o.folderEnumerationMode || 'Unrestricted', cachingMode: o.cachingMode || 'Manual', concurrentUserLimit: +o.concurrentUserLimit || 0, encryptData: !!o.encryptData, created: new Date().toISOString() };
    SH().push(share);
    if (!WS.features.isInstalled('FS-FileServer')) WS.features.install(['FS-FileServer']);
    WS.store.changed('smb');
    return { ok: true, share };
  }
  function removeShare(name) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    if (s.name === 'IPC$' || (WS.sys.isDC() && ['SYSVOL', 'NETLOGON'].includes(s.name.toUpperCase()))) return { ok: false, error: 'Access is denied.' };
    WS.store.machineDomain('smb').shares = SH().filter(x => x !== s);
    WS.store.changed('smb');
    return { ok: true };
  }
  function setShare(name, props) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    for (const k of ['description', 'folderEnumerationMode', 'cachingMode', 'concurrentUserLimit', 'encryptData']) if (k in props) s[k] = props[k];
    WS.store.changed('smb');
    return { ok: true };
  }
  /** Replace a share's whole permission list (the Share Permissions editor): [{ account, right: Full|Change|Read, type: Allow|Deny }]. */
  function setAccess(name, entries) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    if (s.special) return { ok: false, error: 'This has been shared for administrative purposes. The permissions cannot be set.' };
    const out = [];
    for (const e of entries || []) {
      const right = RIGHTS.find(x => ieq(x, e.right)), type = ['Allow', 'Deny'].find(x => ieq(x, e.type || 'Allow'));
      if (!e.account || !right || !type) return { ok: false, error: 'The parameter is incorrect.' };
      out.push({ account: e.account, right, type });
    }
    s.access = out;
    WS.store.changed('smb');
    return { ok: true };
  }
  /** Grant-SmbShareAccess: replaces any existing Allow entry for that account. */
  function grantAccess(name, account, right) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    const r = RIGHTS.find(x => ieq(x, right));
    if (!r) return { ok: false, error: `Cannot bind parameter 'AccessRight'. Cannot convert value "${right}" to type "Microsoft.PowerShell.Cmdletization.GeneratedTypes.SmbShare.ShareAccessRight". Specify one of the following enumerator names and try again: Full, Change, Read, Custom` };
    s.access = s.access.filter(a => !(ieq(a.account, account) && a.type === 'Allow'));
    s.access.push({ account, right: r, type: 'Allow' });
    WS.store.changed('smb');
    return { ok: true };
  }
  function revokeAccess(name, account) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    s.access = s.access.filter(a => !ieq(a.account, account));
    WS.store.changed('smb');
    return { ok: true };
  }
  function blockAccess(name, account) {
    const s = findShare(name);
    if (!s) return { ok: false, code: 'NotFound', error: `No MSFT_SMBShare objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
    s.access = s.access.filter(a => !(ieq(a.account, account) && a.type === 'Deny'));
    s.access.push({ account, right: 'Full', type: 'Deny' });
    WS.store.changed('smb');
    return { ok: true };
  }

  WS.smb = {
    shares: () => SH().slice().sort((a, b) => a.name.localeCompare(b.name)),
    get: findShare, newShare, removeShare, setShare, setAccess, grantAccess, revokeAccess, blockAccess, RIGHTS,
    sharesFor: path => SH().filter(s => s.path && ieq(s.path.replace(/\\$/, ''), full(path).replace(/\\$/, '')))
  };

  /* ================================================================ network paths and mapped drives */
  WS.store.init('netuse', s => { s.netuse = { drives: [], remember: true }; });
  const NU = () => WS.store.machineDomain('netuse');
  // SMB errors: Win32 code (net use's "System error N"), HRESULT (Group Policy Preferences) and text
  const NETERR = {
    NetPath: { sys: 53, hr: '0x80070035', error: 'The network path was not found.' },
    NetName: { sys: 67, hr: '0x80070043', error: 'The network name cannot be found.' },
    InUse: { sys: 85, hr: '0x80070055', error: 'The local device name is already in use.' },
    NotFound: { sys: 2250, hr: '0x800708CA', error: 'The network connection could not be found.' },
    BadDevice: { sys: 1200, hr: '0x800704B0', error: 'The specified device name is invalid.' }
  };
  const netFail = code => ({ ok: false, code, ...NETERR[code] });
  /** '\\\\DC01\\Sales\\Team' -> { server: 'DC01', share: 'Sales', rest: ['Team'] } (null when it is not \\server\share). */
  function uncParts(remote) {
    const m = String(remote || '').trim().replace(/\//g, '\\').match(/^\\\\([^\\]+)\\([^\\]+)\\?(.*)$/);
    return m ? { server: m[1], share: m[2], rest: m[3].split('\\').filter(Boolean) } : null;
  }
  /** This server under any of its names: DC01, DC01.contoso.local, localhost, its addresses, or a name DNS resolves to it (contoso.local). */
  function isLocalServer(server) { return WS.net.isLocalHost(server); }
  /** resolveUnc('\\\\DC01\\Sales\\Team') -> { ok, path (local), share } or { ok: false, code: 'NetPath' | 'NetName', sys, hr, error } */
  function resolveUnc(remote) {
    const u = uncParts(remote);
    if (!u) return netFail('NetName');
    if (!isLocalServer(u.server)) return netFail('NetPath');
    if (WS.svc && WS.svc.get('LanmanServer') && !WS.svc.isRunning('LanmanServer')) return netFail('NetPath');
    const share = findShare(u.share);
    if (!share || !share.path) return netFail('NetName');
    return { ok: true, share, server: u.server, path: share.path.replace(/\\$/, '') + (u.rest.length ? '\\' + u.rest.join('\\') : '') };
  }
  function remoteRoot(remote) {
    const r = resolveUnc(remote);
    if (!r.ok) throw new FsError(r.code, r.error, remote);
    const w = walk(r.path);
    if (!w.node || w.node.type !== 'dir') throw new FsError('NetName', NETERR.NetName.error, remote);
    return w.node;
  }
  function mappedDrive(letter) { const st = WS.store.machineDomain('netuse'); return st ? st.drives.find(d => d.letter === letter) || null : null; }
  const letterTaken = l => !!WS.store.machineDomain('fs').drives[l] || (WS.storage && WS.storage.isCdrom(l)) || !!mappedDrive(l);
  /** connect(letter | '*' | null, remote, { persistent, label, hidden, source: 'user' | 'gpp', gpo, uid, from: first letter for '*' going up })
   *  '*' picks the highest free letter (net use *), or with o.from the first free one from that letter up (Drive Maps). */
  function connect(letter, remote, o = {}) {
    const u = uncParts(remote);
    if (!u) return netFail('NetName');
    let l = letter == null ? null : String(letter).replace(/:$/, '').toUpperCase();
    if (l === '*') {
      const all = 'DEFGHIJKLMNOPQRSTUVWXYZ'.split('');
      l = (o.from ? all.filter(x => x >= String(o.from).toUpperCase()) : all.reverse()).find(x => !letterTaken(x)) || null;
      if (!l) return { ok: false, code: 'NoLetter', sys: 1223, hr: '0x800704C7', error: 'There are no more drive letters available.' };
    }
    if (l != null && !/^[A-Z]$/.test(l)) return netFail('BadDevice');
    if (l && letterTaken(l)) return netFail('InUse');
    const r = resolveUnc(remote);
    if (!r.ok) return r;
    const remoteText = `\\\\${u.server}\\${r.share.name}${u.rest.length ? '\\' + u.rest.join('\\') : ''}`;
    if (!l) return { ok: true, letter: null, remote: remoteText };   // a deviceless connection (net use \\server\share) checks the path only
    const d = { letter: l, remote: remoteText, label: o.label || '', persistent: o.persistent != null ? !!o.persistent : NU().remember, hidden: !!o.hidden,
      source: o.source || 'user', gpo: o.gpo || null, uid: o.uid || null, psOnly: !!o.psOnly, created: new Date().toISOString() };
    NU().drives.push(d);
    NU().drives.sort((a, b) => a.letter.localeCompare(b.letter));
    WS.store.changed('netuse');
    return { ok: true, letter: l, drive: d };
  }
  function disconnect(letter) {
    const l = String(letter || '').replace(/:$/, '').toUpperCase();
    const d = mappedDrive(l);
    if (!d) return netFail('NotFound');
    NU().drives = NU().drives.filter(x => x !== d);
    WS.store.changed('netuse');
    return { ok: true, drive: d };
  }
  function updateDrive(letter, props) {
    const d = mappedDrive(String(letter || '').replace(/:$/, '').toUpperCase());
    if (!d) return netFail('NotFound');
    for (const k of ['label', 'persistent', 'hidden', 'source', 'gpo', 'uid']) if (k in props) d[k] = props[k];
    WS.store.changed('netuse');
    return { ok: true, drive: d };
  }
  /** 'OK' while the share answers, 'Unavailable' once it is gone (net use's Status column). */
  const driveStatus = d => (resolveUnc(d.remote).ok ? 'OK' : 'Unavailable');
  /** Explorer's name for a mapped drive: "Sales (\\\\DC01) (S:)", or "<label> (S:)" when one was given. */
  function driveName(d) {
    const u = uncParts(d.remote);
    const tail = u.rest.length ? u.rest[u.rest.length - 1] : u.share;
    const parent = u.rest.length ? `\\\\${u.server}\\${[u.share, ...u.rest.slice(0, -1)].join('\\')}` : `\\\\${u.server}`;
    return `${d.label || `${tail} (${parent})`} (${d.letter}:)`;
  }
  // non-persistent connections end with the session; remembered ones come back at the next sign-in
  const dropSession = () => { if (NU().drives.some(d => !d.persistent)) { NU().drives = NU().drives.filter(d => d.persistent); WS.store.changed('netuse'); } };
  WS.sys.on('boot', dropSession);

  WS.netuse = {
    /** Mapped drives; o.all includes New-PSDrive drives without -Persist (PowerShell sees them, net use and Explorer do not). */
    list: (o = {}) => NU().drives.filter(d => o.all || !d.psOnly), get: l => mappedDrive(String(l || '').replace(/:$/, '').toUpperCase()), connect, disconnect, update: updateDrive,
    status: driveStatus, displayName: driveName, onLogoff: dropSession, resolveUnc, uncParts, isLocalServer, errors: NETERR,
    get remember() { return NU().remember; }, setRemember(on) { NU().remember = !!on; WS.store.changed('netuse'); }
  };

  // the File Server role service opens the SMB firewall rules
  WS.features.on('install', id => { if (id === 'FS-FileServer' && WS.fw) WS.fw.setGroupEnabled('File and Printer Sharing', true); });
  /* Web Server (IIS) lays down C:\inetpub with the default page that Edge shows at http://localhost (an original page, not Microsoft's). */
  const IISSTART = '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\r\n<html xmlns="http://www.w3.org/1999/xhtml">\r\n<head>\r\n<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />\r\n<title>IIS Windows Server</title>\r\n<style type="text/css">\r\nbody { color:#000000; background-color:#0072C6; margin:0; font-family:"Segoe UI",sans-serif; }\r\n#container { margin-left:auto; margin-right:auto; text-align:center; padding-top:120px; }\r\nh1 { color:#ffffff; font-weight:300; font-size:64px; margin:0; }\r\np { color:#cde6fb; font-size:22px; letter-spacing:.3em; }\r\n.words { color:#9fd0f7; font-size:15px; line-height:2; }\r\n</style>\r\n</head>\r\n<body>\r\n<div id="container">\r\n<h1>Internet Information Services</h1>\r\n<p>WELCOME</p>\r\n<div class="words">Welcome &middot; Bienvenue &middot; Willkommen &middot; Bienvenido &middot; Benvenuto &middot; Welkom &middot; V&auml;lkommen &middot; Witamy &middot; Bem-vindo</div>\r\n</div>\r\n</body>\r\n</html>';
  function ensureInetpub() {
    for (const d of ['C:\\inetpub\\wwwroot', 'C:\\inetpub\\logs\\LogFiles', 'C:\\inetpub\\temp', 'C:\\inetpub\\custerr\\en-US', 'C:\\inetpub\\history']) mkdir(d, null, { existOk: true });
    if (!stat('C:\\inetpub\\wwwroot\\iisstart.htm')) writeFile('C:\\inetpub\\wwwroot\\iisstart.htm', IISSTART);
    if (!stat('C:\\inetpub\\wwwroot\\iisstart.png')) writeFile('C:\\inetpub\\wwwroot\\iisstart.png', '', null, { size: 98757 });
  }
  WS.features.on('install', id => { if (id === 'Web-Server') ensureInetpub(); });
  WS.sys.on('boot', () => { if (WS.features.isInstalled('Web-Server')) ensureInetpub(); });
})();
