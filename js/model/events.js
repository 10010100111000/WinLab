/* Event log model: WS.evt. Logs are kept in state.events.logs[<log name>] as arrays (newest last),
 * capped so localStorage stays small. Model modules write real event IDs here so Event Viewer
 * and Get-WinEvent / Get-EventLog show what the student did. A fresh state starts with a short, realistic
 * history (the latest cumulative update with its restart, then the image being shut down); every boot adds
 * the usual System / Security / Application entries.
 * Entry: { record, id, level, source, time, message, task, user, computer }
 * Created lazily (older saved states lack them):
 *   state.events.props[log] = { maxKB, retention: 'overwrite' | 'archive' | 'manual', retainDays, enabled, cleared }
 *   state.events.customViews[] = { id, name, description, filter }   (Event Viewer > Custom Views)
 * API besides logNames / info / write / audit / list / clear:
 *   logProps(log) -> { name, display, type: 'Administrative' | 'Operational', classic, folder, path, maxKB, retention, retainDays,
 *                      enabled, entries, sizeBytes, created, modified, overflowAction, minimumRetentionDays, logMode } | null
 *   setLogProps(log, { maxKB, retention, retainDays, enabled }) -> { ok, props } | { ok: false, code, error }
 *   keyword(entry) -> 'Audit Success' | 'Audit Failure' | 'Classic';  levelValue(entry) -> 0 (audit) .. 5 (Verbose)
 *   parseIds('1,3,5-99,-76') -> { include: [[a, b]], exclude: [[a, b]] }, or null when the text is not valid
 *   match(entry, filter), query(filter) -> entries tagged with .log, newest first
 *     filter: { logs[], sources[], levels[], ids, tasks[], keywords[], users, computers,
 *               time: 'any' | '1h' | '12h' | '24h' | '7d' | '30d', any: [partial filters, unioned] }
 *   customViews(), saveCustomView({ id?, name, description, filter }) -> { ok, view }, removeCustomView(id)
 *   serialize(log, entries) / parseFile(text): the WinLab simulator .evtx format (Save All Events As,
 *     wevtutil epl, archives). It is explicitly NOT a native Windows EVTX binary (no ElfFile\0 header,
 *     no ElfChnk chunks, no BinXML): a labelled text header plus JSON with a count and checksum that
 *     parseFile validates on import (Open Saved Log, Get-WinEvent -Path). Legacy ElfFile+JSON exports
 *     from older WinLab states still parse for read-back, but are never written again. */
(function () {
  'use strict';
  const WS = window.WS;
  const CAP = 250;
  const ADMIN = 'Administrative', OPER = 'Operational';

  const classic = (maxKB, o) => ({ maxKB, classic: true, type: ADMIN, ...o });
  const oper = (folder, display, maxKB, o) => ({ display, folder: ['Microsoft', 'Windows', folder], maxKB, type: OPER, ...o });
  const LOGS = {
    Application: classic(20480), Security: classic(20480), Setup: { maxKB: 1028, type: OPER }, System: classic(20480),
    ForwardedEvents: { display: 'Forwarded Events', maxKB: 20480, type: OPER },
    'Directory Service': classic(1028, { when: () => WS.sys.isDC() }),
    'DNS Server': classic(1028, { when: () => WS.features.isInstalled('DNS') }),
    'DFS Replication': classic(15360, { when: () => WS.sys.isDC() }),
    HardwareEvents: classic(20480, { display: 'Hardware Events' }),
    'Internet Explorer': classic(512, { retention: 'manual', retainDays: 7 }),
    'Key Management Service': classic(20480),
    'Windows PowerShell': classic(15360),
    'Microsoft-Windows-DNS-Client/Operational': oper('DNS Client Events', 'Operational', 1028, { enabled: false }),
    'Microsoft-Windows-GroupPolicy/Operational': oper('GroupPolicy', 'Operational', 4096),
    'Microsoft-Windows-PowerShell/Operational': oper('PowerShell', 'Operational', 15360),
    'Microsoft-Windows-TaskScheduler/Operational': oper('TaskScheduler', 'Operational', 10240, { enabled: false }),
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational': oper('TerminalServices-LocalSessionManager', 'Operational', 1028),
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational': oper('TerminalServices-RemoteConnectionManager', 'Operational', 1028),
    'Microsoft-Windows-WinRM/Operational': oper('Windows Remote Management', 'Operational', 1028),
    'Microsoft-Windows-Windows Defender/Operational': oper('Windows Defender', 'Operational', 16384),
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall': oper('Windows Firewall With Advanced Security', 'Firewall', 1028),
    'Microsoft-Windows-WindowsUpdateClient/Operational': oper('WindowsUpdateClient', 'Operational', 1028)
  };
  for (const [name, d] of Object.entries(LOGS)) d.display = d.display || name;

  /** Levels as Event Viewer shows them. Security log entries use 'Audit Success' / 'Audit Failure'. */
  const LEVELS = ['Critical', 'Error', 'Warning', 'Information', 'Verbose', 'Audit Success', 'Audit Failure'];
  const LEVEL_NUM = { Critical: 1, Error: 2, Warning: 3, Information: 4, Verbose: 5, 'Audit Success': 0, 'Audit Failure': 0 };
  /** Providers that log as LocalSystem; classic sources and the audit log show User: N/A. */
  const SYSTEM_USER = new Set(['Microsoft-Windows-Kernel-General', 'Microsoft-Windows-Servicing', 'Microsoft-Windows-WindowsUpdateClient',
    'Microsoft-Windows-User Profiles Service', 'Microsoft-Windows-RestartManager', 'Microsoft-Windows-DNS-Server-Service']);
  const sysTime = d => new Date(d).toISOString().replace(/\.(\d{3})Z$/, '.$1000000Z');

  WS.store.init('events', s => {
    s.events = { nextRecord: 1, auditPolicy: {}, logs: { Application: [], Security: [], Setup: [], System: [], 'Windows PowerShell': [] } };
    seed(s);
  });

  /* ---- a fresh lab server's history (minutes before the state was created) ---- */
  function seed(s) {
    const sys = s.system || {}, name = sys.computerName || 'WIN-SERVER', build = sys.build || '26100.1742';
    const now = WS.sys.instant().getTime(), at = m => new Date(now - Math.round(m * 60000)).toISOString();
    const kb = 'KB5043080', update = `2024-09 Cumulative Update for Microsoft server operating system version 24H2 for x64-based Systems (${kb})`;
    const g = () => WS.util.guid().toLowerCase();
    const host = g(), runspace = g();
    const psDetails = lines => `\n\nDetails: \n\t${lines.join('\n\t')}\n\n\tSequenceNumber=${lines.length + 11}\n\n\tHostName=ConsoleHost\n\tHostVersion=5.1.${build}\n\tHostId=${host}\n\tHostApplication=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass\n\tEngineVersion=5.1.${build}\n\tRunspaceId=${runspace}\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n\tCommandLine=`;
    const provider = p => `Provider "${p}" is Started. ${psDetails([`ProviderName=${p}`, 'NewProviderState=Started'])}`;
    const engine = (a, b) => `Engine state is changed from ${a} to ${b}. ${psDetails([`NewEngineState=${b}`, `PreviousEngineState=${a}`])}`;
    const startup = m => [
      [m, 'System', 12, 'Microsoft-Windows-Kernel-General', 0, 0, `The operating system started at system time ${sysTime(at(m))}.`],
      [m - 0.01, 'System', 6009, 'EventLog', 0, 0, `Microsoft (R) Windows (R) 10.00. ${build.split('.')[0]}  Multiprocessor Free.`],
      [m - 0.02, 'System', 6005, 'EventLog', 0, 0, 'The Event log service was started.'],
      [m - 0.03, 'Security', 4608, 'Microsoft-Windows-Security-Auditing', 'Audit Success', 'Security State Change', 'Windows is starting up.\n\nThis event is logged when LSASS.EXE starts and the auditing subsystem is initialized.'],
      [m - 0.2, 'Application', 902, 'Microsoft-Windows-Security-SPP', 0, 0, `The Software Protection service has started.\n10.0.${build}`],
      [m - 0.3, 'Application', 1531, 'Microsoft-Windows-User Profiles Service', 0, 0, 'The User Profile Service has started successfully.']
    ];
    const rows = [
      ...startup(61),
      [60.5, 'Application', 16394, 'Microsoft-Windows-Security-SPP', 0, 0, 'Offline downlevel migration succeeded.'],
      [60, 'System', 37, 'Microsoft-Windows-Time-Service', 0, 0, 'The time provider NtpClient is currently receiving valid time data from time.windows.com,0x8 (ntp.m|0x8|0.0.0.0:123->20.101.57.9:123).', 'LOCAL SERVICE'],
      [59.9, 'System', 35, 'Microsoft-Windows-Time-Service', 0, 0, 'The time service is now synchronizing the system time with the time source time.windows.com,0x8 (ntp.m|0x8|0.0.0.0:123->20.101.57.9:123) with reference id 154748180. Current local stratum number is 4.', 'LOCAL SERVICE'],
      [59, 'System', 10016, 'Microsoft-Windows-DistributedCOM', 'Warning', 0, 'The application-specific permission settings do not grant Local Activation permission for the COM Server application with CLSID \n{C2F03A33-21F5-47FA-B4BB-156362A2F239}\n and APPID \n{316CDED5-E4AE-4B15-9113-7055D84DCC97}\n to the user NT AUTHORITY\\LOCAL SERVICE SID (S-1-5-19) from address LocalHost (Using LRPC) running in the application container Unavailable SID (Unavailable). This security permission can be modified using the Component Services administrative tool.', 'LOCAL SERVICE'],
      [57.2, 'Windows PowerShell', 600, 'PowerShell', 0, 'Provider Lifecycle', provider('Registry')],
      [57.1, 'Windows PowerShell', 600, 'PowerShell', 0, 'Provider Lifecycle', provider('FileSystem')],
      [57, 'Windows PowerShell', 400, 'PowerShell', 0, 'Engine Lifecycle', engine('None', 'Available')],
      [56, 'Windows PowerShell', 403, 'PowerShell', 0, 'Engine Lifecycle', engine('Available', 'Stopped')],
      [55, 'Application', 10000, 'Microsoft-Windows-RestartManager', 0, 0, `Starting session 0 - ${sysTime(at(55))}.`],
      [54.5, 'Setup', 1, 'Microsoft-Windows-Servicing', 0, 0, `Initiating changes for package ${kb}. Current state is Absent. Target state is Installed. Client id: UpdateAgentLCU.`],
      [54, 'System', 43, 'Microsoft-Windows-WindowsUpdateClient', 0, 'Windows Update Agent', `Installation Started: Windows has started installing the following update: ${update}`],
      [50, 'Setup', 4, 'Microsoft-Windows-Servicing', 0, 0, `A reboot is necessary before package ${kb} can be changed to the Installed state.`],
      [49.6, 'Application', 10001, 'Microsoft-Windows-RestartManager', 0, 0, `Ending session 0 started ${sysTime(at(55))}.`],
      [49, 'Application', 8224, 'VSS', 0, 0, 'The VSS service is shutting down due to idle timeout.'],
      [48, 'System', 1074, 'User32', 0, 0, `The process C:\\Windows\\system32\\svchost.exe (${name}) has initiated the restart of computer ${name} on behalf of user NT AUTHORITY\\SYSTEM for the following reason: Operating System: Service pack (Planned)\n Reason Code: 0x80020010\n Shutdown Type: restart\n Comment: `, 'NT AUTHORITY\\SYSTEM'],
      [47.9, 'System', 6006, 'EventLog', 0, 0, 'The Event log service was stopped.'],
      ...startup(46),
      [45, 'Setup', 2, 'Microsoft-Windows-Servicing', 0, 0, `Package ${kb} was successfully changed to the Installed state.`],
      [44.5, 'System', 19, 'Microsoft-Windows-WindowsUpdateClient', 0, 'Windows Update Agent', `Installation Successful: Windows successfully installed the following update: ${update}`],
      [44, 'Application', 16384, 'Microsoft-Windows-Security-SPP', 0, 0, `Successfully scheduled Software Protection service for re-start at ${at(-1440).replace(/\.\d{3}Z$/, 'Z')}. Reason: RulesEngine.`],
      [30, 'System', 1074, 'User32', 0, 0, `The process C:\\Windows\\system32\\winlogon.exe (${name}) has initiated the power off of computer ${name} on behalf of user ${name}\\Administrator for the following reason: No title for this reason could be found\n Reason Code: 0x500ff\n Shutdown Type: power off\n Comment: `, `${name}\\Administrator`],
      [29.9, 'System', 6006, 'EventLog', 0, 0, 'The Event log service was stopped.']
    ];
    for (const [m, log, id, source, level, task, message, user] of rows) {
      (s.events.logs[log] = s.events.logs[log] || []).push({ record: s.events.nextRecord++, id, level: level || 'Information', source, time: at(m), message,
        task: task || 'None', user: user || (log === 'Security' || !SYSTEM_USER.has(source) ? 'N/A' : 'SYSTEM'), computer: name });
    }
  }

  /* ---- per-log settings ---- */
  function settings(log) {
    const d = LOGS[log] || {}, p = (WS.store.machineDomain('events').props || {})[log] || {};
    return { maxKB: p.maxKB || d.maxKB || 20480, retention: p.retention || d.retention || 'overwrite',
      retainDays: p.retainDays != null ? p.retainDays : d.retainDays || 0, enabled: p.enabled != null ? p.enabled : d.enabled !== false };
  }
  function logProps(log) {
    const d = LOGS[log];
    if (!d) return null;
    const s = settings(log), ev = WS.store.machineDomain('events'), list = ev.logs[log] || [], p = (ev.props || {})[log] || {};
    const created = WS.sys.view().installDate;
    const modified = [list.length ? list[list.length - 1].time : null, p.cleared, created].filter(Boolean).sort().pop();
    const overwrite = s.retention === 'overwrite', older = s.retention === 'manual' && s.retainDays > 0;
    return { name: log, display: d.display, type: d.type, classic: !!d.classic, folder: d.folder || null,
      path: `%SystemRoot%\\System32\\Winevt\\Logs\\${log.replace(/\//g, '%4')}.evtx`, ...s, entries: list.length,
      sizeBytes: 4096 + 65536 * Math.max(1, Math.ceil(list.length / 60)), created, modified,
      overflowAction: overwrite ? 'OverwriteAsNeeded' : older ? 'OverwriteOlder' : 'DoNotOverwrite',
      minimumRetentionDays: overwrite ? 0 : older ? s.retainDays : -1,
      logMode: overwrite ? 'Circular' : s.retention === 'archive' ? 'AutoBackup' : 'Retain' };
  }
  function setLogProps(log, o = {}) {
    const d = LOGS[log];
    if (!d || !WS.evt.logNames().includes(log)) return { ok: false, code: 'NotFound', error: 'The specified channel could not be found.' };
    const ev = WS.store.machineDomain('events'), p = { ...((ev.props || {})[log] || {}) };
    if (o.maxKB != null) {
      const kb = Math.floor(Number(o.maxKB));
      if (!(kb >= 64 && kb <= 4194240)) return { ok: false, code: 'InvalidSize', error: 'The maximum log size must be between 64 KB and 4,194,240 KB.' };
      p.maxKB = kb;
    }
    if (o.retention != null) {
      if (!['overwrite', 'archive', 'manual'].includes(o.retention)) return { ok: false, code: 'InvalidArgument', error: `'${o.retention}' is not a valid retention policy.` };
      p.retention = o.retention;
      if (o.retention !== 'manual' && o.retainDays == null) p.retainDays = 0;
    }
    if (o.retainDays != null) p.retainDays = Math.max(0, Math.floor(Number(o.retainDays)) || 0);
    if (o.enabled != null && !!o.enabled !== settings(log).enabled) {
      if (d.classic) return { ok: false, code: 'NotSupported', error: 'Logging cannot be turned off for this log.' };
      p.enabled = !!o.enabled;
    }
    (ev.props = ev.props || {})[log] = p;
    WS.store.changed('events');
    return { ok: true, props: logProps(log) };
  }

  /* ---- writing ---- */
  /* Simulator .evtx format v2. Real EVTX is a binary container
   * (ElfFile\0 file header, 64 KB ElfChnk chunks, BinXML records);
   * WinLab's guest file system is text, so exports are labelled as
   * what they are instead of mimicking the native header. The JSON
   * payload carries format/version/nativeEvtx, the event count and
   * an FNV-1a checksum over the canonical events array; parseFile
   * rejects anything whose header, count, checksum or event shape
   * does not validate, so a truncated or hand-edited export reads
   * back as corrupted rather than as a partial log. */
  const EVTX_HEADER = 'WinLab-EVTX-Simulator/2';
  const EVTX_LEGACY_HEADER = 'ElfFile';
  const plain = ({ record, id, level, source, time, message, task, user, computer, data, processId }) =>
    ({ record, id, level, source, time, message, task, user, computer, data: data || null, processId: processId || null });
  const evtxChecksum = eventsJson => {
    let hash = 0x811c9dc5;
    for (let i = 0; i < eventsJson.length; i++) {
      hash ^= eventsJson.charCodeAt(i) & 0xff;
      hash = Math.imul(hash, 0x01000193) >>> 0;
      hash ^= eventsJson.charCodeAt(i) >> 8;
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash.toString(16).padStart(8, '0');
  };
  const validSavedEvent = e => !!e && typeof e === 'object'
    && Number.isFinite(e.record) && Number.isFinite(e.id)
    && typeof e.source === 'string' && typeof e.message === 'string'
    && typeof e.time === 'string' && !Number.isNaN(Date.parse(e.time));
  function serialize(log, entries) {
    const events = entries.map(plain);
    const eventsJson = JSON.stringify(events);
    return EVTX_HEADER + '\r\n' + JSON.stringify({
      format: 'winlab-evtx-simulator', version: 2, nativeEvtx: false,
      log, computer: WS.sys.fqdn(), saved: WS.sys.instant().toISOString(),
      count: events.length, checksum: evtxChecksum(eventsJson), events
    }) + '\r\n';
  }
  function parseFile(text) {
    const s = String(text || '');
    const legacy = s.startsWith(EVTX_LEGACY_HEADER) && !s.startsWith(EVTX_HEADER);
    if (!legacy && !s.startsWith(EVTX_HEADER)) return null;
    let o;
    try { o = JSON.parse(s.slice(legacy ? EVTX_LEGACY_HEADER.length : EVTX_HEADER.length)); }
    catch (e) { return null; }
    if (!o || !Array.isArray(o.events) || typeof o.log !== 'string' || !o.log) return null;
    if (!o.events.every(validSavedEvent)) return null;
    if (legacy) return { ...o, format: 'winlab-evtx-simulator-legacy', version: 1, nativeEvtx: false, count: o.events.length };
    if (o.format !== 'winlab-evtx-simulator' || o.version !== 2 || o.nativeEvtx !== false) return null;
    if (o.count !== o.events.length) return null;
    if (o.checksum !== evtxChecksum(JSON.stringify(o.events))) return null;
    return o;
  }
  /** "Archive the log when full": the full log goes to Archive-<log>-<time>.evtx and logging starts over. */
  function archive(log, entries) {
    try {
      const dir = 'C:\\Windows\\System32\\winevt\\Logs', t = WS.sys.instant().toISOString().replace(/[T:.]/g, '-').replace(/Z$/, '');
      WS.fs.ensureDir(dir);
      WS.fs.writeFile(`${dir}\\Archive-${log.replace(/\//g, '%4')}-${t}.evtx`, serialize(log, entries));
    } catch (e) { /* the archive is best effort */ }
  }

  function write(log, e) {
    const ev = WS.store.machineDomain('events');
    const s = settings(log);
    if (!s.enabled) return null;
    const list = ev.logs[log] = ev.logs[log] || [];
    if (list.length >= CAP && s.retention !== 'overwrite') {
      if (s.retention === 'manual') return null;
      archive(log, list.splice(0));
    }
    const entry = {
      record: ev.nextRecord++,
      id: e.id,
      level: e.level || (log === 'Security' ? 'Audit Success' : 'Information'),
      source: e.source,
      time: e.time || WS.sys.instant().toISOString(),
      message: e.message || '',
      task: e.task || 'None',
      user: e.user || (log === 'Security' || !SYSTEM_USER.has(e.source) ? 'N/A' : 'SYSTEM'),
      computer: WS.sys.fqdn(),
      data: e.data || null,
      processId: e.processId || null
    };
    list.push(entry);
    if (list.length > CAP) list.splice(0, list.length - CAP);
    WS.store.changed('events');
    return entry;
  }

  /** The signed-in account's domain: the NetBIOS domain on a DC, the computer name for a local account. */
  const accountDomain = () => (WS.sys.isDC() ? WS.sys.netbiosDomain() : WS.sys.name);
  /** Security audit helper: who did it (Subject) plus the event's own fields. */
  function formatLogonId(id) {
    if (!id || !Number.isSafeInteger(id.lowPart) || !Number.isSafeInteger(id.highPart)) return '-';
    return '0x' + ((BigInt(id.highPart >>> 0) << 32n)
      | BigInt(id.lowPart >>> 0)).toString(16);
  }
  function subjectBlock(subject) {
    if (subject) return `Subject:\n\tSecurity ID:\t\t${subject.sid || 'S-1-0-0'}\n\tAccount Name:\t\t${subject.name || '-'}\n\tAccount Domain:\t\t${subject.domain || '-'}\n\tLogon ID:\t\t${subject.logonId || '0x0'}`;
    const dom = accountDomain();
    const user = (WS.session && WS.session.user) || 'SYSTEM';
    const sid = WS.session && WS.session.principalSid || 'S-1-5-18';
    const logonId = formatLogonId(WS.session && WS.session.authenticationId);
    return `Subject:\n\tSecurity ID:\t\t${sid}\n\tAccount Name:\t\t${user}\n\tAccount Domain:\t\t${dom}\n\tLogon ID:\t\t${logonId}`;
  }
  /* Advanced audit policy subcategories (auditpol / Advanced Audit
   * Policy Configuration), keyed by subcategory GUID as on Windows so
   * display language never matters. Mode bits: 1 success, 2 failure.
   * An explicitly configured subcategory wins over the legacy category
   * setting (AuditObjectAccess etc.); unset subcategories fall back to
   * the legacy category, then to No Auditing. */
  const AUDIT_SUBCATEGORIES = [
    { guid: '0CCE921D-69AE-11D9-BED3-505054503030', name: 'File System', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE921E-69AE-11D9-BED3-505054503030', name: 'Registry', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE921F-69AE-11D9-BED3-505054503030', name: 'Kernel Object', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE9220-69AE-11D9-BED3-505054503030', name: 'SAM', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE9224-69AE-11D9-BED3-505054503030', name: 'File Share', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE9225-69AE-11D9-BED3-505054503030', name: 'Detailed File Share', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE9226-69AE-11D9-BED3-505054503030', name: 'Handle Manipulation', category: 'Object Access', legacy: 'AuditObjectAccess' },
    { guid: '0CCE9215-69AE-11D9-BED3-505054503030', name: 'Logon', category: 'Logon/Logoff', legacy: 'AuditLogonEvents' },
    { guid: '0CCE9216-69AE-11D9-BED3-505054503030', name: 'Logoff', category: 'Logon/Logoff', legacy: 'AuditLogonEvents' },
    { guid: '0CCE921B-69AE-11D9-BED3-505054503030', name: 'Special Logon', category: 'Logon/Logoff', legacy: 'AuditLogonEvents' },
    { guid: '0CCE921C-69AE-11D9-BED3-505054503030', name: 'Other Logon/Logoff Events', category: 'Logon/Logoff', legacy: 'AuditLogonEvents' },
    { guid: '0CCE923F-69AE-11D9-BED3-505054503030', name: 'Credential Validation', category: 'Account Logon', legacy: 'AuditAccountLogon' },
    { guid: '0CCE922B-69AE-11D9-BED3-505054503030', name: 'Process Creation', category: 'Detailed Tracking', legacy: 'AuditProcessTracking' },
    { guid: '0CCE922C-69AE-11D9-BED3-505054503030', name: 'Process Termination', category: 'Detailed Tracking', legacy: 'AuditProcessTracking' },
    { guid: '0CCE922F-69AE-11D9-BED3-505054503030', name: 'Audit Policy Change', category: 'Policy Change', legacy: 'AuditPolicyChange' },
    { guid: '0CCE9230-69AE-11D9-BED3-505054503030', name: 'Authentication Policy Change', category: 'Policy Change', legacy: 'AuditPolicyChange' }
  ];
  const subcategoryOf = key => {
    const k = String(key || '').replace(/[{}]/g, '').toLowerCase();
    return AUDIT_SUBCATEGORIES.find(s => s.guid.toLowerCase() === k
      || s.name.toLowerCase() === String(key || '').trim().toLowerCase()) || null;
  };
  function auditSubcategoryMode(key) {
    const sub = subcategoryOf(key);
    if (!sub) return null;
    const ev = WS.store.machineDomain('events');
    const configured = ev.auditSubcategories || {};
    if (Object.prototype.hasOwnProperty.call(configured, sub.guid))
      return Number(configured[sub.guid]) & 3;
    const legacy = (ev.auditPolicy || {})[sub.legacy];
    return legacy == null ? 0 : Number(legacy) & 3;
  }
  function setAuditSubcategory(key, mode) {
    const sub = subcategoryOf(key);
    if (!sub) return null;
    const ev = WS.store.machineDomain('events');
    ev.auditSubcategories = { ...(ev.auditSubcategories || {}), [sub.guid]: Number(mode) & 3 };
    WS.store.changed('events');
    return sub;
  }
  /** True when the subcategory itself is configured (secpol "Configure
   *  the following audit events" checked), as opposed to inheriting
   *  the legacy category setting. */
  function auditSubcategoryConfigured(key) {
    const sub = subcategoryOf(key);
    if (!sub) return false;
    const configured = WS.store.machineDomain('events').auditSubcategories || {};
    return Object.prototype.hasOwnProperty.call(configured, sub.guid);
  }
  /** Apply one subcategory change the way auditpol /set and the secpol
   *  Advanced Audit Policy GUI both do: write the same GUID-keyed
   *  machine policy (mode 0-3, or null to unconfigure and fall back
   *  to the legacy category) and emit 4719 when the effective mode
   *  changes. 4719 is not gated by the Audit Policy Change
   *  subcategory switch. Returns { sub, before, after, configured,
   *  record4719 } or null for an unknown subcategory. Callers own the
   *  privilege gate (elevated Administrators, as auditpol requires). */
  function applyAuditSubcategory(identity, key, mode) {
    const sub = subcategoryOf(key);
    if (!sub) return null;
    const before = auditSubcategoryMode(sub.guid);
    const ev = WS.store.machineDomain('events');
    const configured = { ...(ev.auditSubcategories || {}) };
    if (mode == null) delete configured[sub.guid];
    else configured[sub.guid] = Number(mode) & 3;
    ev.auditSubcategories = configured;
    WS.store.changed('events');
    const after = auditSubcategoryMode(sub.guid);
    let record4719 = null;
    if (before !== after) {
      const changes = [];
      if ((before & 1) !== (after & 1)) changes.push((after & 1) ? 'Success added' : 'Success removed');
      if ((before & 2) !== (after & 2)) changes.push((after & 2) ? 'Failure added' : 'Failure removed');
      const id = identity || WS.session || {};
      const data = {
        SubjectUserSid: id.principalSid || '-', SubjectUserName: id.principalName || id.user || '-',
        SubjectDomainName: WS.sys.name, SubjectLogonId: '-',
        CategoryId: '{' + sub.guid + '}', SubcategoryId: '{' + sub.guid + '}',
        SubcategoryGuid: '{' + sub.guid + '}', SubcategoryName: sub.name,
        AuditPolicyChanges: changes.join(', ') || 'No change'
      };
      const entry = write('Security', { id: 4719,
        source: 'Microsoft-Windows-Security-Auditing', task: 'Audit Policy Change',
        level: 'Audit Success',
        message: 'The system audit policy was changed.\n\nSubject:\n'
          + `\tSecurity ID:\t\t${data.SubjectUserSid}\n\tAccount Name:\t\t${data.SubjectUserName}\n`
          + `\tAccount Domain:\t\t${data.SubjectDomainName}\n\nAudit Policy Change:\n`
          + `\tCategory:\t\t${sub.category}\n\tSubcategory:\t\t${sub.name}\n`
          + `\tSubcategory GUID:\t\t{${sub.guid}}\n\tChanges:\t\t${data.AuditPolicyChanges}`,
        data });
      record4719 = entry ? entry.record : null;
    }
    return { sub, before, after, configured: mode != null, record4719 };
  }
  const AUDIT_ACCOUNT_MANAGEMENT_IDS = new Set([
    4720, 4722, 4724, 4725, 4726, 4727, 4728, 4729, 4730, 4731,
    4732, 4733, 4734, 4740, 4741, 4743, 4754, 4756, 4757, 4758
  ]);
  function audit(id, task, text, fields, outcome, data, opts) {
    const configured = WS.store.machineDomain('events').auditPolicy || {};
    const eventId = Number(id);
    // Lab 33/34 subcategory gating. Logon-family events (4672 Special
    // Logon, 4648 Logon, 4776 Credential Validation, 4778/4779 Other
    // Logon/Logoff Events) follow the 4624 rule: an explicitly
    // configured subcategory gates, unconfigured keeps legacy
    // behaviour. Process Creation/Termination (4688/4689) are off by
    // default on Windows, so they always gate on the effective mode.
    const SUB_GATE = {
      4672: ['Special Logon', 1], 4648: ['Logon', 1],
      4776: ['Credential Validation', outcome === 'failure' ? 2 : 1],
      4778: ['Other Logon/Logoff Events', 1], 4779: ['Other Logon/Logoff Events', 1],
      4688: ['Process Creation', 1, true], 4689: ['Process Termination', 1, true]
    };
    if (SUB_GATE[eventId]) {
      const [name, bit, always] = SUB_GATE[eventId];
      const sub = subcategoryOf(name);
      const ev = WS.store.machineDomain('events');
      if (sub && (always || Object.prototype.hasOwnProperty.call(ev.auditSubcategories || {}, sub.guid))) {
        if ((auditSubcategoryMode(name) & bit) === 0) return null;
      }
    }
    // Object-access events are governed by the File System advanced
    // audit subcategory (explicit setting wins over the legacy
    // category): success events need the success bit, failure events
    // the failure bit. 4663 is never a failure event.
    if (eventId === 4624 || eventId === 4625 || eventId === 4634 || eventId === 4647) {
      const ev = WS.store.machineDomain('events');
      const sub = subcategoryOf(eventId === 4634 || eventId === 4647 ? 'Logoff' : 'Logon');
      if (sub && Object.prototype.hasOwnProperty.call(ev.auditSubcategories || {}, sub.guid)) {
        const mode = auditSubcategoryMode(sub.name);
        const bit = eventId === 4625 ? 2 : 1;
        if ((mode & bit) === 0) return null;
      }
    }
    if (eventId === 4656 || eventId === 4663 || eventId === 4670) {
      const mode = auditSubcategoryMode('File System');
      const bit = outcome === 'failure' ? 2 : 1;
      if ((mode & bit) === 0) return null;
    }
    if (eventId === 5140 || eventId === 5145) {
      const mode = auditSubcategoryMode(eventId === 5140 ? 'File Share' : 'Detailed File Share');
      const bit = outcome === 'failure' ? 2 : 1;
      if ((mode & bit) === 0) return null;
    }
    const category = AUDIT_ACCOUNT_MANAGEMENT_IDS.has(eventId) ? 'AuditAccountManage'
      : eventId === 4719 ? 'AuditPolicyChange'
        : eventId === 4624 || eventId === 4625 || eventId === 4634 || eventId === 4647 ? 'AuditLogonEvents'
          : eventId === 4800 || eventId === 4801 ? 'AuditOtherLogonLogoffEvents'
            : eventId === 4608 || eventId === 4609 ? 'AuditSystemEvents'
            : eventId === 4673 || eventId === 4674 ? 'AuditPrivilegeUse'
              : eventId === 4662 ? 'AuditDSAccess' : null;
    if (category && Object.prototype.hasOwnProperty.call(configured, category)) {
      const mode = Number(configured[category]) & 3;
      const auditOutcome = outcome || (eventId === 4625 ? 'failure' : 'success');
      const requiredBit = auditOutcome === 'failure' ? 2 : 1;
      if ((mode & requiredBit) === 0) return null;
    }
    // Desktop sign-in (js/shell) reports a failed logon with
    // SubStatus 0x0 and the authentication failure code (or a
    // generic sentence) in FailureReason. Materialise the real
    // 4625 Status/SubStatus/FailureReason here, in the model layer
    // that owns the event, using the same table as the other
    // producers (WS.sec.logonFailureStatus). Producers that already
    // set a specific SubStatus, and the logon-type-denied form
    // (Status 0xC000015B, SubStatus 0x0), pass through untouched.
    // A generic failure against a domain target is left at 0x0:
    // this machine cannot know whether the domain account exists,
    // and inventing 0xC0000064/0xC000006A would be fabrication.
    if (eventId === 4625 && data
      && (!data.SubStatus || /^0x0+$/i.test(String(data.SubStatus)))
      && !/^0xc000015b$/i.test(String(data.Status || ''))
      && WS.sec && WS.sec.logonFailureStatus) {
      const reason = String(data.FailureReason || '');
      const localTarget = String(data.TargetDomainName || '')
        .toLowerCase() === String(WS.sys.name || '').toLowerCase();
      let code = null;
      if (/^[A-Z][A-Z0-9_]+$/.test(reason)) code = reason;
      else if (localTarget && (reason === 'Unknown account or invalid credentials.'
        || reason === 'Unknown user name or bad password.'
        || reason === 'The credentials do not match the locked logon session.'))
        code = 'INVALID_CREDENTIALS';
      if (code) {
        const failure = WS.sec.logonFailureStatus(code, data.TargetUserName);
        data = { ...data, Status: failure.status,
          SubStatus: failure.subStatus, FailureReason: failure.failureReason };
        const failureRows = [['Failure Reason', failure.failureReason],
          ['Status', failure.status], ['Sub Status', failure.subStatus]];
        let replaced = false;
        fields = (fields || []).map(([title, rows]) => {
          if (title !== 'Failure Information') return [title, rows];
          replaced = true;
          return [title, failureRows];
        });
        if (!replaced) fields = [...fields, ['Failure Information', failureRows]];
      }
    }
    const body = [text, '', subjectBlock(opts && opts.subject)];
    for (const [title, rows] of fields || []) {
      body.push('', title + ':');
      for (const [k, v] of rows) body.push(`\t${k}:\t\t${v == null || v === '' ? '-' : v}`);
    }
    return write('Security', {
      id, source: 'Microsoft-Windows-Security-Auditing', task,
      level: (outcome || (eventId === 4625 ? 'failure' : 'success')) === 'failure' ? 'Audit Failure' : 'Audit Success',
      message: body.join('\n'), data: data || null,
      processId: (opts && opts.processId) || null
    });
  }

  // System lifecycle audit records are emitted by the simulated OS lifecycle,
  // then filtered through the currently effective AuditSystemEvents policy.
  if (WS.sys && WS.sys.on) {
    WS.sys.on('boot', () => audit(4608, 'System', 'Windows is starting up.'));
    WS.sys.on('shutdown', detail => audit(4609, 'System', 'The Windows shutdown process has started.', [
      ['Shutdown', [['Restart', detail && detail.restart ? 'Yes' : 'No']]]
    ]));
  }

  /* ---- filtering (Event Viewer's Filter Current Log / custom views) ---- */
  const WINDOW = { '1h': 36e5, '12h': 432e5, '24h': 864e5, '7d': 6048e5, '30d': 2592e6 };
  const items = v => (Array.isArray(v) ? v : String(v == null ? '' : v).split(/[,;]/)).map(x => String(x).trim()).filter(x => x && !/^<All .*>$/i.test(x));
  const keyword = e => (e.level === 'Audit Success' || e.level === 'Audit Failure' ? e.level : 'Classic');
  const levelValue = e => (LEVEL_NUM[e.level] != null ? LEVEL_NUM[e.level] : 4);
  function parseIds(text) {
    const s = String(text == null ? '' : text).trim();
    const out = { include: [], exclude: [] };
    if (!s || /^<All Event IDs>$/i.test(s)) return out;
    for (const part of s.split(',').map(x => x.trim())) {
      if (!part) continue;
      const m = part.match(/^(-)?\s*(\d+)\s*(?:-\s*(\d+))?$/);
      if (!m) return null;
      const a = +m[2], b = m[3] != null ? +m[3] : a;
      if (a > 65535 || b > 65535 || b < a) return null;
      (m[1] ? out.exclude : out.include).push([a, b]);
    }
    return out;
  }
  const same = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
  function match(e, f = {}, now = WS.sys.instant().getTime()) {
    if (WINDOW[f.time] && now - new Date(e.time).getTime() > WINDOW[f.time]) return false;
    const levels = items(f.levels);
    if (levels.length) {
      const want = new Set(levels.map(l => LEVEL_NUM[l]));
      if (want.has(4)) want.add(0);
      if (!want.has(levelValue(e))) return false;
    }
    const ids = parseIds(f.ids);
    if (!ids) return false;
    const inside = ([a, b]) => e.id >= a && e.id <= b;
    if (ids.include.length && !ids.include.some(inside)) return false;
    if (ids.exclude.some(inside)) return false;
    const any = (list, v) => !list.length || list.some(x => same(x, v));
    if (!any(items(f.sources), e.source) || !any(items(f.tasks), e.task) || !any(items(f.keywords), keyword(e))) return false;
    const users = items(f.users);
    if (users.length && !users.some(u => same(u, e.user) || same(u, String(e.user).split('\\').pop()))) return false;
    const comps = items(f.computers);
    if (comps.length && !comps.some(c => same(c, e.computer) || same(c, String(e.computer).split('.')[0]))) return false;
    return true;
  }
  function query(f = {}) {
    const byTime = (a, b) => b.time.localeCompare(a.time) || b.record - a.record;
    if (f.any && f.any.length) {
      const seen = new Map();
      for (const part of f.any) for (const e of query({ ...f, any: null, ...part })) seen.set(e.record, e);
      return [...seen.values()].sort(byTime);
    }
    let logs = items(f.logs).filter(l => LOGS[l] || WS.store.machineDomain('events').logs[l]);
    if (!logs.length && items(f.sources).length) logs = WS.evt.logNames();
    const now = WS.sys.instant().getTime(), out = [];
    for (const log of logs) for (const e of WS.evt.list(log)) if (match(e, f, now)) out.push({ ...e, log });
    return out.sort(byTime);
  }


  /* ---- display localization of event message bodies ----
   * Stored messages stay canonical English (checkers, Get-WinEvent and
   * the .evtx export read them); like real Windows, the message is a
   * provider template rendered in the display language. Event Viewer
   * calls localizeMessage() for its General pane / Copy Details, so
   * Chinese mode shows Chinese field names and body text while account
   * names, SIDs, IPs, paths and other data pass through verbatim, and
   * English mode returns the stored text untouched. Unknown lines
   * (user-written Write-EventLog messages, error text) are left as-is. */
  const MSG_TITLES = {
    'Subject': '主题', 'Logon Information': '登录信息', 'New Logon': '新登录',
    'Account For Which Logon Failed': '登录失败的帐户',
    'Process Information': '进程信息', 'Network Information': '网络信息',
    'Detailed Authentication Information': '详细身份验证信息',
    'Failure Information': '失败信息', 'Account': '帐户',
    'Target Account': '目标帐户', 'Member': '成员', 'Group': '组',
    'Object': '对象', 'Access Request Information': '访问请求信息',
    'Permissions Change': '权限更改', 'Audit Policy': '审核策略',
    'Privilege': '特权', 'Operation': '操作', 'Target Process': '目标进程',
    'Shutdown': '关机', 'Privileges': '特权',
    'Account Whose Credentials Were Used': '其凭据被使用的帐户',
    'Target Server': '目标服务器', 'New Process': '新进程',
    'Process': '进程', 'Session': '会话',
    'Client Information': '客户端信息',
    'Credential Validation': '凭据验证'
  };
  const MSG_FIELDS = {
    'Security ID': '安全 ID', 'Account Name': '帐户名',
    'Account Domain': '帐户域', 'Logon ID': '登录 ID',
    'Logon Type': '登录类型', 'Account Authority': '帐户颁发机构',
    'Linked Logon ID': '链接的登录 ID',
    'Network Account Name': '网络帐户名',
    'Network Account Domain': '网络帐户域',
    'Restricted Admin Mode': '受限管理员模式',
    'Virtual Account': '虚拟帐户', 'Elevated Token': '提升的令牌',
    'Process ID': '进程 ID', 'Process Name': '进程名',
    'Workstation Name': '工作站名',
    'Source Network Address': '源网络地址', 'Source Port': '源端口',
    'Logon Process': '登录进程', 'Authentication Package': '身份验证包',
    'Transited Services': '传递的服务',
    'Package Name (NTLM only)': '包名（仅 NTLM）', 'Key Length': '密钥长度',
    'Failure Reason': '失败原因', 'Status': '状态', 'Sub Status': '子状态',
    'Group Name': '组名', 'Group Domain': '组域',
    'Object Server': '对象服务器', 'Object Type': '对象类型',
    'Object Name': '对象名', 'Object ID': '对象 ID', 'Handle ID': '句柄 ID',
    'Accesses': '访问', 'Access Mask': '访问掩码', 'Properties': '属性',
    'Original Security Descriptor': '原始安全描述符',
    'New Security Descriptor': '新安全描述符',
    'Privilege Name': '特权名', 'Operation': '操作', 'PID': 'PID',
    'Image': '映像', 'Restart': '重新启动',
    'Privilege List': '特权列表', 'Target Server Name': '目标服务器名',
    'Additional Information': '附加信息', 'New Process ID': '新进程 ID',
    'New Process Name': '新进程名', 'Token Elevation Type': '令牌提升类型',
    'Creator Process ID': '创建者进程 ID',
    'Creator Process Name': '创建者进程名',
    'Process Command Line': '进程命令行',
    'Mandatory Label': '强制标签', 'Session Name': '会话名',
    'Client Name': '客户端名', 'Client Address': '客户端地址',
    'Package Name': '包名', 'Workstation': '工作站',
    'Exit Status': '退出状态'
  };
  const MSG_LINES = {
    'Windows is starting up.': 'Windows 正在启动。',
    'This event is logged when LSASS.EXE starts and the auditing subsystem is initialized.':
      'LSASS.EXE 启动且审核子系统初始化时记录此事件。',
    'The Windows shutdown process has started.': 'Windows 关机过程已开始。',
    'An account was successfully logged on.': '帐户已成功登录。',
    'An account failed to log on.': '帐户登录失败。',
    'An account was logged off.': '帐户已注销。',
    'User initiated logoff.': '用户启动了注销。',
    'Special privileges assigned to new logon.': '已向新登录分配特殊特权。',
    'A logon was attempted using explicit credentials.': '已尝试使用显式凭据登录。',
    'The computer attempted to validate the credentials for an account.': '计算机已尝试验证帐户的凭据。',
    'A session was reconnected to a Window Station.': '会话已重新连接到窗口站。',
    'A session was disconnected from a Window Station.': '会话已从窗口站断开连接。',
    'A new process has been created.': '已创建新进程。',
    'A process has exited.': '进程已退出。',
    'The workstation was locked.': '工作站已锁定。',
    'The workstation was unlocked.': '工作站已解锁。',
    'A handle to an object was requested.': '已请求对象的句柄。',
    'An attempt was made to access an object.': '已尝试访问对象。',
    'Permissions on an object were changed.': '对象上的权限已更改。',
    'An operation was performed on an object.': '已对对象执行操作。',
    'The system audit policy was changed.': '系统审核策略已更改。',
    'A user account was created.': '已创建用户帐户。',
    'A user account was enabled.': '已启用用户帐户。',
    'A user account was disabled.': '已禁用用户帐户。',
    'A user account was deleted.': '已删除用户帐户。',
    "An attempt was made to reset an account's password.": '已尝试重置帐户的密码。',
    "An attempt was made to change an account's password.": '已尝试更改帐户的密码。',
    'A security-enabled local group was created.': '已创建启用了安全的本地组。',
    'A member was added to a security-enabled local group.':
      '已将成员添加到启用了安全的本地组。',
    'A member was removed from a security-enabled local group.':
      '已从启用了安全的本地组中删除成员。',
    'An attempt was made to perform a privileged system service operation.':
      '已尝试执行特权系统服务操作。',
    'An operation was attempted on a privileged object.': '已尝试对特权对象执行操作。',
    'The audit log was cleared.': '审核日志已清除。',
    'The Event log service was started.': '事件日志服务已启动。',
    'The Event log service was stopped.': '事件日志服务已停止。',
    'The Software Protection service has started.': '软件保护服务已启动。',
    'The User Profile Service has started successfully.': '用户配置文件服务已成功启动。',
    'Offline downlevel migration succeeded.': '脱机低版本迁移成功。',
    'The VSS service is shutting down due to idle timeout.': 'VSS 服务因空闲超时正在关闭。',
    'Security policy in the Group policy objects has been applied successfully.':
      '组策略对象中的安全策略已成功应用。',
    'The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly.':
      '系统未完全关机就重新启动。如果系统停止响应、崩溃或意外断电，可能会导致此错误。'
  };
  const MSG_REASONS = {
    'Unknown user name or bad password.': '用户名未知或密码错误。',
    'Unknown account or invalid credentials.': '帐户未知或凭据无效。',
    'Account disabled.': '帐户已禁用。',
    'The requested logon type is not granted.': '请求的登录类型未获授予。',
    'No title for this reason could be found': '找不到此原因的标题',
    'Other (Planned)': '其他（计划内）', 'Other (Unplanned)': '其他（计划外）',
    'Hardware: Maintenance (Planned)': '硬件：维护（计划内）',
    'Hardware: Maintenance (Unplanned)': '硬件：维护（计划外）',
    'Hardware: Installation (Planned)': '硬件：安装（计划内）',
    'Hardware: Installation (Unplanned)': '硬件：安装（计划外）',
    'Operating System: Upgrade (Planned)': '操作系统：升级（计划内）',
    'Operating System: Reconfiguration (Planned)': '操作系统：重新配置（计划内）',
    'Operating System: Reconfiguration (Unplanned)': '操作系统：重新配置（计划外）',
    'Operating System: Service pack (Planned)': '操作系统：Service Pack（计划内）',
    'Operating System: Hot fix (Planned)': '操作系统：修补程序（计划内）',
    'Operating System: Hot fix (Unplanned)': '操作系统：修补程序（计划外）',
    'Operating System: Security fix (Planned)': '操作系统：安全修补程序（计划内）',
    'Operating System: Security fix (Unplanned)': '操作系统：安全修补程序（计划外）',
    'Application: Maintenance (Planned)': '应用程序：维护（计划内）',
    'Application: Maintenance (Unplanned)': '应用程序：维护（计划外）',
    'Application: Installation (Planned)': '应用程序：安装（计划内）',
    'Application: Unresponsive': '应用程序：无响应',
    'Application: Unstable': '应用程序：不稳定',
    'Security issue': '安全问题',
    'Loss of network connectivity (Unplanned)': '网络连接丢失（计划外）'
  };
  const LOGON_TYPE_ZH = {
    Interactive: '交互', Network: '网络', Batch: '批处理', Service: '服务',
    Proxy: '代理', Unlock: '解锁', NetworkCleartext: '网络明文',
    NewCredentials: '新凭据', RemoteInteractive: '远程交互',
    CachedInteractive: '缓存交互', CachedRemoteInteractive: '缓存远程交互',
    CachedUnlock: '缓存解锁', Unknown: '未知'
  };
  // Whole-message templates with data captures (kept verbatim).
  const MSG_PATTERNS = [
    [/^The operating system started at system time (.+)\.$/,
      m => `操作系统已在系统时间 ${m[1]} 启动。`],
    [/^The previous system shutdown at (.+) on (.+) was unexpected\.$/,
      m => `上一次系统关机（${m[2]} ${m[1]}）是意外的。`],
    [/^The (.+) log file was cleared\.$/,
      m => `${({ System: '系统', Application: '应用程序', Security: '安全', Setup: '安装' })[m[1]] || m[1]}日志文件已清除。`],
    [/^The process (.+) \((.+)\) has initiated the (restart|power off) of computer (.+) on behalf of user (.+) for the following reason: (.+)$/,
      m => `进程 ${m[1]}（${m[2]}）已代表用户 ${m[5]} 启动计算机 ${m[4]} 的${m[3] === 'restart' ? '重新启动' : '关机'}，原因如下：${MSG_REASONS[m[6]] || m[6]}`],
    [/^ Reason Code: (.+)$/, m => ` 原因代码：${m[1]}`],
    [/^ Shutdown Type: (restart|power off)$/,
      m => ` 关机类型：${m[1] === 'restart' ? '重新启动' : '关机'}`],
    [/^ Comment: (.*)$/, m => ` 注释：${m[1]}`],
    [/^The reason supplied by user (.+) for the last unexpected shutdown of this computer is: (.+)$/,
      m => `用户 ${m[1]} 为此计算机上一次意外关机提供的原因是：${MSG_REASONS[m[2]] || m[2]}`],
    [/^ Problem ID: (.*)$/, m => ` 问题 ID：${m[1]}`],
    [/^ Bugcheck String: (.*)$/, m => ` Bugcheck 字符串：${m[1]}`],
    [/^Successfully scheduled Software Protection service for re-start at (.+)\. Reason: (.+)\.$/,
      m => `已成功计划软件保护服务于 ${m[1]} 重新启动。原因：${m[2]}。`],
    [/^Initiating changes for package (.+)\. Current state is Absent\. Target state is Installed\. Client id: (.+)\.$/,
      m => `正在为包 ${m[1]} 启动更改。当前状态为 Absent。目标状态为 Installed。客户端 ID：${m[2]}。`],
    [/^A reboot is necessary before package (.+) can be changed to the Installed state\.$/,
      m => `在将包 ${m[1]} 更改为 Installed 状态之前，需要重新启动。`],
    [/^Package (.+) was successfully changed to the Installed state\.$/,
      m => `包 ${m[1]} 已成功更改为 Installed 状态。`],
    [/^Installation Started: Windows has started installing the following update: (.+)$/,
      m => `安装已开始：Windows 已开始安装以下更新：${m[1]}`],
    [/^Installation Successful: Windows successfully installed the following update: (.+)$/,
      m => `安装成功：Windows 已成功安装以下更新：${m[1]}`],
    [/^Installation Failure: Windows failed to install the following update with error (.+): (.+)\.$/,
      m => `安装失败：Windows 安装以下更新失败，错误 ${m[1]}：${m[2] === 'Windows Update scan' ? 'Windows 更新扫描' : m[2]}。`],
    [/^Starting session (\d+) - (.+)\.$/, m => `正在启动会话 ${m[1]} - ${m[2]}。`],
    [/^Ending session (\d+) started (.+)\.$/, m => `正在结束于 ${m[2]} 启动的会话 ${m[1]}。`],
    [/^The time provider NtpClient is currently receiving valid time data from (.+)\.$/,
      m => `时间提供程序 NtpClient 当前正在从 ${m[1]} 接收有效的时间数据。`],
    [/^The time service is now synchronizing the system time with the time source (.+) with reference id (\d+)\. Current local stratum number is (\d+)\.$/,
      m => `时间服务现在正在将系统时间与时间源 ${m[1]} 同步，引用 ID 为 ${m[2]}。当前本地层级号为 ${m[3]}。`],
    [/^The computer has rebooted from a bugcheck\.  The bugcheck was: (.+)\. A dump was saved in: (.+)\. Report Id: (.+)\.$/,
      m => `计算机已从 bugcheck 重新启动。bugcheck 为：${m[1]}。转储已保存在：${m[2]}。报告 ID：${m[3]}。`],
    [/^Product: (.+) -- Removal completed successfully\.$/,
      m => `产品：${m[1]} -- 删除已成功完成。`],
    [/^The DHCP\/BINL service on the local machine, belonging to the Windows Administrative domain (.+), has determined that it is authorized to start\. It is servicing clients now\.$/,
      m => `本地计算机上的 DHCP/BINL 服务（属于 Windows 管理域 ${m[1]}）已确定其有权启动。它现在正在为客户端提供服务。`],
    [/^The DHCP\/BINL service on the local machine, belonging to the Windows Administrative domain (.+), has determined that it is not authorized to service clients on this network\. This machine is part of a directory service enterprise and is not authorized in the same domain\.$/,
      m => `本地计算机上的 DHCP/BINL 服务（属于 Windows 管理域 ${m[1]}）已确定其无权在此网络上为客户端提供服务。此计算机是目录服务企业的一部分，但在同一域中未获授权。`],
    [/^Task Scheduler successfully completed "(.+)" task, instance "(.+)", action "(.+)" with return code (.+)\.$/,
      m => `任务计划程序已成功完成“${m[1]}”任务，实例“${m[2]}”，操作“${m[3]}”，返回代码 ${m[4]}。`],
    [/^Task Scheduler successfully finished "(.+)" instance of the "(.+)" task for user "(.+)"\.$/,
      m => `任务计划程序已成功为用户“${m[3]}”完成“${m[2]}”任务的“${m[1]}”实例。`],
    [/^Task Scheduler started "(.+)" instance of the "(.+)" task for user "(.+)"\.$/,
      m => `任务计划程序已为用户“${m[3]}”启动“${m[2]}”任务的“${m[1]}”实例。`],
    [/^Task Scheduler failed to start "(.+)" task for user "(.+)"\. Additional Data: Error Value: (\d+)\.$/,
      m => `任务计划程序无法为用户“${m[2]}”启动“${m[1]}”任务。其他数据：错误值：${m[3]}。`],
    [/^Task Scheduler failed to launch action "(.+)" in instance "(.+)" of task "(.+)"\. Additional Data: Error Value: (\d+)\.$/,
      m => `任务计划程序无法在任务“${m[3]}”的实例“${m[2]}”中启动操作“${m[1]}”。其他数据：错误值：${m[4]}。`],
    [/^Task Scheduler launched action "(.+)" in instance "(.+)" of task "(.+)"\.$/,
      m => `任务计划程序已在任务“${m[3]}”的实例“${m[2]}”中启动操作“${m[1]}”。`],
    [/^Task Scheduler terminated "(.+)" instance of the "(.+)" task\.$/,
      m => `任务计划程序已终止“${m[2]}”任务的“${m[1]}”实例。`],
    [/^Task Scheduler registered the "(.+)" task for user "(.+)"\.$/,
      m => `任务计划程序已为用户“${m[2]}”注册“${m[1]}”任务。`],
    [/^Task Scheduler launched "(.+)" task instance due to a time trigger\.$/,
      m => `任务计划程序因时间触发器启动了“${m[1]}”任务实例。`],
    [/^The (.+) service entered the (running|stopped|paused) state\.$/,
      m => `${m[1]} 服务已进入${({ running: '正在运行', stopped: '已停止', paused: '已暂停' })[m[2]]}状态。`],
    [/^The start type of the (.+) service was changed from (.+) to (.+)\.$/,
      m => `${m[1]} 服务的启动类型已从 ${m[2]} 更改为 ${m[3]}。`],
    [/^Provider "(.+)" is Started\. $/, m => `提供程序“${m[1]}”已启动。 `],
    [/^Engine state is changed from (.+) to (.+)\. $/,
      m => `引擎状态已从 ${m[1]} 更改为 ${m[2]}。 `]
  ];
  function localizeValue(key, value) {
    if (key === 'Logon Type') {
      const m = String(value).match(/^(\d+) \((.+)\)$/);
      if (m && LOGON_TYPE_ZH[m[2]]) return `${m[1]}（${LOGON_TYPE_ZH[m[2]]}）`;
      return value;
    }
    if (key === 'Failure Reason') return MSG_REASONS[value] || value;
    if (['Restart', 'Virtual Account', 'Elevated Token', 'Restricted Admin Mode'].includes(key)) {
      if (value === 'Yes') return '是';
      if (value === 'No') return '否';
    }
    return value;
  }
  function localizeMessage(message, lang) {
    const text = String(message == null ? '' : message);
    const target = lang || (WS.i18n && WS.i18n.lang ? WS.i18n.lang() : 'en');
    if (target !== 'zh' || !text) return text;
    return text.split('\n').map(line => {
      if (MSG_LINES[line]) return MSG_LINES[line];
      const field = line.match(/^(\t)([^:\t]+):\t\t(.*)$/);
      if (field && MSG_FIELDS[field[2]])
        return `${field[1]}${MSG_FIELDS[field[2]]}:\t\t${localizeValue(field[2], field[3])}`;
      const title = line.match(/^(.+):$/);
      if (title && MSG_TITLES[title[1]]) return MSG_TITLES[title[1]] + ':';
      for (const [re, build] of MSG_PATTERNS) {
        const m = line.match(re);
        if (m) return build(m);
      }
      return line;
    }).join('\n');
  }

  WS.evt = {
    LEVELS, LEVEL_NUM, localizeMessage,
    logNames: () => Object.keys(LOGS).filter(n => !LOGS[n].when || LOGS[n].when()),
    info: name => LOGS[name] || null,
    write,
    audit,
    AUDIT_SUBCATEGORIES, subcategoryOf, auditSubcategoryMode, setAuditSubcategory,
    auditSubcategoryConfigured, applyAuditSubcategory, EVTX_HEADER,
    auditPrivilegeUse(kind, outcome, privilege, operation, fields) {
      if (!['service', 'object'].includes(kind) || !['success', 'failure'].includes(outcome)
        || typeof privilege !== 'string' || !privilege.trim()
        || typeof operation !== 'string' || !operation.trim()) {
        throw new TypeError('Privilege audit requires a service/object kind, success/failure outcome, privilege and operation.');
      }
      const id = kind === 'service' ? 4673 : 4674;
      return audit(id, 'Sensitive Privilege Use',
        kind === 'service'
          ? 'An attempt was made to perform a privileged system service operation.'
          : 'An operation was attempted on a privileged object.',
        [
          ['Privilege', [['Privilege Name', privilege]]],
          ['Operation', [['Operation', operation]]],
          ...(fields || [])
        ], outcome);
    },
    list(log, opts = {}) {
      let l = (WS.store.machineDomain('events').logs[log] || []).slice().reverse();
      if (opts.id != null) l = l.filter(e => [].concat(opts.id).includes(e.id));
      if (opts.level) l = l.filter(e => [].concat(opts.level).includes(e.level));
      if (opts.source) l = l.filter(e => e.source.toLowerCase().includes(String(opts.source).toLowerCase()));
      if (opts.newest) l = l.slice(0, opts.newest);
      return l;
    },
    clear(log) {
      const ev = WS.store.machineDomain('events');
      ev.logs[log] = [];
      (ev.props = ev.props || {})[log] = { ...(ev.props[log] || {}), cleared: WS.sys.instant().toISOString() };
      const user = (WS.session && WS.session.user) || 'Administrator';
      if (log === 'Security') write('Security', { id: 1102, source: 'Microsoft-Windows-Eventlog', level: 'Audit Success', task: 'Log clear', message: 'The audit log was cleared.\n' + subjectBlock() });
      else write('System', { id: 104, source: 'Microsoft-Windows-Eventlog', task: 'Log clear', user: `${accountDomain()}\\${user}`, message: `The ${log} log file was cleared.` });
      WS.store.changed('events');
    },
    logProps, setLogProps, keyword, levelValue, parseIds, match, query, serialize, parseFile,
    customViews: () => (WS.store.machineDomain('events').customViews || []).slice(),
    saveCustomView(v = {}) {
      const name = String(v.name || '').trim();
      if (!name) return { ok: false, code: 'InvalidName', error: 'Type a name for the custom view.' };
      const ev = WS.store.machineDomain('events'), list = ev.customViews = ev.customViews || [];
      const view = { id: v.id || 'cv-' + WS.sys.instant().getTime().toString(36) + Math.random().toString(36).slice(2, 6), name, description: v.description || '',
        filter: JSON.parse(JSON.stringify(v.filter || {})), created: v.created || WS.sys.instant().toISOString() };
      const i = list.findIndex(x => x.id === view.id);
      if (i >= 0) list[i] = view; else list.push(view);
      WS.store.changed('events');
      return { ok: true, view };
    },
    removeCustomView(id) {
      const ev = WS.store.machineDomain('events'), before = (ev.customViews || []).length;
      ev.customViews = (ev.customViews || []).filter(v => v.id !== id);
      if (ev.customViews.length === before) return { ok: false, code: 'NotFound', error: 'The custom view could not be found.' };
      WS.store.changed('events');
      return { ok: true };
    }
  };

  /* ---- boot / shutdown events, as a real server writes them ---- */
  WS.sys.on('shutdown', ({ restart, user, reason }) => {
    const dom = accountDomain();
    // the Shutdown Event Tracker's choice, or what Windows writes when none was given
    const why = reason ? reason.title : 'No title for this reason could be found';
    const code = reason ? '0x' + (reason.code >>> 0).toString(16) : '0x500ff';
    const proc = reason && reason.process ? reason.process : 'C:\\Windows\\system32\\winlogon.exe';
    const who = reason && reason.system ? 'NT AUTHORITY\\SYSTEM' : `${dom}\\${user || 'Administrator'}`;
    write('System', {
      id: 1074, source: 'User32', user: who,
      message: `The process ${proc} (${WS.sys.name}) has initiated the ${restart ? 'restart' : 'power off'} of computer ${WS.sys.name} on behalf of user ${who} for the following reason: ${why}\n Reason Code: ${code}\n Shutdown Type: ${restart ? 'restart' : 'power off'}\n Comment: ${(reason && reason.comment) || ''}`
    });
    write('System', { id: 6006, source: 'EventLog', message: 'The Event log service was stopped.' });
  });
  WS.sys.on('boot', () => {
    const now = WS.sys.instant(), build = String(WS.sys.view().build || '26100');
    // VMConnect's Turn Off / Reset: the machine lost power, so this boot reports an unexpected shutdown
    const lost = WS.sys.view().powerLoss;
    if (lost) {
      WS.sys.update({ powerLoss: null });
      const t = new Date(lost.time);
      write('System', { id: 41, level: 'Critical', source: 'Microsoft-Windows-Kernel-Power', task: '(63)', message: 'The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly.' });
      write('System', { id: 6008, level: 'Error', source: 'EventLog', message: `The previous system shutdown at ${WS.util.fmtTime(t, true)} on ${WS.util.fmtDate(t)} was unexpected.` });
      WS.sys.update({ unexpectedShutdown: { time: lost.time, kind: lost.kind } });
    }
    write('System', { id: 12, source: 'Microsoft-Windows-Kernel-General', message: `The operating system started at system time ${sysTime(now)}.` });
    write('System', { id: 6009, source: 'EventLog', message: `Microsoft (R) Windows (R) 10.00. ${build.split('.')[0]}  Multiprocessor Free.` });
    write('System', { id: 6005, source: 'EventLog', message: 'The Event log service was started.' });
    write('Security', { id: 4608, source: 'Microsoft-Windows-Security-Auditing', task: 'Security State Change', message: 'Windows is starting up.\n\nThis event is logged when LSASS.EXE starts and the auditing subsystem is initialized.' });
    write('Application', { id: 902, source: 'Microsoft-Windows-Security-SPP', message: `The Software Protection service has started.\n10.0.${build}` });
    write('Application', { id: 1531, source: 'Microsoft-Windows-User Profiles Service', message: 'The User Profile Service has started successfully.' });
    write('Application', { id: 16384, source: 'Microsoft-Windows-Security-SPP', message: `Successfully scheduled Software Protection service for re-start at ${new Date(now.getTime() + 864e5).toISOString().replace(/\.\d{3}Z$/, 'Z')}. Reason: RulesEngine.` });
  });
})();
