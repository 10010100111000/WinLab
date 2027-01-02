/* Native console programs shared by CMD and PowerShell (ipconfig, ping, nslookup, netsh, net, sc, whoami, ...).
 * WS.term.defineNative(name, run, o)  run(argv, io) -> exit code (may be async)
 * WS.term.native(name) / nativeNames() / makeIO(session, overrides)
 * io: write(t), writeLine(t), error(t), input (piped lines or null), readLine(o), console, session, cwd,
 *     cancelled(), wait(ms) -> false when Ctrl+C was pressed, launch(appId, label).
 * Output text matches the real tools so students learn to read it. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;
  const natives = {};
  const isDomainController = () => WS.sys.isDC();
  const unsupportedDomainTool = (io, command) => {
    io.writeLine('ERROR: ' + command + ' is not implemented for Hosted domain services. Use the Host Directory tools.');
    return 1;
  };

  /* External console programs are real child processes (Lab 34/35):
   * spawn a short-lived process record parented to the shell session
   * so 4688/4689 and Get-Process history see whoami.exe & friends.
   * Shells (cmd/powershell spawn themselves), launchers and session
   * teardown commands are excluded. */
  const NO_SPAWN = new Set(['cmd', 'powershell', 'logoff', 'shutdown', 'query', 'start']);
  function defineNative(name, run, o = {}) {
    const key = name.toLowerCase();
    const wrapped = async (argv, io) => {
      if (o.launcher || NO_SPAWN.has(key) || !WS.proc || !WS.proc.spawn)
        return run(argv, io);
      const image = /\.(exe|com)$/i.test(name) ? name : name + '.exe';
      const quote = a => /\s/.test(a) ? '"' + a + '"' : a;
      let child = null;
      try {
        child = WS.proc.spawn({ image,
          cmdLine: [image, ...(argv || []).map(quote)].join(' '),
          parentPid: io && io.session && io.session.pid ? io.session.pid : null,
          identity: (io && io.session && io.session.identity) || WS.session || null });
      } catch (e) { child = null; }
      try { return await run(argv, io); }
      finally { if (child && WS.proc.exitSpawn) WS.proc.exitSpawn(child.pid); }
    };
    natives[key] = { name, run: wrapped, ...o };
  }
  /** o.feature: the program exists only while that feature is installed (iisreset); o.dir: it lives in a folder that
   * is not on PATH (appcmd in %windir%\system32\inetsrv), so it runs only by path or, in CMD, from that folder. */
  function native(name) {
    const n = String(name).toLowerCase().replace(/\.(exe|com)$/, '');
    const nat = natives[n] || natives[String(name).toLowerCase()] || null;
    if (nat && nat.feature && ![].concat(nat.feature).some(f => WS.features.isInstalled(f))) return null;
    return nat;
  }
  /** Can `name` (as typed, maybe with a path) reach this native from cwd? */
  function reachable(nat, name, cwd, o = {}) {
    if (!nat || !nat.dir) return true;
    const hasPath = /[\\/]/.test(name);
    if (!hasPath && !o.searchCwd) return false;
    let full;
    try { full = WS.fs.full(name, cwd); } catch (e) { return false; }
    const dir = full.replace(/\\[^\\]*$/, '');
    return dir.toLowerCase() === nat.dir.toLowerCase() && (WS.fs.exists(full) || WS.fs.exists(full + '.exe'));
  }
  const nativeNames = () => Object.values(natives).filter(n => !n.hidden && !n.dir && (!n.feature || [].concat(n.feature).some(f => WS.features.isInstalled(f)))).map(n => n.name);
  function makeIO(session, o = {}) {
    const io = {
      session, console: session.console, kind: session.kind,
      get cwd() { return session.cwd; },
      write: o.write || (t => session.write(t)),
      writeLine(t) { io.write((t == null ? '' : t) + '\n'); },
      error: o.error || (t => session.write(t)),
      input: o.input || null,
      readLine: ro => (session.console ? session.console.readLine(ro) : Promise.resolve(null)),
      cancelled() { if (session.cancelled || (session.console && session.console.disposed)) { session.cancelled = false; return true; } return false; },
      async wait(ms) { const step = 50; for (let t = 0; t < ms; t += step) { await U.sleep(Math.min(step, ms - t)); if (session.cancelled || (session.console && session.console.disposed)) return false; } return true; },
      invokedPath: o.invokedPath || null,
      launch(appId, label, args) { if (WS.apps.get(appId)) WS.apps.launch(appId, { identity: session.identity || null, ...(args || {}) }); else WS.apps.notImplemented(label || appId); }
    };
    return io;
  }
  const lc = s => String(s).toLowerCase();
  /** Tool-query evidence for lab checkers (observation tasks). */
  const recordQuery = (io, action, detail, ok = true) => {
    if (WS.sys.recordQuery) WS.sys.recordQuery(action, detail,
      (io.session && io.session.identity) || WS.session, ok);
  };
  const sw = (argv, ...names) => argv.some(a => names.includes(lc(a).replace(/^-/, '/')));
  const dots = (label, width = 36) => {
    // "   IPv4 Address. . . . . . . . . . . : " alignment used by ipconfig
    let s = '   ' + label;
    while (s.length < width) s += s.length % 2 ? ' ' : '.';
    return s.replace(/\.$/, ' ').slice(0, width) + ': ';
  };

  /* ================================================================ ipconfig */
  async function hostedIpconfigText(all) {
    const [interfaceData, routeData] = await Promise.all([
      WS.net.shared.listInterfaces(),
      WS.net.shared.listRoutes()
    ]);
    const out = ['', 'Windows IP Configuration', ''];
    if (all) {
      out.push(dots('Host Name') + WS.sys.name);
      out.push(dots('Primary Dns Suffix ') + (WS.sys.view().domain || ''));
      out.push(dots('Node Type') + 'Hybrid');
      out.push(dots('IP Routing Enabled') + 'No');
      out.push(dots('WINS Proxy Enabled') + 'No');
    }
    for (const item of interfaceData.interfaces || []) {
      const definition = item.definition;
      const config = item.configuration;
      const attachment = item.attachment;
      const connected = !!attachment && attachment.enabled && config.adminState === 'up';
      const addresses = config.addresses || [];
      const defaultRoute = (routeData.routes || []).find(route =>
        route.destination === '0.0.0.0/0'
        && route.interface.kind === 'machine-nic'
        && route.interface.interfaceId === definition.id
      );
      out.push(`Ethernet adapter ${definition.name}:`, '');
      if (!connected) {
        out.push(dots('Media State') + 'Media disconnected', dots('Connection-specific DNS Suffix ') + '', '');
        continue;
      }
      out.push(dots('Connection-specific DNS Suffix ') + (config.searchSuffixes[0] || ''));
      if (all) {
        out.push(dots('Description') + 'WinLab Virtual Ethernet Adapter');
        out.push(dots('Physical Address') + definition.macAddress);
        out.push(dots('DHCP Enabled') + (config.dhcp.enabled ? 'Yes' : 'No'));
        out.push(dots('Autoconfiguration Enabled') + 'Yes');
      }
      const kernelAdapter = WS.net.adapter(definition.id) || WS.net.adapters().find(a => a.name === definition.name);
      for (const assignment of addresses) {
        if (assignment.origin === 'link-local') {
          out.push(dots('Autoconfiguration IPv4 Address') + assignment.address + (all ? '(Preferred)' : ''));
        } else if (assignment.origin === 'static' || assignment.origin === 'dhcp') {
          out.push(dots('IPv4 Address') + assignment.address + (all ? '(Preferred)' : ''));
        } else continue;
        out.push(dots('Subnet Mask') + U.prefixToMask(assignment.prefixLength));
      }
      out.push(dots('Default Gateway') + (defaultRoute ? defaultRoute.nextHop || '' : (kernelAdapter?.gateway || '')));
      if (all) {
        if (kernelAdapter?.dhcpServer) out.push(dots('DHCP Server') + kernelAdapter.dhcpServer);
        if (kernelAdapter?.leaseObtained) out.push(dots('Lease Obtained') + new Date(kernelAdapter.leaseObtained).toLocaleString('en-US'));
        if (kernelAdapter?.leaseExpires) out.push(dots('Lease Expires') + new Date(kernelAdapter.leaseExpires).toLocaleString('en-US'));
        if (config.dnsServers.length) {
          out.push(dots('DNS Servers') + config.dnsServers[0]);
          for (const server of config.dnsServers.slice(1)) out.push(' '.repeat(39) + server);
        }
        out.push(dots('NetBIOS over Tcpip') + 'Enabled');
      }
      out.push('');
    }
    return out;
  }

  defineNative('reg', (argv, io) => {
    const R = WS.registry;
    if (!R) { io.writeLine('ERROR: The virtual Registry service is unavailable.'); return 1; }
    const usage = () => {
      io.writeLine('\nREG Operation [Parameters]\n\n  query  KeyName [/v ValueName | /ve] [/s] [/f Data [/e]] [/reg:32 | /reg:64]\n  add    KeyName [/v ValueName | /ve] [/t Type] [/d Data] [/f] [/reg:32 | /reg:64]\n  delete KeyName [/v ValueName | /ve | /va] [/f] [/reg:32 | /reg:64]\n  export KeyName FileName [/y] [/reg:32 | /reg:64]\n  import FileName [/reg:32 | /reg:64]\n');
      return 1;
    };
    const op = String(argv[0] || '').toLowerCase();
    const args = argv.slice(1);
    const normalizeFlag = item => String(item).toLowerCase().replace(/^-/, '/');
    const valueOf = flag => {
      const index = args.findIndex(item => normalizeFlag(item) === flag);
      return index >= 0 && index + 1 < args.length ? args[index + 1] : null;
    };
    const has = flag => args.some(item => normalizeFlag(item) === flag);
    const view = has('/reg:32') ? 32 : 64;
    const opts = { user: true, view };
    const positional = args.filter(item => !item.startsWith('/') && !/^\/(reg:32|reg:64)$/i.test(item));
    // valueOf-consumed arguments are not positional key names
    const consumed = new Set();
    args.forEach((item, i) => {
      if (['/v', '/t', '/d', '/f', '/se'].includes(normalizeFlag(item)) && i + 1 < args.length) consumed.add(args[i + 1]);
    });
    const key = positional.find(item => !consumed.has(item));
    if (has('/?') || !op) return usage();
    const typeNames = {
      reg_none: 'REG_NONE', reg_sz: 'REG_SZ', reg_expand_sz: 'REG_EXPAND_SZ',
      reg_binary: 'REG_BINARY', reg_dword: 'REG_DWORD',
      reg_dword_big_endian: 'REG_DWORD_BIG_ENDIAN', reg_multi_sz: 'REG_MULTI_SZ',
      reg_qword: 'REG_QWORD'
    };
    const HIVE_LONG = { HKLM: 'HKEY_LOCAL_MACHINE', HKCU: 'HKEY_CURRENT_USER', HKU: 'HKEY_USERS', HKCR: 'HKEY_CLASSES_ROOT', HKCC: 'HKEY_CURRENT_CONFIG' };
    const displayPath = path => {
      const parts = String(path).split('\\');
      const hive = parts.shift().toUpperCase();
      const tail = view === 32 && hive === 'HKLM' && /^software$/i.test(parts[0] || '')
        && !/^wow6432node$/i.test(parts[1] || '')
        ? [parts[0], 'WOW6432Node', ...parts.slice(1)] : parts;
      return (HIVE_LONG[hive] || hive) + (tail.length ? '\\' + tail.join('\\') : '');
    };
    const format = value => {
      const type = value.type;
      let data = value.data;
      if (type === 'REG_DWORD' || type === 'REG_DWORD_BIG_ENDIAN') data = '0x' + Number(data).toString(16);
      else if (type === 'REG_QWORD') data = '0x' + BigInt(data).toString(16);
      else if (type === 'REG_BINARY') data = (data || []).map(byte => Number(byte).toString(16).padStart(2, '0').toUpperCase()).join('');
      else if (type === 'REG_MULTI_SZ') data = (data || []).join('\\0');
      io.writeLine('    ' + (value.name || '(Default)') + '    ' + type + '    ' + data);
    };
    try {
      if (op === 'query') {
        if (!key) return usage();
        const valueName = valueOf('/v');
        const defaultValue = has('/ve');
        const recursive = has('/s');
        const search = valueOf('/f');
        const exact = has('/e');
        if (!R.keyExists(key, opts)) {
          recordQuery(io, 'reg-query', key + (valueName ? '|' + valueName : ''), false);
          io.writeLine('ERROR: The system was unable to find the specified registry key or value.');
          return 1;
        }
        let found = false;
        const visit = path => {
          const values = R.listValues(path, opts);
          if (search != null) {
            const match = text => exact ? String(text).toLowerCase() === search.toLowerCase()
              : String(text).toLowerCase().includes(search.toLowerCase());
            const hits = values.filter(v => match(v.name) || match(Array.isArray(v.data) ? v.data.join(' ') : v.data));
            if (hits.length || match(path.split('\\').pop())) {
              io.writeLine(displayPath(path));
              hits.forEach(format);
              found = true;
            }
          } else if (valueName != null || defaultValue) {
            const wanted = defaultValue ? '' : valueName;
            const value = values.find(item => item.name.toLowerCase() === wanted.toLowerCase());
            if (value) { io.writeLine(displayPath(path)); format(value); found = true; }
          } else {
            io.writeLine(displayPath(path));
            if (!values.some(v => v.name === '')) io.writeLine('    (Default)    REG_SZ    (value not set)');
            values.forEach(format);
            found = true;
          }
          if (recursive || search != null) {
            for (const child of R.listSubKeys(path, opts)) visit(path.replace(/\\+$/, '') + '\\' + child);
          }
        };
        visit(key);
        recordQuery(io, 'reg-query',
          key + (valueName ? '|' + valueName : '') + (recursive ? '|/s' : '')
            + (search != null ? '|/f ' + search + (exact ? ' /e' : '') : '')
            + '|/reg:' + view, found);
        if (!found) { io.writeLine('ERROR: The system was unable to find the specified registry key or value.'); return 1; }
        return 0;
      }
      if (op === 'add') {
        if (!key) return usage();
        const valueName = valueOf('/v');
        const type = typeNames[String(valueOf('/t') || 'REG_SZ').toLowerCase()];
        const raw = valueOf('/d') ?? '';
        if (!type) { io.writeLine('ERROR: Invalid data type.'); return 1; }
        if (valueName !== null || has('/ve')) {
          let data = raw;
          if (type === 'REG_DWORD' || type === 'REG_DWORD_BIG_ENDIAN') {
            const parsed = /^0x[0-9a-f]+$/i.test(raw) ? parseInt(raw.slice(2), 16) : Number(raw);
            if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0xffffffff) { io.writeLine('ERROR: Invalid DWORD data.'); return 1; }
            data = parsed;
          } else if (type === 'REG_QWORD') {
            const parsed = /^0x[0-9a-f]+$/i.test(raw) ? BigInt(raw).toString() : raw;
            if (!/^\d+$/.test(parsed)) { io.writeLine('ERROR: Invalid QWORD data.'); return 1; }
            data = parsed;
          } else if (type === 'REG_BINARY') {
            const compact = raw.replace(/[\s,]/g, '');
            if (compact.length % 2 || !/^[0-9a-f]*$/i.test(compact)) { io.writeLine('ERROR: Invalid binary data.'); return 1; }
            data = compact.match(/../g)?.map(byte => parseInt(byte, 16)) || [];
          } else if (type === 'REG_MULTI_SZ') data = raw ? raw.split('\\0') : [];
          R.setValue(key, has('/ve') ? '' : valueName, type, data, opts);
        } else {
          R.createKey(key, opts);
        }
        recordQuery(io, 'reg-add',
          key + '|' + (valueName != null ? valueName + '=' + raw : '(key)'));
        io.writeLine('The operation completed successfully.');
        return 0;
      }
      if (op === 'delete') {
        if (!key) return usage();
        const valueName = valueOf('/v');
        if (valueName != null || has('/ve')) {
          if (!R.deleteValue(key, has('/ve') ? '' : valueName, opts)) {
            io.writeLine('ERROR: The system was unable to find the specified registry value.'); return 1;
          }
        } else if (has('/va')) {
          const values = R.listValues(key, opts);
          if (!values.length) { io.writeLine('ERROR: The system was unable to find the specified registry key or value.'); return 1; }
          for (const item of values) R.deleteValue(key, item.name, opts);
        } else if (!R.deleteKey(key, true, opts)) {
          io.writeLine('ERROR: The system was unable to find the specified registry key or value.'); return 1;
        }
        io.writeLine('The operation completed successfully.');
        return 0;
      }
      if (op === 'export') {
        const file = positional.find(item => item !== key && !consumed.has(item));
        if (!key || !file) return usage();
        if (!R.keyExists(key, opts)) {
          io.writeLine('ERROR: The system was unable to find the specified registry key or value.'); return 1;
        }
        const target = io.cwd ? WS.fs.full(file, io.cwd) : file;
        if (WS.fs.exists(target) && !has('/y')) {
          io.writeLine('ERROR: The file already exists. Use /y to overwrite.'); return 1;
        }
        WS.fs.writeFile(target, R.exportReg(key, opts));
        recordQuery(io, 'reg-export', key + '|' + target);
        io.writeLine('The operation completed successfully.');
        return 0;
      }
      if (op === 'import') {
        const file = key;
        if (!file) return usage();
        const target = io.cwd ? WS.fs.full(file, io.cwd) : file;
        let text;
        try { text = WS.fs.readFile(target); }
        catch (e) { io.writeLine('ERROR: Error opening the file. There may be a disk or file system error.'); return 1; }
        R.importReg(text, opts);
        recordQuery(io, 'reg-import', target);
        io.writeLine('The operation completed successfully.');
        return 0;
      }
      return usage();
    } catch (error) {
      if (error && error.code === 'AccessDenied' && key
        && /^HKLM\\(SAM|SECURITY)(\\|$)/i.test(key) && WS.sam && WS.sam.note)
        WS.sam.note('registry-hive-denied', key, false);
      io.writeLine('ERROR: ' + (error && error.code === 'AccessDenied' ? 'Access is denied.'
        : error instanceof Error ? error.message : String(error)));
      return 1;
    }
  });

  defineNative('ipconfig', async (argv, io) => {
    const a = argv.map(lc);
    const flag = a.find(x => /^[/-]/.test(x));
    if (!flag || flag === '/all' || flag === '-all') {
      const lines = (await hostedIpconfigText(flag != null));
      lines.forEach(line => io.writeLine(line));
      recordQuery(io, 'ipconfig', flag ? '/all' : '');
      return 0;
    }
    if (flag === '/?' || flag === '-?') { io.writeLine('\nUSAGE:\n    ipconfig [/allcompartments] [/? | /all |\n                                 /renew [adapter] | /release [adapter] |\n                                 /renew6 [adapter] | /release6 [adapter] |\n                                 /flushdns | /displaydns | /registerdns |\n                                 /showclassid adapter |\n                                 /setclassid adapter [classid] |\n                                 /showclassid6 adapter |\n                                 /setclassid6 adapter [classid] ]\n'); return 0; }
    if (flag === '/flushdns') {
      WS.kvm?.machine()?.net?.clearDnsCache?.();
      recordQuery(io, 'ipconfig', '/flushdns');
      io.writeLine('\nWindows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.');
      return 0;
    }
    if (flag === '/registerdns') {
      io.writeLine('\nERROR: Dynamic DNS registration (ipconfig /registerdns) is not implemented.');
      return 1;
    }
    if (flag === '/displaydns') {
      const entries = WS.net.dnsCacheEntries();
      recordQuery(io, 'ipconfig', '/displaydns');
      io.writeLine('\nWindows IP Configuration\n');
      if (!entries.length) {
        io.writeLine('    Could not display the DNS Resolver Cache (cache is empty).');
      } else {
        for (const e of entries) {
          io.writeLine(`    ${e.name}\n    ----------------------------------------\n    Record Name . . . . . : ${e.name}\n    Record Type . . . . . : 1\n    Time To Live  . . . . : ${e.ttl}\n    Data Length . . . . . : 4\n    Section . . . . . . . : Answer\n    A (Host) Record . . . : ${e.data}\n`);
        }
      }
      return 0;
    }
    if (flag === '/release' || flag === '/renew') {
      const adapterName = argv.find(x => !/^[/-]/.test(x));
      const res = await (flag === '/renew' ? WS.net.renew(adapterName) : WS.net.release(adapterName));
      recordQuery(io, 'ipconfig', `${flag} ${adapterName || ''}`.trim(), !!(res && res.ok));
      if (!res || !res.ok) {
        io.writeLine('\nWindows IP Configuration\n\n' + (res?.error || `DHCP ${flag.slice(1)} failed.`));
        return 1;
      }
      if (flag === '/renew') {
        io.writeLine(`\nWindows IP Configuration\n\n   IPv4 Address. . . . . . . . . . . : ${res.ip}\n   Default Gateway . . . . . . . . . : ${res.gateway || ''}`);
      } else {
        io.writeLine('\nWindows IP Configuration\n\nDHCP lease released.');
      }
      return 0;
    }
    io.writeLine('Error: unrecognized or incomplete command line.\n\nUSAGE:\n    ipconfig [/allcompartments] [/? | /all | /renew [adapter] | /release [adapter] | /flushdns | /displaydns | /registerdns ]');
    return 1;
  });

  /* ================================================================ ping */
  defineNative('ping', async (argv, io) => {
    let count = 4, forever = false, size = 32, resolveName = false, target = null;
    for (let i = 0; i < argv.length; i++) {
      const a = lc(argv[i]);
      if (a === '-n' || a === '/n') count = +argv[++i] || 4;
      else if (a === '-t' || a === '/t') forever = true;
      else if (a === '-l' || a === '/l') size = +argv[++i] || 32;
      else if (a === '-a' || a === '/a') resolveName = true;
      else if (a === '-4' || a === '-6' || a === '/4') { /* ignore */ }
      else if (a === '/?' || a === '-?') { io.writeLine('\nUsage: ping [-t] [-a] [-n count] [-l size] [-f] [-i TTL] [-v TOS]\n            [-r count] [-s count] [[-j host-list] | [-k host-list]]\n            [-w timeout] [-R] [-S srcaddr] [-c compartment] [-p]\n            [-4] [-6] target_name\n'); return 0; }
      else if (/^-/.test(a)) { io.writeLine(`Bad option ${argv[i]}.`); return 1; }
      else target = argv[i];
    }
    if (!target) { io.writeLine('IP address must be specified.'); return 1; }
    {
      let destIp = target;
      if (!U.isValidIp(target)) {
        const resolved = await WS.net.resolve(target).catch(() => null);
        if (!resolved?.ok || !resolved.ip) {
          recordQuery(io, 'ping', `${target} resolve-failed`, false);
          io.writeLine(`Ping request could not find host ${target}. Please check the name and try again.`);
          return 1;
        }
        destIp = resolved.ip;
      }
      io.writeLine('');
      io.writeLine(`Pinging ${target}${destIp !== target ? ` [${destIp}]` : ''} with ${size} bytes of data:`);
      let sent = 0, recv = 0;
      const times = [];
      let stopped = false;
      const limit = forever ? Number.MAX_SAFE_INTEGER : count;
      for (let i = 0; i < limit; i++) {
        let reply = null;
        try {
          const result = await WS.net.shared.ping(destIp, 1);
          reply = result.replies && result.replies[0];
        } catch (error) {
          const code = error && error.code;
          const message = error instanceof Error ? error.message : String(error);
          io.writeLine(code === 'HostUnreachable'
            ? `Reply from ${target}: Destination host unreachable.`
            : code === 'NoRoute' || code === 'InterfaceDown'
              ? 'PING: transmit failed. General failure.'
              : message);
        }
        sent++;
        const keepGoing = await io.wait(i === 0 ? 50 : 1000);
        if (!keepGoing) { stopped = true; sent--; break; }
        if (reply) {
          recv++;
          times.push(reply.timeMs);
          io.writeLine(`Reply from ${reply.address}: bytes=${size} time${reply.timeMs < 1 ? '<1' : '=' + reply.timeMs}ms TTL=${reply.ttl}`);
        } else if (!stopped) {
          io.writeLine('Request timed out.');
        }
      }
      io.writeLine('');
      io.writeLine(`Ping statistics for ${target}:`);
      io.writeLine(`    Packets: Sent = ${sent}, Received = ${recv}, Lost = ${sent - recv} (${sent ? Math.round((sent - recv) * 100 / sent) : 0}% loss),`);
      if (times.length) {
        io.writeLine('Approximate round trip times in milli-seconds:');
        io.writeLine(`    Minimum = ${Math.min(...times)}ms, Maximum = ${Math.max(...times)}ms, Average = ${Math.round(times.reduce((a, b) => a + b, 0) / times.length)}ms`);
      }
      if (stopped) io.writeLine('Control-C');
      recordQuery(io, 'ping', `${target} ${destIp} recv=${recv}`, recv > 0);
      return times.length ? 0 : 1;
    }
  });

  /* ================================================================ nslookup */
  async function hostedNslookupQuery(io, name, type, server) {
    let response;
    try {
      response = await WS.protocol.dns.resolve(name, type, server);
    } catch (cause) {
      const failure = cause instanceof Error ? cause : new Error(String(cause));
      io.writeLine('*** ' + (failure.code || 'DNS_SERVER_FAILURE') + ': ' + failure.message);
      return 1;
    }
    io.writeLine('Server:  ' + (response.serverName || 'UnKnown') + '\nAddress:  ' + response.serverAddress + '\n');
    if (response.responseCode === 3) {
      io.writeLine('*** ' + response.serverAddress + " can't find " + name + ': Non-existent domain\n');
      return 1;
    }
    if (response.responseCode === 5) {
      io.writeLine('*** ' + response.serverAddress + ' refused the query for ' + name + '\n');
      return 1;
    }
    if (response.responseCode !== 0) {
      io.writeLine('*** DNS server returned response code ' + response.responseCode + '\n');
      return 1;
    }
    for (const record of response.answers || []) {
      const data = record.data;
      const owner = record.name.replace(/\.$/, '');
      if (record.type === 'A' || record.type === 'AAAA') {
        io.writeLine('Name:    ' + owner + '\nAddress: ' + data.address);
      } else if (record.type === 'CNAME') {
        io.writeLine(owner + '\tcanonical name = ' + data.target);
      } else if (record.type === 'NS') {
        io.writeLine(owner + '\tnameserver = ' + data.target);
      } else if (record.type === 'PTR') {
        io.writeLine(owner + '\tname = ' + data.target);
      } else if (record.type === 'MX') {
        io.writeLine(owner + '\tmail exchanger = ' + data.exchange + ' preference = ' + data.preference);
      } else if (record.type === 'SRV') {
        io.writeLine(owner + '\tservice = ' + data.target + ' priority = ' + data.priority + ' weight = ' + data.weight + ' port = ' + data.port);
      } else if (record.type === 'TXT') {
        io.writeLine(owner + '\ttext = ' + data.strings.map(value => '"' + value + '"').join(' '));
      } else if (record.type === 'SOA') {
        io.writeLine(owner + '\tprimary name server = ' + data.primaryServer + '\n\tresponsible mail addr = ' + data.responsibleParty + '\n\tserial = ' + data.serial);
      }
    }
    io.writeLine('');
    return 0;
  }

  async function hostedNslookup(argv, io) {
    let type = 'A';
    const rest = [];
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      // -type=SRV / -q=SRV / -type:SRV, plus the PowerShell argument-mode
      // split of "-type=SRV" into ["-type", "=SRV"], plus "-type SRV".
      const match = arg.match(/^-(?:type|q|querytype)[=:](\w+)$/i);
      if (match) { type = match[1].toUpperCase(); continue; }
      if (/^-(?:type|q|querytype)$/i.test(arg)) {
        const next = argv[i + 1];
        const value = next && next.match(/^=([A-Za-z]+)$/)
          || next && /^(?:A|AAAA|SRV|MX|NS|SOA|PTR|CNAME|TXT|ANY)$/i.test(next) && [null, next];
        if (value) { type = value[1].toUpperCase(); i++; continue; }
      }
      if (!arg.startsWith('-')) rest.push(arg);
    }
    let server = rest[1];
    if (server && !U.isValidIp(server)) {
      io.writeLine('The DNS Server parameter must be an IPv4 address.');
      return 1;
    }
    const normalizeName = value => {
      if (U.isValidIp(value)) return { name: value.split('.').reverse().join('.') + '.in-addr.arpa', type: 'PTR' };
      return { name: value, type };
    };
    if (rest[0]) {
      const query = normalizeName(rest[0]);
      return hostedNslookupQuery(io, query.name, query.type, server);
    }

    io.writeLine('Default Server:  Configured DNS Server\n');
    for (;;) {
      const line = await io.readLine({ prompt: '> ' });
      if (line === null) return 0;
      const input = line.trim();
      if (!input) continue;
      if (/^(exit|quit)$/i.test(input)) return 0;
      let match;
      if ((match = input.match(/^set\s+(?:type|q|querytype)=(\w+)$/i))) {
        type = match[1].toUpperCase();
        continue;
      }
      if ((match = input.match(/^(?:l)?server\s+(\S+)$/i))) {
        if (!U.isValidIp(match[1])) {
          io.writeLine('The DNS Server parameter must be an IPv4 address.');
          continue;
        }
        server = match[1];
        io.writeLine('Default Server:  ' + server + '\n');
        continue;
      }
      const query = normalizeName(input.split(/\s+/)[0]);
      const result = await hostedNslookupQuery(io, query.name, query.type, server);
      if (result !== 0) io.writeLine('');
    }
  }

  defineNative('nslookup', async (argv, io) => {
    const code = await hostedNslookup(argv, io);
    recordQuery(io, 'nslookup', argv.join(' '), code === 0);
    return code;
  });

  /* ================================================================ dnscmd (DNS Server command-line tool) */
  defineNative('dnscmd', (argv, io) => {
    {
      io.writeLine('dnscmd is not yet connected to the Hosted DNS Service Registry. Use the DnsServer PowerShell cmdlets for zone and record administration.');
      return 1;
    }
  });

  /* ================================================================ tracert / arp / getmac / route */
  async function hostedNetworkInterfaces() {
    const data = await WS.net.shared.listInterfaces();
    return (data.interfaces || []).filter(item => item.definition && item.configuration);
  }

  function hostedInterfaceAddress(item) {
    const addresses = item.configuration.addresses || [];
    const primary = addresses.find(address => address.origin === 'static')
      || addresses.find(address => address.origin === 'dhcp')
      || addresses[0];
    return primary ? primary.address : '0.0.0.0';
  }

  async function hostedRoutePrint(io) {
    const results = await Promise.all([hostedNetworkInterfaces(), WS.net.shared.listRoutes()]);
    const interfaces = results[0], routeData = results[1];
    const byId = new Map(interfaces.map(item => [item.definition.id, item]));
    io.writeLine('===========================================================================\nInterface List');
    for (const item of interfaces) {
      const d = item.definition, c = item.configuration;
      io.writeLine('  ' + String(c.interfaceIndex).padStart(2) + '...' + d.macAddress.replace(/-/g, ' ').toLowerCase() + ' ......WinLab Virtual Ethernet Adapter (' + d.name + ')');
    }
    io.writeLine('  1...........................Software Loopback Interface 1');
    io.writeLine('===========================================================================\n');
    io.writeLine('IPv4 Route Table\n===========================================================================\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric');
    const routes = (routeData.routes || []).filter(route => route.interface && route.interface.kind === 'machine-nic');
    for (const route of routes) {
      const item = byId.get(route.interface.interfaceId);
      if (!item) continue;
      const parts = route.destination.split('/');
      const prefix = Number(parts[1]);
      const destination = U.networkOf(parts[0], prefix);
      const mask = U.prefixToMask(prefix);
      const gateway = route.nextHop || 'On-link';
      const local = hostedInterfaceAddress(item);
      io.writeLine('  ' + destination.padStart(15) + '  ' + mask.padStart(15) + '  ' + gateway.padStart(13) + '  ' + local.padStart(12) + '  ' + String(route.metric).padStart(6));
    }
    io.writeLine('===========================================================================\nPersistent Routes:');
    const persistent = routes.filter(route => route.origin === 'static');
    if (!persistent.length) io.writeLine('  None');
    else for (const route of persistent) {
      const parts = route.destination.split('/');
      const prefix = Number(parts[1]);
      io.writeLine('  Network Address          Netmask  Gateway Address  Metric\n  ' + U.networkOf(parts[0], prefix) + '  ' + U.prefixToMask(prefix) + '  ' + (route.nextHop || 'On-link') + '  ' + route.metric);
    }
    io.writeLine('');
  }

  async function hostedRouteCommand(argv, io) {
    const args = argv.slice();
    if (args.some(arg => arg === '/?' || arg === '-?')) {
      io.writeLine('Usage: ROUTE PRINT | ADD destination MASK netmask [gateway] [METRIC metric] [IF interface] | DELETE destination [MASK netmask] [gateway] [IF interface]');
      io.writeLine('Hosted Network Engine v1 supports IPv4 routes only.');
      return 0;
    }
    if (args.some(arg => /^[-/]6$/i.test(arg))) {
      io.writeLine('IPv6 routing is not supported by Network Engine v1.');
      return 1;
    }
    const unknownSwitch = args.find(arg => /^[-/]/.test(arg) && !/^[-/](p|4)$/i.test(arg));
    if (unknownSwitch) {
      io.writeLine('The route option ' + unknownSwitch + ' is not supported by Hosted Network Engine v1.');
      return 1;
    }
    const opIndex = args.findIndex(arg => /^(print|add|delete)$/i.test(arg));
    if (opIndex < 0 && args.some(arg => !/^[-/](p|4)$/i.test(arg))) {
      io.writeLine('Unknown or unsupported route operation. Use ROUTE /? for help.');
      return 1;
    }
    const operation = opIndex < 0 ? 'print' : lc(args[opIndex]);
    if (operation === 'print') {
      try { await hostedRoutePrint(io); return 0; }
      catch (error) { io.writeLine(error instanceof Error ? error.message : String(error)); return 1; }
    }
    const rest = args.slice(opIndex + 1).filter(arg => !/^[-/]p$/i.test(arg));
    const destination = rest[0];
    if (!U.isValidIp(destination || '')) {
      io.writeLine('The destination must be a valid IPv4 address.');
      return 1;
    }
    let index = 1, prefix = 32;
    if (/^mask$/i.test(rest[index] || '')) {
      prefix = U.maskToPrefix(rest[index + 1] || '');
      if (prefix < 0) { io.writeLine('The netmask is invalid.'); return 1; }
      index += 2;
    }
    let gateway = null;
    if (rest[index] && !/^(metric|if)$/i.test(rest[index])) gateway = rest[index++];
    if (gateway && !/^(on-link|0\.0\.0\.0)$/i.test(gateway) && !U.isValidIp(gateway)) {
      io.writeLine('The gateway address is invalid.');
      return 1;
    }
    let metric = 256, ifIndex = null;
    while (index < rest.length) {
      const option = lc(rest[index++]);
      if (option === 'metric') {
        metric = Number(rest[index++]);
        if (!Number.isInteger(metric) || metric < 0 || metric > 999999) { io.writeLine('The route metric is invalid.'); return 1; }
      } else if (option === 'if') {
        ifIndex = Number(rest[index++]);
        if (!Number.isInteger(ifIndex) || ifIndex < 1) { io.writeLine('The interface index is invalid.'); return 1; }
      } else {
        io.writeLine('The parameter ' + option + ' is not supported by Hosted route.');
        return 1;
      }
    }
    const destinationPrefix = U.networkOf(destination, prefix) + '/' + prefix;
    try {
      const interfaces = await hostedNetworkInterfaces();
      if (operation === 'add') {
        let selected = ifIndex == null ? null : interfaces.find(item => item.configuration.interfaceIndex === ifIndex);
        const nextHop = gateway && !/^(on-link|0\.0\.0\.0)$/i.test(gateway) ? gateway : undefined;
        if (!selected && !nextHop) {
          const lookup = await WS.net.shared.lookupRoute(destination);
          selected = interfaces.find(item => item.definition.id === lookup.route.interface.interfaceId) || null;
        } else if (!selected && nextHop) {
          const lookup = await WS.net.shared.lookupRoute(nextHop);
          selected = interfaces.find(item => item.definition.id === lookup.route.interface.interfaceId) || null;
        }
        if (!selected) {
          io.writeLine('A valid interface could not be selected. Specify IF with a local interface index.');
          return 1;
        }
        await WS.net.shared.addRoute({
          id: WS.util.uid('route'),
          destination: destinationPrefix,
          ...(nextHop ? { nextHop } : {}),
          interface: { kind: 'machine-nic', interfaceId: selected.definition.id },
          metric
        });
        io.writeLine('OK!');
        return 0;
      }
      const routeData = await WS.net.shared.listRoutes();
      let selectedInterfaceId = null;
      if (ifIndex != null) {
        const selected = interfaces.find(item => item.configuration.interfaceIndex === ifIndex);
        if (!selected) { io.writeLine('The interface index was not found.'); return 1; }
        selectedInterfaceId = selected.definition.id;
      }
      const matches = (routeData.routes || []).filter(route => {
        const gatewayMatches = !gateway
          || (/^(on-link|0\.0\.0\.0)$/i.test(gateway) ? !route.nextHop : route.nextHop === gateway);
        return route.origin === 'static'
          && route.destination === destinationPrefix
          && gatewayMatches
          && (!selectedInterfaceId || route.interface.interfaceId === selectedInterfaceId);
      });
      if (!matches.length) { io.writeLine('The route specified was not found.'); return 1; }
      for (const route of matches) await WS.net.shared.removeRoute(route.id);
      io.writeLine('OK!');
      return 0;
    } catch (error) {
      io.writeLine(error instanceof Error ? error.message : String(error));
      return 1;
    }
  }

  defineNative('tracert', async (argv, io) => {
    let target = null, noResolve = false, maxHops = 30;
    for (let i = 0; i < argv.length; i++) {
      const a = lc(argv[i]);
      if (a === '-d') noResolve = true;
      else if (a === '-h') maxHops = +argv[++i] || 30;
      else if (a === '/?' || a === '-?') { io.writeLine('\nUsage: tracert [-d] [-h maximum_hops] [-j host-list] [-w timeout] target_name\n'); return 0; }
      else if (/^-/.test(a)) { io.writeLine(`Bad option ${argv[i]}.`); return 1; }
      else target = argv[i];
    }
    if (!target) { io.writeLine('IP address must be specified.'); return 1; }
    let destIp = target;
    if (!U.isValidIp(target)) {
      const resolved = await WS.net.resolve(target).catch(() => null);
      if (!resolved?.ok || !resolved.ip) {
        io.writeLine(`Unable to resolve target system name ${target}.`);
        recordQuery(io, 'tracert', `${target} resolve-failed`, false);
        return 1;
      }
      destIp = resolved.ip;
    }
    io.writeLine('');
    io.writeLine(`Tracing route to ${target}${destIp !== target ? ` [${destIp}]` : ''}`);
    io.writeLine(`over a maximum of ${maxHops} hops:`);
    io.writeLine('');
    const route = WS.net.resolveRoute(destIp);
    if (!route) {
      io.writeLine('  1     *        *        *     Request timed out.');
      io.writeLine('');
      io.writeLine('Trace complete.');
      recordQuery(io, 'tracert', `${target} ${destIp} no-route`, false);
      return 1;
    }
    // Hop list follows the forwarding decision: the gateway (when the
    // destination is routed) then the destination itself. Each hop is
    // probed with a real ICMP echo; a silent hop shows * but does not
    // by itself prove the path is broken.
    const hops = [];
    if (route.kind === 'gateway') hops.push(route.nextHopIp);
    if (route.kind !== 'loopback' && route.kind !== 'local') hops.push(destIp);
    else hops.push(destIp);
    let reached = false;
    for (let i = 0; i < Math.min(hops.length, maxHops); i++) {
      const hop = hops[i];
      let reply = null;
      try {
        const result = await WS.net.shared.ping(hop, 1);
        reply = result.replies && result.replies[0];
      } catch (e) { reply = null; }
      const n = String(i + 1).padStart(3);
      if (reply) {
        io.writeLine(` ${n}    <1 ms    <1 ms    <1 ms  ${hop}`);
        if (hop === destIp) reached = true;
      } else {
        io.writeLine(` ${n}     *        *        *     Request timed out.`);
      }
      await io.wait(50);
    }
    io.writeLine('');
    io.writeLine('Trace complete.');
    recordQuery(io, 'tracert', `${target} ${destIp} hops=${hops.join(',')}`, reached);
    return reached ? 0 : 1;
  });

  defineNative('arp', async (argv, io) => {
    const operation = argv.find(arg => /^[-/][agds]$/i.test(arg));
    if (!operation) {
      io.writeLine('\nDisplays and modifies the IP-to-Physical address translation tables used by\naddress resolution protocol (ARP).\n\nARP -s inet_addr eth_addr [if_addr]\nARP -d inet_addr [if_addr]\nARP -a [inet_addr] [-N if_addr] [-v]\n');
      return 0;
    }
    {
      if (/^[-/]s$/i.test(operation)) {
        io.writeLine('Static ARP entries are not supported by Network Engine v1.');
        return 1;
      }
      const opIndex = argv.indexOf(operation);
      const nIndex = argv.findIndex(arg => /^[-/]n$/i.test(arg));
      const localAddress = nIndex >= 0 ? argv[nIndex + 1] : null;
      const positional = argv.filter((arg, index) =>
        index !== opIndex && index !== nIndex && index !== nIndex + 1 && !/^[-/]/.test(arg));
      const target = positional[0] || null;
      if (target && target !== '*' && !U.isValidIp(target)) {
        io.writeLine('The IP address is invalid.');
        return 1;
      }
      try {
        const interfaces = await hostedNetworkInterfaces();
        const selected = localAddress
          ? interfaces.filter(item => (item.configuration.addresses || []).some(address => address.address === localAddress))
          : interfaces;
        if (localAddress && !selected.length) {
          io.writeLine('The specified interface address was not found.');
          return 1;
        }
        if (/^[-/]d$/i.test(operation)) {
          if (!target) { io.writeLine('The ARP entry to delete must be specified.'); return 1; }
          if (target === '*') {
            let removed = 0;
            for (const item of selected) {
              const result = await WS.net.shared.clearArp(item.definition.id);
              removed += result.removed || 0;
            }
            if (!removed) { io.writeLine('The ARP entry deletion failed: The specified entry was not found.'); return 1; }
            io.writeLine('OK!');
            return 0;
          }
          let removed = 0;
          for (const item of selected) {
            const cache = await WS.net.shared.listArp(item.definition.id);
            if ((cache.entries || []).some(entry => entry.address === target)) {
              await WS.net.shared.removeArp(item.definition.id, target);
              removed++;
            }
          }
          if (!removed) { io.writeLine('The ARP entry deletion failed: The specified entry was not found.'); return 1; }
          io.writeLine('OK!');
          return 0;
        }
        for (const item of selected) {
          const local = hostedInterfaceAddress(item);
          const index = item.configuration.interfaceIndex;
          const cache = await WS.net.shared.listArp(item.definition.id);
          const entries = (cache.entries || []).filter(entry => !target || entry.address === target);
          io.writeLine('\nInterface: ' + local + ' --- 0x' + index.toString(16));
          io.writeLine('  Internet Address      Physical Address      Type');
          for (const entry of entries) {
            io.writeLine('  ' + entry.address.padEnd(22) + entry.macAddress.toLowerCase().padEnd(22) + 'dynamic');
          }
        }
        io.writeLine('');
        recordQuery(io, 'arp', argv.join(' '));
        return 0;
      } catch (error) {
        io.writeLine(error instanceof Error ? error.message : String(error));
        return 1;
      }
    }

  });

  defineNative('getmac', async (argv, io) => {
    {
      try {
        const interfaces = await hostedNetworkInterfaces();
        io.writeLine('\nPhysical Address    Transport Name');
        io.writeLine('=================== ==========================================================');
        for (const item of interfaces) io.writeLine(item.definition.macAddress + '   WinLab Hosted NIC (' + item.definition.id + ')');
        return 0;
      } catch (error) {
        io.writeLine(error instanceof Error ? error.message : String(error));
        return 1;
      }
    }

  });

  defineNative('route', async (argv, io) => {
    const code = await hostedRouteCommand(argv, io);
    recordQuery(io, 'route', argv.join(' '), code === 0);
    return code;
  });

  /* ================================================================ Kerberos ticket cache */
  const kerberosEtypeName = etype => ({
    17: 'AES-128-CTS-HMAC-SHA1-96',
    18: 'AES-256-CTS-HMAC-SHA1-96'
  }[etype] || 'etype ' + etype);
  const kerberosUsage = [
    'KLIST [GET <service/host> | PURGE | SESSIONS]',
    '',
    'Displays or manages tickets and logon sessions in the current WinLab Kerberos context.',
    '  GET       Request and cache a service ticket using the current TGT.',
    '  PURGE     Remove all tickets from the current Runtime cache.',
    '  SESSIONS  List active LSASS logon sessions on this machine.',
    '',
    'KINIT <sAMAccountName>',
    '  WinLab training helper (not a built-in Windows command). Acquires a TGT',
    '  for a joined Domain user. The password is requested securely.'
  ].join('\n');
  function kerberosUnavailable(io, command) {
    if ((!WS.protocol?.kerberos)) {
      io.writeLine('ERROR: ' + command + ' requires the Hosted Kerberos service.');
      return true;
    }
    return false;
  }
  function writeKerberosCache(io, cache) {
    const tickets = cache && Array.isArray(cache.tickets) ? cache.tickets : [];
    if (!tickets.length) {
      io.writeLine('Cached Tickets: (0)');
      return;
    }
    io.writeLine('Current Kerberos credential context: ' + cache.principalName + ' @ ' + cache.realm);
    io.writeLine('Cached Tickets: (' + tickets.length + ')');
    for (let i = 0; i < tickets.length; i++) {
      const ticket = tickets[i];
      io.writeLine('');
      io.writeLine('#' + i + '> Client: ' + ticket.clientName + ' @ ' + ticket.realm);
      io.writeLine('     Server: ' + ticket.serverName + ' @ ' + ticket.realm);
      io.writeLine('KerbTicket Encryption Type: ' + kerberosEtypeName(ticket.encryptionType));
      io.writeLine('Session Key Type: ' + kerberosEtypeName(ticket.sessionKeyType));
      io.writeLine('Ticket Flags: ' + ticket.ticketFlags);
      io.writeLine('Start Time: ' + ticket.startTime);
      io.writeLine('End Time:   ' + ticket.endTime);
      if (ticket.renewTill) io.writeLine('Renew Time: ' + ticket.renewTill);
    }
  }
  defineNative('kinit', async (argv, io) => {
    if (kerberosUnavailable(io, 'kinit')) return 1;
    if (argv.length === 1 && /^\/?\?$/.test(argv[0])) {
      io.writeLine(kerberosUsage);
      return 0;
    }
    if (argv.length !== 1 || !argv[0] || /^[-/]/.test(argv[0])) {
      io.writeLine('Usage: kinit <sAMAccountName>\nType "kinit /?" for help.');
      return 1;
    }
    const principal = argv[0].trim();
    let password = await io.readLine({ prompt: 'Password for ' + principal + ':', secure: true });
    if (password == null) return 1;
    let result;
    try {
      result = await WS.protocol.kerberos.kinit(principal, password);
    } catch (cause) {
      const error = cause instanceof Error ? cause.message : 'The KDC request failed.';
      io.writeLine('kinit: ' + error);
      password = '';
      return 1;
    }
    password = '';
    if (!result || !result.principalName || !result.tickets?.some(ticket => ticket.kind === 'TGT')) {
      io.writeLine('kinit: The KDC did not create a Ticket-Granting Ticket.');
      return 1;
    }
    io.writeLine('A Ticket-Granting Ticket has been acquired for ' + result.principalName + ' @ ' + result.realm + '.');
    io.writeLine('Use "klist" to display the current ticket cache.');
    return 0;
  });
  defineNative('klist', async (argv, io) => {
    const klistIdentity = (io.session && io.session.identity) || WS.session;
    if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('klist', argv.join(' ') || '(none)', true, klistIdentity, {});
    if (kerberosUnavailable(io, 'klist')) return 1;
    if (argv.length === 1 && /^\/?\?$/.test(argv[0])) {
      io.writeLine(kerberosUsage);
      return 0;
    }
    if (!argv.length) {
      try {
        writeKerberosCache(io, await WS.protocol.kerberos.listCache());
        return 0;
      } catch (cause) {
        io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : 'The ticket cache could not be read.'));
        return 1;
      }
    }
    const action = String(argv[0]).toLowerCase();
    if (action === 'purge' && argv.length === 1) {
      try {
        const result = await WS.protocol.kerberos.purgeCache();
        io.writeLine('Ticket(s) purged: ' + (result?.purged || 0));
        return 0;
      } catch (cause) {
        io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : 'The ticket cache could not be purged.'));
        return 1;
      }
    }
    if (action === 'get' && argv.length === 2) {
      try {
        const result = await WS.protocol.kerberos.getServiceTicket(argv[1]);
        writeKerberosCache(io, result);
        if (!result?.tickets?.some(ticket => ticket.kind === 'Service'
          && ticket.serverName.toLowerCase() === argv[1].toLowerCase())) {
          io.writeLine('ERROR: The requested service ticket was not cached.');
          return 1;
        }
        io.writeLine('A service ticket for ' + argv[1] + ' has been retrieved successfully.');
        return 0;
      } catch (cause) {
        io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : 'The service ticket could not be retrieved.'));
        return 1;
      }
    }
    if (action === 'sessions' && argv.length === 1) {
      if (!WS.protocol?.lsass) {
        io.writeLine('ERROR: LSASS session enumeration is unavailable.');
        return 1;
      }
      try {
        const result = await WS.protocol.lsass.listSessions();
        const sessions = Array.isArray(result?.sessions) ? result.sessions : [];
        const current = await WS.protocol.lsass.currentSession();
        io.writeLine('');
        io.writeLine('Current LogonId is 0:' + (current?.session?.logonId || '0x0'));
        io.writeLine('Targeted LogonId is 0:0x0');
        io.writeLine('');
        io.writeLine(`Logon sessions (${sessions.length}):`);
        sessions.forEach((s, idx) => {
          io.writeLine(`[${idx}] Session ${s.sessionId} 0:${s.logonId} ${s.domain}\\${s.username} ${s.authPackage}:${s.logonType}`);
        });
        return 0;
      } catch (cause) {
        io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : 'Unable to query LSASS logon sessions.'));
        return 1;
      }
    }
    io.writeLine(kerberosUsage);
    return 1;
  });

  defineNative('quser', async (argv, io) => {
    const a = argv.map(lc);
    if (a.includes('/?') || a.includes('-?')) {
      io.writeLine('\nDisplay information about users logged on to the system.\n\nQUSER\n');
      return 0;
    }
    let rows = [];
    if ((WS.protocol?.lsass)) {
      try {
        const res = await WS.protocol.lsass.listSessions();
        rows = (res?.sessions || [])
          .filter(s => s.logonId !== '0x3e7' && s.logonType === 'Interactive')
          .map(s => ({
            user: s.username,
            sessionName: s.sessionId === 1 ? 'console' : 'rdp-tcp#' + s.sessionId,
            id: String(s.sessionId),
            state: s.state || 'Active',
            idle: '.',
            logonTime: new Date(s.logonTime).toLocaleString()
          }));
      } catch (cause) {
        io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : 'Unable to query user sessions.'));
        return 1;
      }
    } else if (WS.session?.loggedIn) {
      rows = [{
        user: WS.session.user || 'Administrator',
        sessionName: 'console',
        id: '1',
        state: 'Active',
        idle: '.',
        logonTime: WS.session.logonTime ? new Date(WS.session.logonTime).toLocaleString() : ''
      }];
    }
    if (WS.sec && WS.sec.rdpSessions) {
      for (const r of WS.sec.rdpSessions()) {
        if (rows.some(x => x.id === String(r.sessionId))) continue;
        rows.push({ user: r.userName, sessionName: r.sessionName, id: String(r.sessionId),
          state: r.state === 'Active' ? 'Active' : 'Disc', idle: '.',
          logonTime: new Date(r.logonTime).toLocaleString() });
      }
    }
    if (WS.remote && WS.remote.rdpSessions) {
      for (const r of WS.remote.rdpSessions()) {
        if (rows.some(x => x.id === String(r.sessionId)
          && x.user.toLowerCase() === String(r.userName).toLowerCase())) continue;
        rows.push({ user: r.userName, sessionName: 'rdp-tcp#' + r.sessionId,
          id: String(r.sessionId),
          state: r.state === 'Active' ? 'Active' : 'Disc', idle: '.',
          logonTime: r.logonTime ? new Date(r.logonTime).toLocaleString() : '' });
      }
    }
    if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('query-user', 'quser', true,
      (io.session && io.session.identity) || WS.session,
      { sessions: rows.map(r => ({ user: r.user, sessionName: r.sessionName, id: r.id, state: r.state })) });
    if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('query-user', 'quser', true,
      (io.session && io.session.identity) || WS.session,
      { sessions: rows.map(r => ({ user: r.user, sessionName: r.sessionName, id: r.id, state: r.state })) });
    if (WS.remote) WS.remote.record('query-user', 'quser', true, (io.session && io.session.identity) || WS.session, { sessions: rows.map(r => ({ user: r.user, sessionName: r.sessionName, id: r.id, state: r.state })) });
    if (!rows.length) {
      io.writeLine('No User exists for *');
      return 1;
    }
    io.writeLine(' USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME');
    for (const r of rows) {
      io.writeLine(
        ('>' + r.user).padEnd(22) + ' ' +
        r.sessionName.padEnd(18) + ' ' +
        r.id.padEnd(3) + ' ' +
        r.state.padEnd(7) + ' ' +
        r.idle.padEnd(10) + ' ' +
        r.logonTime
      );
    }
    return 0;
  });

  defineNative('query', async (argv, io) => {
    const sub = lc(argv[0] || '');
    if (sub === 'user') {
      const q = WS.term.native('quser');
      return q.run(argv.slice(1), io);
    }
    if (sub !== 'session') {
      io.writeLine('QUERY { PROCESS | SESSION | TERMSERVER | USER }');
      return 1;
    }
    const user = (io.session && io.session.identity && io.session.identity.principalName)
      || (WS.session && WS.session.user) || 'Administrator';
    io.writeLine(' SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE');
    io.writeLine(' services                                    0  Disc');
    io.writeLine('>console           ' + String(user).padEnd(24) + ' 1  Active');
    if (WS.sec && WS.sec.rdpSessions) for (const r of WS.sec.rdpSessions())
      io.writeLine(' ' + r.sessionName.padEnd(18) + ' ' + String(r.userName).padEnd(24) + ' '
        + String(r.sessionId).padEnd(3) + ' ' + (r.state === 'Active' ? 'Active' : 'Disc'));
    if (WS.remote && WS.remote.rdpSessions) for (const r of WS.remote.rdpSessions())
      io.writeLine(' ' + ('rdp-tcp#' + r.sessionId).padEnd(18) + ' '
        + String(r.userName).padEnd(24) + ' '
        + String(r.sessionId).padEnd(3) + ' ' + (r.state === 'Active' ? 'Active' : 'Disc'));
    if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('query-session', 'query session', true,
      (io.session && io.session.identity) || WS.session, {});
    if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('query-session', 'query session', true,
      (io.session && io.session.identity) || WS.session, {});
    if (WS.remote) WS.remote.record('query-session', 'query session', true, (io.session && io.session.identity) || WS.session, {});
    if (WS.sec && WS.sec.recordTokenQuery) WS.sec.recordTokenQuery('query-session', 'query session',
      (io.session && io.session.identity) || WS.session);
    return 0;
  });

  /* ================================================================ hostname / whoami / systeminfo */
  defineNative('hostname', (argv, io) => { const id = (io.session && io.session.identity) || WS.session; if (WS.remote) WS.remote.record('hostname', WS.sys.name, true, id, {}); if (WS.sys.recordQuery) WS.sys.recordQuery('hostname', WS.sys.name, id); if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('hostname', WS.sys.name, true, id, {}); io.writeLine(WS.sys.name); return 0; });
  const logonGroupNames = new Map([
    ['S-1-1-0', 'Everyone'],
    ['S-1-2-0', 'LOCAL'],
    ['S-1-2-1', 'CONSOLE LOGON'],
    ['S-1-5-2', 'NT AUTHORITY\\NETWORK'],
    ['S-1-5-3', 'NT AUTHORITY\\BATCH'],
    ['S-1-5-4', 'NT AUTHORITY\\INTERACTIVE'],
    ['S-1-5-6', 'NT AUTHORITY\\SERVICE'],
    ['S-1-5-11', 'NT AUTHORITY\\Authenticated Users'],
    ['S-1-5-14', 'NT AUTHORITY\\REMOTE INTERACTIVE LOGON'],
    ['S-1-5-15', 'NT AUTHORITY\\This Organization'],
    ['S-1-5-113', 'NT AUTHORITY\\Local account'],
    ['S-1-5-114', 'NT AUTHORITY\\Local account and member of Administrators group'],
    ['S-1-5-64-10', 'NT AUTHORITY\\NTLM Authentication']
  ]);
  defineNative('whoami', async (argv, io) => {
    const a = argv.map(lc);
    // A runas window carries its own logon identity; the desktop session is the default.
    const identity = (io.session && io.session.identity) || WS.session;
    if (WS.sys.recordQuery) WS.sys.recordQuery('whoami', argv.join(' '), identity);
    if (WS.sec && WS.sec.recordTokenQuery) WS.sec.recordTokenQuery('whoami', argv.join(' ') || '(none)', identity);
    if (WS.sec && WS.sec.recordPrivilegeQuery) WS.sec.recordPrivilegeQuery('whoami', argv.join(' ') || '(none)', identity);
    if (WS.fs && WS.fs.recordMic) WS.fs.recordMic('whoami', argv.join(' ') || '(none)', true);
    // Lab 15-18 checkers bind whoami evidence in their own audits;
    // each recorder is lab-gated, so this is a no-op elsewhere.
    for (const rec of ['recordSd', 'recordDacl', 'recordSacl', 'recordInherit'])
      if (WS.fs && WS.fs[rec]) WS.fs[rec]('whoami', argv.join(' ') || '(none)', true, {}, identity);
    if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('whoami', argv.join(' ') || '(none)', true, identity);
    if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('whoami', argv.join(' ') || '(none)', true, identity,
      { logonType: identity.logonType || 2, logonTypeName: identity.logonTypeName || 'Interactive',
        outboundUserName: identity.outboundUserName || null });
    if (WS.sec && WS.sec.recordImpersonation) WS.sec.recordImpersonation('whoami', argv.join(' ') || '(none)', true, identity);
    if (WS.remote) WS.remote.record('whoami', argv.join(' ') || '(none)', true, identity, { logonType: identity.logonType || 2, sessionId: identity.sessionId ?? null });
    if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('whoami', argv.join(' ') || '(none)', true, identity,
      { logonType: identity.logonType || 2, logonTypeName: identity.logonTypeName || 'Interactive',
        outboundUserName: identity.outboundUserName || null, pid: io.session && io.session.pid || null });
    if (WS.sam && WS.sam.note) WS.sam.note('whoami', argv.join(' ') || '(none)', true,
      { principalName: identity.principalName || identity.user || null,
        principalSid: identity.principalSid || null });
    const writePrivilegeBlock = token => {
      if (!token || !Array.isArray(token.privileges)) {
        io.writeLine('ERROR: The current logon token privilege list is unavailable.');
        return 1;
      }
      const rows = token.privileges.map(privilege => [
        String(privilege.name || ''),
        String(privilege.description || privilege.name || ''),
        privilege.enabled === true ? 'Enabled' : 'Disabled'
      ]);
      const nameWidth = Math.max('Privilege Name'.length, ...rows.map(row => row[0].length));
      const descriptionWidth = Math.max('Description'.length, ...rows.map(row => row[1].length));
      io.writeLine('\nPRIVILEGES INFORMATION\n----------------------\n');
      io.writeLine('Privilege Name'.padEnd(nameWidth) + ' ' + 'Description'.padEnd(descriptionWidth) + ' State');
      io.writeLine('='.repeat(nameWidth) + ' ' + '='.repeat(descriptionWidth) + ' ========');
      for (const [name, description, state] of rows) {
        io.writeLine(name.padEnd(nameWidth) + ' ' + description.padEnd(descriptionWidth) + ' ' + state);
      }
      return 0;
    };
    if (a.length === 1 && a[0] === '/logonid') {
      const id = identity && identity.authenticationId;
      if (!identity?.loggedIn || !id || !Number.isSafeInteger(id.lowPart) || !Number.isSafeInteger(id.highPart)) {
        io.writeLine('ERROR: The current logon session ID is unavailable.');
        return 1;
      }
      // Real whoami /logonid prints the logon SID S-1-5-5-<high>-<low>.
      io.writeLine('S-1-5-5-' + (id.highPart >>> 0) + '-' + (id.lowPart >>> 0));
      return 0;
    }
    const writeHostedUser = (withHeader) => {
      const authority = identity?.accountAuthority === 'domain' ? identity.domainNetbiosName || identity.domain
        : identity?.accountAuthority === 'local' ? WS.sys.name : null;
      if (!identity?.loggedIn || !identity.principalName || !identity.principalSid || !authority) {
        io.writeLine('ERROR: The current Hosted logon identity is unavailable.');
        return 1;
      }
      const account = (authority + '\\' + identity.principalName).toLowerCase();
      const sid = identity.principalSid;
      if (withHeader) {
        const width = Math.max(account.length, 'User Name'.length);
        io.writeLine('\nUSER INFORMATION\n----------------\n');
        io.writeLine('User Name'.padEnd(width) + ' SID');
        io.writeLine('='.repeat(width) + ' ' + '='.repeat(sid.length));
        io.writeLine(account.padEnd(width) + ' ' + sid);
      } else {
        io.writeLine(account);
      }
      return 0;
    };
    const writeHostedGroups = async () => {
      const token = identity?.uac?.currentToken;
      if (!identity?.loggedIn || !token) {
        io.writeLine('ERROR: The current Hosted logon token is unavailable.');
        return 1;
      }
      // Real whoami /groups (and /all) filters the logon SID group out of
      // GROUP INFORMATION even though the token carries it; whoami
      // /logonid is the separate display path. Token stays untouched.
      const groups = new Map(token.groups
        .filter(group => !/^S-1-5-5-\d+-\d+$/.test(group.sid))
        .map(group => [group.sid, group.attributes]));
      const sids = [...groups.keys()];
      const domainLogon = identity.accountAuthority === 'domain';
      const localGroups = new Map(WS.sys.isDC() ? [] : WS.sam.groups().map(group => [
        group.sid, (group.builtin ? 'BUILTIN' : WS.sys.name) + '\\' + group.name
      ]));
      const rows = await Promise.all(sids.map(async sid => {
        let name = logonGroupNames.get(sid) || localGroups.get(sid);
        if (!name && domainLogon && WS.directory?.findIdentity) {
          try {
            const group = await WS.directory.findIdentity(sid, 'group');
            const groupName = group && (WS.directory.attribute(group, 'sAMAccountName')[0] || group.name);
            const authority = /^S-1-5-32-\d+$/.test(sid) ? 'BUILTIN' : identity.domainNetbiosName || identity.domain;
            if (groupName && authority) name = authority + '\\' + groupName;
          } catch (_) {
            // Deleted groups and unavailable DCs must not hide captured SIDs.
          }
        }
        return [name || '(unresolved)', sid];
      }));
      const integrityLevel = token.integrityLevel;
      const integrityName = 'Mandatory Label\\' + integrityLevel + ' Mandatory Level';
      const integritySid = token.integritySid;
      const width = Math.max('Group Name'.length, integrityName.length, ...rows.map(([name]) => name.length));
      const sidWidth = Math.max('SID'.length, integritySid.length, ...sids.map(sid => sid.length));
      const typeOf = (name, sid) => logonGroupNames.has(sid) ? 'Well-known group'
        : /^BUILTIN\\/.test(name) || localGroups.has(sid) ? 'Alias' : 'Group';
      io.writeLine('\nGROUP INFORMATION\n-----------------\n');
      io.writeLine('Group Name'.padEnd(width) + ' Type'.padEnd(17) + ' SID'.padEnd(sidWidth + 2) + ' Attributes');
      io.writeLine('='.repeat(width) + ' ' + '='.repeat(16) + ' ' + '='.repeat(sidWidth) + ' ' + '='.repeat(54));
      for (const [name, sid] of rows) {
        const attrs = groups.get(sid);
        const attributes = attrs & 0x10 ? 'Group used for deny only'
          : [[1, 'Mandatory group'], [2, 'Enabled by default'], [4, 'Enabled group']]
            .filter(([mask]) => attrs & mask).map(([, label]) => label).join(', ');
        io.writeLine(name.padEnd(width) + ' ' + typeOf(name, sid).padEnd(16) + ' ' + sid.padEnd(sidWidth) + ' ' + attributes);
      }
      // Real whoami leaves the mandatory label's Attributes column blank.
      io.writeLine(integrityName.padEnd(width) + ' ' + 'Label'.padEnd(16) + ' ' + integritySid);
      return 0;
    };
    const writeHostedPriv = () => {
      const token = identity && identity.uac && identity.uac.currentToken;
      if (!identity?.loggedIn || !token || !Array.isArray(token.privileges)) {
        io.writeLine('ERROR: The current Hosted logon token privilege list is unavailable.');
        return 1;
      }
      return writePrivilegeBlock(token);
    };
    if ((a.length === 1) && a[0] === '/claims') {
      io.writeLine('\nCLAIMS INFORMATION\n------------------\n');
      io.writeLine('No claims are present in the current access token.');
      return 0;
    }
    if ((a.length === 1) && a[0] === '/priv') {
      return writeHostedPriv();
    }
    if ((a.length === 1) && a[0] === '/groups') {
      return await writeHostedGroups();
    }
    if (((!a.length || a.length === 1 && a[0] === '/user'))) {
      return writeHostedUser(a.length > 0);
    }
    if ((a.length === 1) && a[0] === '/all') {
      const u = writeHostedUser(true);
      if (u !== 0) return u;
      const g = await writeHostedGroups();
      if (g !== 0) return g;
      return writeHostedPriv();
    }
    return unsupportedDomainTool(io, 'whoami ' + argv.join(' '));
  });

  /* ================================================================ icacls / runas */
  // icacls rights spec -> stored ACE rights. A single basic bundle
  // (F/M/RX/R/W) stays a bundle; advanced codes (WD write data, AD
  // append data, RD read data, X execute, DE delete, DC delete child,
  // WO write owner, WDAC write DACL, ...) are preserved exactly as a
  // comma list, never rounded up to the nearest bundle: /deny
  // bob:(WD,AD) denies write-data/append only, not all of Write.
  const icaclsRightsBundle = spec => {
    const parts = spec.toUpperCase().split(',').map(x => x.trim()).filter(Boolean);
    if (parts.length === 1 && /^(F|M|RX|R|W)$/.test(parts[0])) return parts[0];
    const BUNDLE_CODES = { F: ['RD', 'WD', 'AD', 'REA', 'WEA', 'X', 'DC', 'RA', 'WA', 'DE', 'RC', 'WDAC', 'WO'],
      M: ['RD', 'WD', 'AD', 'REA', 'WEA', 'X', 'DC', 'RA', 'WA', 'DE', 'RC'],
      RX: ['RD', 'REA', 'X', 'RA', 'RC'], R: ['RD', 'REA', 'RA', 'RC'],
      W: ['WD', 'AD', 'WEA', 'WA', 'RC'] };
    const SPECIAL = ['RD', 'WD', 'AD', 'REA', 'WEA', 'X', 'DC', 'RA', 'WA', 'DE', 'RC', 'WDAC', 'WO'];
    const codes = [];
    for (const part of parts) {
      if (BUNDLE_CODES[part]) codes.push(...BUNDLE_CODES[part]);
      else if (SPECIAL.includes(part)) codes.push(part);
      else return null;
    }
    return [...new Set(codes)].join(',');
  };
  const icaclsRightsText = ace => `${ace.inherited ? '(I)' : ''}${ace.oi ? '(OI)' : ''}${ace.ci ? '(CI)' : ''}${ace.np ? '(NP)' : ''}${ace.io ? '(IO)' : ''}(${ace.rights})`;
  defineNative('icacls', async (argv, io) => {
    const args = argv.slice();
    const path = args.find(a => !a.startsWith('/'));
    if (!path) { io.writeLine('Invalid parameter.'); return 1; }
    const opts = args.filter(a => a.startsWith('/')).map(lc);
    const grants = [], denies = [], removes = [];
    for (let i = 0; i < args.length; i++) {
      const opt = lc(args[i]);
      const collect = list => {
        for (let j = i + 1; j < args.length && !args[j].startsWith('/'); j++)
          list.push({ spec: args[j], replace: opt.endsWith(':r'), kind: opt.endsWith(':g') ? 'allow' : opt.endsWith(':d') ? 'deny' : null });
      };
      if (opt.startsWith('/grant')) collect(grants);
      else if (opt.startsWith('/deny')) collect(denies);
      else if (opt.startsWith('/remove')) collect(removes);
    }
    const resolveSid = async name => {
      if (name.startsWith('*')) return name.slice(1);
      await WS.sam.refresh();
      return WS.sam.principalSid(name.replace(/^BUILTIN\\/i, ''));
    };
    const full = WS.fs.full(path, io.cwd);
    recordQuery(io, 'icacls', full + (opts.length ? '|' + opts.join(' ') : ''));
    // Real icacls has /inheritance:e|d|r only; /inheritancelevel and
    // other unknown switches are an invalid parameter, as on Windows.
    const knownOpt = o => /^\/(grant|deny|remove)(:[rgd])?$/.test(o)
      || ['/inheritance:e', '/inheritance:d', '/inheritance:r', '/reset',
        '/verify', '/t', '/c', '/l', '/q', '/setintegritylevel'].includes(o);
    const unmodelled = ['/save', '/restore', '/findsid', '/setowner', '/substitute'];
    if (opts.some(o => unmodelled.includes(o))) {
      io.writeLine('NotSupported: that icacls switch is not modelled in WinLab.');
      return 1;
    }
    if (opts.some(o => !knownOpt(o))) { io.writeLine('Invalid parameter.'); return 1; }
    try {
      if (opts.includes('/inheritance:r')) WS.fs.setInheritance(path, io.cwd, 'disable-remove');
      if (opts.includes('/inheritance:d')) WS.fs.setInheritance(path, io.cwd, 'disable-convert');
      if (opts.includes('/inheritance:e')) WS.fs.setInheritance(path, io.cwd, 'enable');
      for (const { list, apply } of [
        { list: grants, apply: WS.fs.grantAccess },
        { list: denies, apply: WS.fs.denyAccess }
      ]) {
        for (const { spec, replace } of list) {
          const m = spec.match(/^(\*?[^:]+):(\((?:OI|CI|IO|NP)\))*\(?([A-Za-z,]+)\)?$/);
          const rights = m && icaclsRightsBundle(m[3]);
          if (!m || !rights) { io.writeLine(`${spec}: The parameter is incorrect.`); return 1; }
          const sid = await resolveSid(m[1]);
          if (!sid) { io.writeLine(`${m[1]}: No mapping between account names and security IDs was done.`); return 1; }
          const flags = spec.slice(spec.indexOf(':'));
          apply(path, io.cwd, sid, rights, /\(OI\)/.test(flags), /\(CI\)/.test(flags), replace, /\(IO\)/.test(flags), /\(NP\)/.test(flags));
        }
      }
      for (const { spec, kind } of removes) {
        const sid = await resolveSid(spec);
        if (!sid) { io.writeLine(`${spec}: No mapping between account names and security IDs was done.`); return 1; }
        WS.fs.removeAccess(path, io.cwd, sid, kind);
      }
      if (opts.includes('/reset')) WS.fs.resetSecurity(path, io.cwd);
      const ilIdx = args.findIndex(a => lc(a) === '/setintegritylevel');
      if (ilIdx >= 0) {
        const spec = String(args[ilIdx + 1] || '').toUpperCase();
        const level = { L: 'Low', M: 'Medium', H: 'High' }[
          spec.replace(/\((OI|CI|IO|NP)\)/g, '').replace(/:.*$/, '')];
        if (!level) { io.writeLine('Invalid parameter.'); return 1; }
        WS.fs.setIntegrityLevel(path, io.cwd, level,
          { oi: /\(OI\)/.test(spec), ci: /\(CI\)/.test(spec) });
      }
    } catch (e) {
      if (e instanceof WS.fs.Error) {
        io.writeLine(e.code === 'AccessDenied' ? `${full}: Access is denied.` : `${full}: The system cannot find the file specified.`);
        io.writeLine('Successfully processed 0 files; Failed processing 1 files');
        return 1;
      }
      throw e;
    }
    if (opts.includes('/verify')) {
      // icacls /verify: report non-canonical ACLs (explicit deny,
      // explicit allow, inherited deny, inherited allow is canonical).
      const targets = [full];
      if (opts.includes('/t')) {
        const walkDir = dir => {
          let entries = [];
          try { entries = WS.fs.list(dir); } catch (e) { return; }
          for (const e of entries) {
            const child = dir.replace(/\\$/, '') + '\\' + e.name;
            targets.push(child);
            if (e.type === 'dir') walkDir(child);
          }
        };
        walkDir(full);
      }
      let bad = 0;
      for (const t of targets) {
        try {
          const sec = WS.fs.getSecurity(t);
          if (!WS.fs.isCanonical(sec.aces)) { io.writeLine(t + ': ACL is not in canonical order.'); bad++; }
        } catch (e) { /* unreadable descriptor: verify reports nothing for it */ }
      }
      if (WS.fs.recordDacl) WS.fs.recordDacl('icacls-verify', full, bad === 0);
      io.writeLine(`Successfully processed ${targets.length} files; Failed processing 0 files`);
      return 0;
    }
    if (opts.length || grants.length) {
      if (WS.fs.recordDacl && /WinLab-DACL/i.test(full))
        WS.fs.recordDacl('icacls-edit', full, true);
      io.writeLine(`processed file: ${full}`);
      io.writeLine('Successfully processed 1 files; Failed processing 0 files');
      return 0;
    }
    let security;
    try { security = WS.fs.getSecurity(path, io.cwd); }
    catch (e) {
      if (e instanceof WS.fs.Error) { io.writeLine(e.code === 'AccessDenied' ? `${full}: Access is denied.` : `${full}: The system cannot find the file specified.`); return 1; }
      throw e;
    }
    const lines = security.aces.map(ace =>
      `${WS.fs.sidName(ace.sid)}:${ace.type === 'deny' ? '(DENY)' : ''}${icaclsRightsText(ace)}`);
    if (security.integrity) {
      const policy = security.integrityPolicy == null ? 1 : security.integrityPolicy;
      const policyText = [policy & 1 ? 'NW' : '', policy & 2 ? 'NR' : '', policy & 4 ? 'NX' : '']
        .filter(Boolean).join(',');
      lines.push('Mandatory Label\\' + security.integrity + ' Mandatory Level:(' + policyText + ')');
    }
    io.writeLine(full + ' ' + (lines[0] || ''));
    for (const line of lines.slice(1)) io.writeLine(' '.repeat(full.length + 1) + line);
    io.writeLine('');
    io.writeLine('Successfully processed 1 files; Failed processing 0 files');
    return 0;
  });

  defineNative('runas', async (argv, io) => {
    let user = null, program = null, netonly = false;
    for (const arg of argv) {
      const opt = lc(arg);
      if (opt.startsWith('/user:')) user = arg.slice(6);
      else if (opt === '/netonly') netonly = true;
      else if (['/profile', '/noprofile', '/env'].includes(opt)) { /* accepted, no state change */ }
      else if (opt === '/savecred') { io.writeLine('RUNAS ERROR: /savecred is not supported in WinLab.'); return 1; }
      else if (arg.startsWith('/')) { io.writeLine(`RUNAS ERROR: Invalid option: ${arg}`); return 1; }
      else program = arg;
    }
    if (!user || !program) {
      io.writeLine('RUNAS USAGE:');
      io.writeLine('RUNAS [ [/noprofile | /profile] [/env] [/savecred | /netonly] ] /user:<UserName> program');
      return 1;
    }
    const name = user.includes('\\') ? user.split('\\').pop() : user;
    const password = await io.readLine({ prompt: `Enter the password for ${user}:`, secure: true });
    if (password == null) return 1;
    io.writeLine(`Attempting to start ${program} as user "${user}" ...`);
    const caller = (io.session && io.session.identity) || WS.session;
    const seclogon = WS.svc && WS.svc.get ? WS.svc.get('seclogon') : null;
    if (seclogon && /disabled/i.test(seclogon.startType || '')) {
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('runas', name, false, caller,
        { code: 'SECLOGON_DISABLED', targetName: name, tokenIssued: false });
      io.writeLine(`RUNAS ERROR: Unable to run - ${program}`);
      io.writeLine('1058: The service cannot be started, either because it is disabled or because it has no enabled devices associated with it.');
      return 1;
    }
    if (seclogon && seclogon.status !== 'Running' && WS.svc.start) WS.svc.start('seclogon');
    if (netonly) {
      // NewCredentials (9): local identity stays the caller; the
      // outbound credential is not verified until a network access.
      const response = WS.sec.newCredentialsLogon({ username: name, password, caller,
        explicitProcessId: io.session && io.session.pid ? '0x' + io.session.pid.toString(16) : undefined });
      const identity = response.identity;
      const kind = /powershell/i.test(program) ? 'ps' : 'cmd';
      const appId = kind === 'ps' ? 'powershell' : 'cmd';
      const titleMatch = /\/k\s+title\s+(.+)$/i.exec(program);
      if (WS.apps.get(appId)) WS.apps.launch(appId, { identity, profile: kind, cmdLine: program,
        title: titleMatch ? titleMatch[1].trim() : undefined,
        parentPid: io.session && io.session.pid ? io.session.pid : undefined });
      else { io.writeLine(`RUNAS ERROR: Unable to run - ${program}`); return 1; }
      return 0;
    }
    const response = WS.context && ['windows-logon-types', 'windows-logon-session'].includes(WS.context.labId)
      ? await WS.sec.logonTypeLogon({ username: name, password, caller, typeName: 'Interactive',
          packageName: 'Negotiate', logonProcess: 'seclogon',
          processName: 'C:\\Windows\\System32\\svchost.exe', desktop: true,
          explicitCredentials: true,
          explicitProcessId: io.session && io.session.pid ? '0x' + io.session.pid.toString(16) : undefined,
          source: 'runas', related: { program } })
      : await WS.sec.lsaLogon({ username: name, password, caller,
          packageName: 'Negotiate', logonProcess: 'seclogon',
          explicitCredentials: true,
          explicitProcessId: io.session && io.session.pid ? '0x' + io.session.pid.toString(16) : undefined });
    if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('runas', name, response.ok,
      response.ok ? response.identity : caller,
      { code: response.ok ? null : response.code, targetName: name,
        targetSid: response.ok ? response.identity.principalSid : null,
        logonType: 2, logonTypeName: 'Interactive', tokenIssued: !!response.ok,
        callerName: caller.principalName || caller.user || null,
        callerAuthenticationId: caller.authenticationId || null });
    if (!response.ok) {
      const disabled = response.code === 'ACCOUNT_DISABLED';
      const denied = response.code === 'LogonTypeDenied' || response.code === 'LogonTypeNotAllowed';
      if (WS.sam && WS.sam.note) WS.sam.note('runas', name, false,
        { code: disabled ? 'ACCOUNT_DISABLED' : denied ? 'LOGON_TYPE_DENIED' : 'INVALID_CREDENTIALS' });
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('runas', name, false, caller,
        { code: response.code, targetName: name, tokenIssued: false });
      io.writeLine(`RUNAS ERROR: Unable to run - ${program}`);
      io.writeLine(disabled
        ? '1331: This user can\'t sign in because this account is currently disabled.'
        : denied ? '1385: The user has not been granted the requested logon type at this computer.'
        : '1326: The user name or password is incorrect.');
      return 1;
    }
    const identity = response.identity;
    if (WS.sam && WS.sam.note) WS.sam.note('runas', name, true,
      { targetSid: identity.principalSid });
    if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('runas', name, true, identity,
      { targetName: identity.principalName, targetSid: identity.principalSid,
        tokenIssued: true, callerName: caller.principalName || caller.user || null,
        callerAuthenticationId: caller.authenticationId || null });
    const kind = /powershell/i.test(program) ? 'ps' : 'cmd';
    const appId = kind === 'ps' ? 'powershell' : 'cmd';
    const titleMatch = /\/k\s+title\s+(.+)$/i.exec(program);
    if (WS.apps.get(appId)) WS.apps.launch(appId, { identity, profile: kind, cmdLine: program,
      title: titleMatch ? titleMatch[1].trim() : undefined,
      parentPid: io.session && io.session.pid ? io.session.pid : undefined });
    else { if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('process-launch', program, false, identity, { code: 'ProgramNotFound', authenticationSucceeded: true }); io.writeLine(`RUNAS ERROR: Unable to run - ${program}`); return 1; }
    if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('process-launch', program, true, identity, { authenticationSucceeded: true });
    return 0;
  });

  defineNative('logoff', async (argv, io) => {
    const identity = (io.session && io.session.identity) || WS.session;
    if (!WS.sec || !WS.sec.logoffCurrentSession) { io.writeLine('logoff is not supported in WinLab.'); return 1; }
    const r = WS.sec.logoffCurrentSession(identity);
    if (!r.ok) {
      io.writeLine('This window is not a secondary logon session; use the Start menu to sign out of the desktop session.');
      return 1;
    }
    const auth = identity.authenticationId;
    setTimeout(() => {
      for (const w of (WS.wm && WS.wm.windows || []).slice()) {
        const wid = w.identity;
        if (wid && wid.authenticationId && auth
          && wid.authenticationId.lowPart === auth.lowPart
          && wid.authenticationId.highPart === auth.highPart) w.close();
      }
    }, 50);
    return 0;
  });

  defineNative('systeminfo', async (argv, io) => {
    io.write('Loading Operating System Information ...');
    await io.wait(500);
    io.write('\r' + ' '.repeat(42) + '\r');
    const s = WS.sys.view(); const inf = WS.sys.info();
    if (WS.sys.recordQuery) WS.sys.recordQuery('systeminfo', inf.caption, (io.session && io.session.identity) || WS.session);
    const a = WS.net.adapter();
    const row = (k, v) => io.writeLine(`${(k + ':').padEnd(27)}${v}`);
    io.writeLine('');
    row('Host Name', s.computerName);
    row('OS Name', inf.caption);
    row('OS Version', `${inf.version} N/A Build ${inf.buildNumber}`);
    row('OS Manufacturer', 'Microsoft Corporation');
    row('OS Configuration', inf.domainRole.replace(/([a-z])([A-Z])/g, '$1 $2'));
    row('OS Build Type', 'Multiprocessor Free');
    row('Registered Owner', 'Windows User');
    row('Registered Organization', '');
    row('Product ID', inf.productId);
    row('Original Install Date', `${U.fmtDate(s.installDate)}, ${U.fmtTime(s.installDate, true)}`);
    row('System Boot Time', `${U.fmtDate(s.lastBoot || new Date())}, ${U.fmtTime(s.lastBoot || new Date(), true)}`);
    row('System Manufacturer', inf.manufacturer);
    row('System Model', inf.model);
    row('System Type', 'x64-based PC');
    row('Processor(s)', '1 Processor(s) Installed.');
    io.writeLine(' '.repeat(27) + `[01]: ${inf.processorCaption} GenuineIntel ~${inf.maxClockSpeed} Mhz`);
    row('BIOS Version', `${inf.biosManufacturer} ${inf.biosVersion}, 4/6/2022`);
    row('Windows Directory', 'C:\\Windows');
    row('System Directory', 'C:\\Windows\\system32');
    row('Boot Device', '\\Device\\HarddiskVolume1');
    row('System Locale', 'en-us;English (United States)');
    row('Input Locale', 'en-us;English (United States)');
    row('Time Zone', s.timeZone);
    row('Total Physical Memory', Math.round(inf.totalVisibleMemoryKB / 1024).toLocaleString('en-US') + ' MB');
    row('Available Physical Memory', '2,311 MB');
    row('Virtual Memory: Max Size', '5,503 MB');
    row('Virtual Memory: Available', '3,447 MB');
    row('Virtual Memory: In Use', '2,056 MB');
    row('Page File Location(s)', 'C:\\pagefile.sys');
    row('Domain', s.domain || s.workgroup);
    row('Logon Server', '\\\\' + s.computerName);
    const fixes = WS.wu.hotfixes();
    row('Hotfix(s)', `${fixes.length} Hotfix(s) Installed.`);
    io.writeLine(fixes.map((x, i) => ' '.repeat(27) + `[${String(i + 1).padStart(2, '0')}]: ${x.kb}`).join('\n'));
    row('Network Card(s)', '1 NIC(s) Installed.');
    io.writeLine(' '.repeat(27) + `[01]: ${a.description}`);
    io.writeLine(' '.repeat(33) + `Connection Name: ${a.name}`);
    io.writeLine(' '.repeat(33) + `DHCP Enabled:    ${a.dhcp ? 'Yes' : 'No'}`);
    if (a.dhcp && a.dhcpServer) io.writeLine(' '.repeat(33) + `DHCP Server:     ${a.dhcpServer}`);
    io.writeLine(' '.repeat(33) + 'IP address(es)');
    io.writeLine(' '.repeat(33) + `[01]: ${a.ip}`);
    io.writeLine(' '.repeat(33) + `[02]: ${a.linkLocal6.replace(/%\d+$/, '')}`);
    row('Hyper-V Requirements', 'A hypervisor has been detected. Features required for Hyper-V will not be displayed.');
    return 0;
  });

  /* ================================================================ gpupdate / shutdown / tasklist / dcdiag */
  defineNative('gpupdate', async (argv, io) => {
    const a = argv.map(x => lc(x).replace(/^-/, '/'));
    if (a.includes('/?')) {
      io.writeLine('Updates multiple Group Policy settings.\n\nGPUPDATE [/Target:{Computer | User}] [/Force] [/Wait:<value>]\n         [/Logoff] [/Boot] [/Sync]\n\nParameters:\n\nValue                     Description\n/Target:{Computer | User} Specifies that only User or only Computer\n                          policy settings are updated. By default,\n                          both User and Computer policy settings are\n                          updated.\n\n/Force                    Reapplies all policy settings. By default,\n                          only policy settings that have changed are\n                          applied.\n\n/Wait:{value}             Sets the number of seconds to wait for policy\n                          processing to finish before returning to the\n                          command prompt. The default value is 600 seconds.\n\n/Logoff                   Causes a logoff after the Group Policy settings\n                          have been updated.\n\n/Boot                     Causes a computer restart after the Group Policy\n                          settings are applied.\n\n/Sync                     Causes the next foreground policy application to\n                          be done synchronously.\n');
      return 0;
    }
    const bad = a.find(x => !/^\/(force|logoff|boot|sync|target:(computer|user)|wait:-?\d+)$/.test(x));
    if (bad) { io.writeLine(`\nERROR: Invalid argument/option - '${argv[a.indexOf(bad)]}'.\nType "GPUPDATE /?" for usage.\n`); return 1; }
    const tgt = (a.find(x => x.startsWith('/target:')) || '').slice(8) || 'both';
    io.writeLine('Updating policy...\n');
    {
      if (a.some(flag => ['/boot', '/logoff', '/sync'].includes(flag) || flag.startsWith('/wait:'))) {
        io.writeLine('Hosted gpupdate supports synchronous local policy refresh.');
        return 1;
      }
      try {
        const result = await WS.directory.refreshPolicies({ target: tgt, force: a.includes('/force') });
        let failed = false;
        for (const side of ['computer', 'user'].filter(side => tgt === 'both' || tgt === side)) {
          const policy = result[side];
          const label = side === 'computer' ? 'Computer' : 'User';
          if (policy?.ok) io.writeLine(label + ' Policy update has completed successfully.');
          else {
            failed = true;
            io.writeLine(label + ' policy could not be updated successfully. The following errors were encountered:');
            io.writeLine(policy?.reason || result.reason || 'No result returned.');
          }
        }
        recordQuery(io, 'gpupdate', '/target:' + tgt + (a.includes('/force') ? ' /force' : ''), !failed);
        return failed ? 1 : 0;
      } catch (error) {
        recordQuery(io, 'gpupdate', '/target:' + tgt, false);
        io.writeLine(error.message);
        return 1;
      }
    }

  });
  /* gpresult: the logged RSoP data (what the last policy processing applied), as /R, /V, /Z, /H or /X */
  const GPRESULT_HELP = '\nGPRESULT [/S system [/U username [/P [password]]]] [/SCOPE scope]\n           [/USER targetusername] [/R | /V | /Z] [(/X | /H) <filename> [/F]]\n\nDescription:\n    This command line tool displays the Resultant Set of Policy (RSoP)\n    information for a target user and computer.\n\nParameter List:\n    /S        system           Specifies the remote system to connect to.\n\n    /U        [domain\\]user    Specifies the user context under which the\n                               command should run.\n                               Can not be used with /X, /H.\n\n    /P        [password]       Specifies the password for the given user\n                               context. Prompts for input if omitted.\n                               Cannot be used with /X, /H.\n\n    /SCOPE    scope            Specifies whether the user or the\n                               computer settings need to be displayed.\n                               Valid values: "USER", "COMPUTER".\n\n    /USER     [domain\\]user    Specifies the user name for which the\n                               RSoP data is to be displayed.\n\n    /X        <filename>       Saves the report in XML format at the\n                               location and with the file name specified\n                               by the <filename> parameter.\n\n    /H        <filename>       Saves the report in HTML format at the\n                               location and with the file name specified by\n                               the <filename> parameter.\n\n    /F                         Forces Gpresult to overwrite the file name\n                               specified in the /X or /H command.\n\n    /R                         Displays RSoP summary data.\n\n    /V                         Specifies that verbose information should\n                               be displayed. Verbose information provides\n                               additional detailed settings that have\n                               been applied with a precedence of 1.\n\n    /Z                         Specifies that the super-verbose\n                               information should be displayed.\n\n    /?                         Displays this help message.\n\n\nExamples:\n    GPRESULT /R\n    GPRESULT /H GPReport.html\n    GPRESULT /USER targetusername /V\n    GPRESULT /S system /USER targetusername /SCOPE COMPUTER /Z\n    GPRESULT /S system /U username /P password /SCOPE USER /V\n';
  defineNative('gpresult', async (argv, io) => {
    const a = argv.map(x => lc(x).replace(/^-/, '/'));
    if (!a.length || a.includes('/?')) { io.writeLine(GPRESULT_HELP); return a.length ? 0 : 1; }
    const val = flag => { const i = a.indexOf(flag); return i >= 0 ? argv[i + 1] : null; };
    const scope = val('/scope');
    if (scope && !/^(user|computer)$/i.test(scope)) { io.writeLine(`ERROR: Invalid value for '/SCOPE' option.\nType "GPRESULT /?" for usage.`); return 1; }
    const sv = val('/s');
    if (sv && sv.split('.')[0].toLowerCase() !== WS.sys.name.toLowerCase() && sv.toLowerCase() !== 'localhost') { io.writeLine('ERROR: The RPC server is unavailable.'); return 1; }
    const who = val('/user');
    const sessionUser = (WS.session && WS.session.user) || 'Administrator';
    if (who && who.replace(/^[^\\]+\\/, '').toLowerCase() !== sessionUser.toLowerCase()) { io.writeLine(`\nINFO: The user "${who}" does not have RSoP data.\n`); return 1; }
    const rs = WS.gpo.loggedRsop();
    const out = { computer: scope && /^user$/i.test(scope) ? null : rs.computer, user: scope && /^computer$/i.test(scope) ? null : rs.user };
    const file = val('/h') || val('/x');
    if (file) {
      const xml = !!val('/x');
      let path;
      try { path = WS.fs.full(file, io.cwd); } catch (e) { io.writeLine('ERROR: The system cannot find the path specified.'); return 1; }
      if (WS.fs.exists(path) && !a.includes('/f')) { io.writeLine(`\nERROR: The file "${path}" already exists.\n`); return 1; }
      try { WS.fs.writeFile(path, xml ? WS.gpo.rsopXml(out) : WS.gpo.rsopHtml(out)); } catch (e) { io.writeLine('ERROR: The system cannot find the path specified.'); return 1; }
      return 0;
    }
    if (!a.some(x => /^\/(r|v|z)$/.test(x))) { io.writeLine('ERROR: Invalid Syntax.\nType "GPRESULT /?" for usage.'); return 1; }
    {
      for (const side of ['computer', 'user'].filter(side => !scope || lc(scope) === side)) {
        const report = out[side];
        io.writeLine(side.toUpperCase() + ' SETTINGS');
        if (!report) { io.writeLine('No Group Policy processing has completed for this target.'); continue; }
        io.writeLine('Last applied: ' + report.time);
        for (const entry of report.applied) {
          io.writeLine('  ' + entry.name + ' | application order ' + entry.applicationOrder
            + ' | link order ' + entry.linkOrder + (entry.enforced ? ' | enforced' : ''));
        }
        for (const entry of report.filtered) io.writeLine('  Filtered: ' + entry.name + ' | ' + entry.reason);
      }
      return 0;
    }
  });
  defineNative('dcgpofix', async (argv, io) => {
    return unsupportedDomainTool(io, 'dcgpofix');
  });
  defineNative('shutdown', async (argv, io) => {
    const a = argv.map(x => lc(x).replace(/^-/, '/'));
    if (a.includes('/a')) { io.writeLine('Unable to abort the system shutdown because no shutdown was in progress.(1116)'); return 1116; }
    const restart = a.includes('/r'), stop = a.includes('/s');
    if (!restart && !stop) { io.writeLine('Usage: shutdown [/i | /l | /s | /sg | /r | /g | /a | /p | /h | /e | /o] [/hybrid] [/soft] [/fw] [/f]\n    [/m \\\\computer][/t xxx][/d [p|u:]xx:yy [/c "comment"]]\n\n    No args    Display help. This is the same as typing /?.\n    /s         Shutdown the computer.\n    /r         Full shutdown and restart the computer.\n    /a         Abort a system shutdown.\n    /t xxx     Set the time-out period before shutdown to xxx seconds.'); return 0; }
    const ti = a.indexOf('/t');
    const secs = ti >= 0 ? Math.min(+a[ti + 1] || 0, 600) : 30;
    if (secs > 0) WS.ui.msgbox({ title: "You're about to be signed out", icon: 'warning', message: `Windows will ${restart ? 'restart' : 'shut down'} in ${secs >= 60 ? Math.round(secs / 60) + ' minutes' : 'less than a minute'}.`, buttons: ['Close'] });
    setTimeout(() => (restart ? WS.shell.restart() : WS.shell.shutdown()), Math.min(secs, 30) * 1000 + 100);
    return 0;
  });
  /* ---- tasklist / taskkill (WS.proc) ---- */
  const kb = n => Math.round(n).toLocaleString('en-US') + ' K';
  const sessName = p => (p.session ? 'Console' : 'Services');
  const cpuTime = p => { const s = Math.floor(WS.proc.live(p).cpuSeconds); return `${Math.floor(s / 3600)}:${String(Math.floor(s / 60) % 60).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`; };
  const windowTitle = p => (p.windows[0] ? p.windows[0].title : p.title || 'N/A');
  /** The process list as tasklist shows it: the Idle process first, then in start order. */
  function processList() {
    return WS.proc.list().sort((a, b) => (a.pid === 0 ? -1 : b.pid === 0 ? 1 : a.pid === 4 ? -1 : b.pid === 4 ? 1 : a.started - b.started || a.pid - b.pid));
  }
  /** tasklist /FI and taskkill /FI filters: "IMAGENAME eq notepad.exe", "PID gt 1000", "STATUS eq RUNNING", ... */
  function procFilter(text) {
    const m = /^\s*(\w+)\s+(eq|ne|gt|lt|ge|le)\s+(.*?)\s*$/i.exec(text || '');
    if (!m) return null;
    const [, field, op, raw] = m, f = field.toUpperCase(), o = op.toLowerCase();
    const re = new RegExp('^' + raw.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
    const cmp = (a, b) => (o === 'eq' ? a === b : o === 'ne' ? a !== b : o === 'gt' ? a > b : o === 'lt' ? a < b : o === 'ge' ? a >= b : a <= b);
    const str = v => (o === 'ne' ? !re.test(v) : re.test(v));
    const fields = {
      IMAGENAME: p => str(p.image), PID: p => cmp(p.pid, +raw), SESSION: p => cmp(p.session, +raw), SESSIONNAME: p => str(sessName(p)),
      STATUS: p => str(p.status === 'Not responding' ? 'NOT RESPONDING' : p.status === 'Suspended' ? 'UNKNOWN' : 'RUNNING'),
      USERNAME: p => str(WS.proc.qualifiedUser(p)) || str(p.user), MEMUSAGE: p => cmp(Math.round(WS.proc.live(p).memKB), +raw),
      SERVICES: p => p.services.some(x => re.test(x)) !== (o === 'ne'), WINDOWTITLE: p => str(windowTitle(p)), MODULES: () => o === 'ne', CPUTIME: () => true
    };
    return fields[f] ? { test: fields[f], field: f } : { bad: f };
  }
  const quoteCsv = v => `"${String(v).replace(/"/g, '""')}"`;
  defineNative('tasklist', (argv, io) => {
    const a = argv.map(x => x.replace(/^-/, '/'));
    if (a.some(x => x === '/?')) { io.writeLine('\nTASKLIST [/S system [/U username [/P [password]]]]\n         [/M [module] | /SVC | /V] [/FI filter] [/FO format] [/NH]\n\nDescription:\n    This tool displays a list of currently running processes on\n    either a local or remote machine.\n\nParameter List:\n   /SVC                    Displays services hosted in each process.\n   /V                      Displays verbose task information.\n   /FI    filter           Displays a set of tasks that match a\n                           given criteria specified by the filter.\n   /FO    format           Specifies the output format.\n                           Valid values: "TABLE", "LIST", "CSV".\n   /NH                     Specifies that the "Column Header" should\n                           not be displayed in the output.\n                           Valid only for "TABLE" and "CSV" formats.\n'); return 0; }
    const flag = n => a.some(x => x.toLowerCase() === n);
    const svc = flag('/svc'), verbose = flag('/v'), nh = flag('/nh');
    let fmt = 'table';
    const filters = [];
    for (let i = 0; i < a.length; i++) {
      const x = a[i].toLowerCase();
      if (x === '/fo') { fmt = String(a[++i] || '').toLowerCase(); if (!['table', 'list', 'csv'].includes(fmt)) { io.writeLine('ERROR: Invalid argument/option - \'' + (a[i] || '') + '\'.\nType "TASKLIST /?" for usage.'); return 1; } }
      else if (x === '/fi') { const f = procFilter(a[++i]); if (!f || f.bad) { io.writeLine('ERROR: The search filter cannot be recognized.'); return 1; } filters.push(f); }
      else if (!['/svc', '/v', '/nh', '/m'].includes(x)) { io.writeLine(`ERROR: Invalid argument/option - '${a[i]}'.\nType "TASKLIST /?" for usage.`); return 1; }
    }
    if (svc && verbose) { io.writeLine('ERROR: Invalid syntax. /SVC and /V cannot be used together.\nType "TASKLIST /?" for usage.'); return 1; }
    if (nh && fmt === 'list') { io.writeLine('ERROR: Invalid syntax. /NH option is valid only for "TABLE" and "CSV" formats.\nType "TASKLIST /?" for usage.'); return 1; }
    recordQuery(io, 'tasklist', argv.join(' '));
    const rows = processList().filter(p => filters.every(f => f.test(p)));
    if (!rows.length) { io.writeLine('INFO: No tasks are running which match the specified criteria.'); return 0; }
    const cols = svc ? [['Image Name', 25, p => p.image], ['PID', 8, p => p.pid, 1], ['Services', 44, p => (p.services.length ? p.services.join(', ') : 'N/A')]]
      : [['Image Name', 25, p => p.image], ['PID', 8, p => p.pid, 1], ['Session Name', 16, sessName], ['Session#', 11, p => p.session, 1], ['Mem Usage', 12, p => kb(WS.proc.live(p).memKB), 1],
        ...(verbose ? [['Status', 15, p => (p.status === 'Not responding' ? 'Not Responding' : p.status === 'Suspended' ? 'Unknown' : 'Running')], ['User Name', 50, p => (p.key === 'idle' || p.key === 'system' || p.key === 'registry' ? 'N/A' : WS.proc.qualifiedUser(p))], ['CPU Time', 12, cpuTime, 1], ['Window Title', 72, windowTitle]] : [])];
    io.writeLine('');
    if (fmt === 'csv') {
      if (!nh) io.writeLine(cols.map(c => quoteCsv(c[0])).join(','));
      for (const p of rows) io.writeLine(cols.map(c => quoteCsv(c[2](p))).join(','));
      return 0;
    }
    if (fmt === 'list') {
      const w = Math.max(...cols.map(c => c[0].length)) + 2;
      for (const p of rows) { for (const c of cols) io.writeLine((c[0] + ':').padEnd(w) + c[2](p)); io.writeLine(''); }
      return 0;
    }
    if (!nh) { io.writeLine(cols.map(c => (c[3] ? c[0].padStart(c[1]) : c[0].padEnd(c[1]))).join(' ').replace(/\s+$/, '')); io.writeLine(cols.map(c => '='.repeat(c[1])).join(' ')); }
    for (const p of rows) {
      if (svc && p.services.length > 2) { // long service lists wrap under the Services column, as tasklist /svc does
        const lines = [];
        let cur = '';
        for (const sv of p.services) { const add = (cur ? cur + ', ' : '') + sv; if (add.length > 44 && cur) { lines.push(cur + ','); cur = sv; } else cur = add; }
        lines.push(cur);
        io.writeLine(`${p.image.slice(0, 25).padEnd(25)} ${String(p.pid).padStart(8)} ${lines[0]}`);
        for (const l of lines.slice(1)) io.writeLine(' '.repeat(35) + l);
        continue;
      }
      io.writeLine(cols.map(c => { const v = String(c[2](p)); return c[3] ? v.padStart(c[1]) : v.length > c[1] && c !== cols[cols.length - 1] ? v.slice(0, c[1]) : v.padEnd(c[1]); }).join(' ').replace(/\s+$/, ''));
    }
    return 0;
  });
  defineNative('taskkill', async (argv, io) => {
    const a = argv.map(x => x.replace(/^-/, '/'));
    const usage = () => io.writeLine('\nTASKKILL [/S system [/U username [/P [password]]]]\n         { [/FI filter] [/PID processid | /IM imagename] } [/T] [/F]\n\nDescription:\n    This tool is used to terminate tasks by process id (PID) or image name.\n\nParameter List:\n    /FI   filter           Applies a filter to select a set of tasks.\n                           Allows "*" to be used. ex. imagename eq acme*\n    /PID  processid        Specifies the PID of the process to be terminated.\n                           Use TaskList to get the PID.\n    /IM   imagename        Specifies the image name of the process\n                           to be terminated. Wildcard \'*\' can be used\n                           to specify all tasks or image names.\n    /T                     Terminates the specified process and any\n                           child processes which were started by it.\n    /F                     Specifies to forcefully terminate the process(es).\n');
    if (!a.length || a.includes('/?')) { usage(); return a.length ? 0 : 1; }
    const pids = [], ims = [], filters = [];
    let force = false, tree = false;
    for (let i = 0; i < a.length; i++) {
      const x = a[i].toLowerCase();
      if (x === '/pid') { const v = a[++i]; if (!/^\d+$/.test(v || '')) { io.writeLine(`ERROR: Invalid syntax. Value expected for '/PID'.\nType "TASKKILL /?" for usage.`); return 1; } pids.push(+v); }
      else if (x === '/im') { const v = a[++i]; if (!v) { io.writeLine(`ERROR: Invalid syntax. Value expected for '/IM'.\nType "TASKKILL /?" for usage.`); return 1; } ims.push(v); }
      else if (x === '/fi') { const f = procFilter(a[++i]); if (!f || f.bad) { io.writeLine('ERROR: The search filter cannot be recognized.'); return 1; } filters.push(f); }
      else if (x === '/f') force = true;
      else if (x === '/t') tree = true;
      else { io.writeLine(`ERROR: Invalid argument/option - '${a[i]}'.\nType "TASKKILL /?" for usage.`); return 1; }
    }
    if (!pids.length && !ims.length && !filters.length) { io.writeLine('ERROR: Invalid syntax. Neither /FI nor /PID nor /IM were specified.\nType "TASKKILL /?" for usage.'); return 1; }
    let rc = 0;
    const procs = processList().filter(p => p.pid !== 0);
    const targets = [];
    const add = p => { if (!targets.includes(p)) targets.push(p); };
    for (const id of pids) { const p = procs.find(x => x.pid === id); if (p && filters.every(f => f.test(p))) add(p); else { io.writeLine(`ERROR: The process "${id}" not found.`); rc = 128; } }
    for (const n of ims) {
      const re = new RegExp('^' + n.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
      const hits = procs.filter(p => (re.test(p.image) || re.test(p.name)) && filters.every(f => f.test(p)));
      if (!hits.length) { io.writeLine(`ERROR: The process "${n}" not found.`); rc = 128; }
      hits.forEach(add);
    }
    if (!pids.length && !ims.length) { procs.filter(p => filters.every(f => f.test(p))).forEach(add); if (!targets.length) { io.writeLine('INFO: No tasks running with the specified criteria.'); return 0; } }
    for (const p of targets) {
      const kids = tree ? WS.proc.children(p.pid) : [];
      const r = WS.proc.kill(p.pid, { force, tree, callerIdentity: io.session.identity || null });
      if (tree) for (const c of r.ended || []) if (c !== p && c.pid !== p.pid) io.writeLine(`SUCCESS: The process with PID ${c.pid} (child process of PID ${c.ppid}) has been terminated.`);
      if (!r.ok) {
        rc = 1;
        if (r.code === 'NotFound') { io.writeLine(`ERROR: The process "${p.pid}" not found.`); continue; }
        io.writeLine(tree || pids.includes(p.pid) && !ims.length
          ? `ERROR: The process with PID ${p.pid} ${tree && kids.length ? `(child process of PID ${p.ppid}) ` : ''}could not be terminated.\nReason: ${r.error}`
          : `ERROR: The process "${p.image}" with PID ${p.pid} could not be terminated.\nReason: ${r.error}`);
        continue;
      }
      if (r.crashed) return 0;
      if (tree) io.writeLine(`SUCCESS: The process with PID ${p.pid} (child process of PID ${p.ppid}) has been terminated.`);
      else if (r.graceful) io.writeLine(`SUCCESS: Sent termination signal to the process "${p.image}" with PID ${p.pid}.`);
      else if (pids.includes(p.pid) && !ims.length) io.writeLine(`SUCCESS: The process with PID ${p.pid} has been terminated.`);
      else io.writeLine(`SUCCESS: The process "${p.image}" with PID ${p.pid} has been terminated.`);
    }
    return rc;
  });
  defineNative('dcdiag', async (argv, io) => {
    return unsupportedDomainTool(io, 'dcdiag');
  });

  /* ================================================================ net */
  const netOk = io => { io.writeLine('The command completed successfully.\n'); return 0; };
  const netErr = (io, text, msg) => { io.writeLine(`${text}\n\nMore help is available by typing NET HELPMSG ${msg}.\n`); return 2; };
  const cols3 = names => { const out = []; for (let i = 0; i < names.length; i += 3) out.push(names.slice(i, i + 3).map((n, j) => (j < 2 ? n.padEnd(25) : n)).join('').replace(/\s+$/, '')); return out; };
  async function netUser(argv, io, domainFlag = false) {
    const useDomain = isDomainController() || domainFlag;
    if (useDomain) {
      if (!WS.domain) return unsupportedDomainTool(io, 'net user /domain');
      const args = argv.filter(a => !/^\//.test(a));
      const flags = argv.filter(a => /^\//.test(a)).map(lc);
      if (flags.includes('/add') || flags.includes('/delete')) {
        return unsupportedDomainTool(io, 'net user /domain mutation (use New-ADUser / Remove-ADUser or ADUC)');
      }
      try {
        const info = await WS.domain.getDomainInfo();
        if (!info) return netErr(io, 'The request will be processed at a domain controller for domain.', 1355);
        const name = args[0];
        if (!name) {
          const users = (await WS.domain.listUsers()).map(u => u.sam);
          io.writeLine(`The request will be processed at a domain controller for domain ${info.dnsName}.\n`);
          io.writeLine(`User accounts for \\\\${info.dnsName}\n\n-------------------------------------------------------------------------------`);
          cols3(users).forEach(l => io.writeLine(l));
          return netOk(io);
        }
        const u = await WS.domain.getUser(name);
        if (!u) return netErr(io, 'The user name could not be found.', 2221);
        io.writeLine(`The request will be processed at a domain controller for domain ${info.dnsName}.\n`);
        const rows = [
          ['User name', u.sam],
          ['Full Name', u.displayName || ''],
          ['Comment', u.description || ''],
          ['Account active', u.enabled ? 'Yes' : 'No'],
          ['User Principal Name', u.upn || ''],
          ['Security ID', u.sid || ''],
          ['Distinguished Name', u.dn || ''],
          ['Global Group memberships', u.groups?.length ? u.groups.map(g => '*' + g).join('  ') : '*None']
        ];
        for (const [k, v] of rows) io.writeLine((k.padEnd(29) + v).replace(/\s+$/, ''));
        return netOk(io);
      } catch (cause) {
        io.writeLine('System error: ' + (cause instanceof Error ? cause.message : String(cause)));
        return 2;
      }
    }
    await WS.sam.refresh();
    const args = argv.filter(a => !/^\//.test(a));
    const flags = argv.filter(a => /^\//.test(a)).map(lc);
    const name = args[0];
    if (!name) {
      const users = WS.sam.users().map(u => u.name).sort((a, b) => a.localeCompare(b));
      io.writeLine(`\nUser accounts for \\\\${WS.sys.name}\n\n-------------------------------------------------------------------------------`);
      cols3(users).forEach(l => io.writeLine(l));
      // Query evidence for observation checkers: only the bare
      // `net user` listing counts, mutations never record a query.
      if (flags.length === 0) recordQuery(io, 'net-user-list', users.join(' '));
      return netOk(io);
    }
    const u = WS.sam.user(name);
    const active = flags.find(f => f.startsWith('/active:'));
    if (active && !/^\/active:(yes|no)$/.test(active)) return netErr(io, 'Invalid /active value.', 87);
    // net user /fullname:"..." /comment:"..." set the account's full
    // name and description (real net.exe options), on create and update.
    const optionValue = prefix => {
      const token = argv.find(a => lc(a).startsWith(prefix));
      return token == null ? undefined : token.slice(prefix.length).replace(/^"|"$/g, '');
    };
    const fullName = optionValue('/fullname:');
    const description = optionValue('/comment:');
    if (flags.includes('/add')) {
      let pw = args[1];
      if (pw === '*') pw = await askPassword(io);
      if (pw == null) return 2;
      const r = await WS.sam.createUser(name, { password: pw, enabled: active !== '/active:no',
        ...(fullName !== undefined ? { fullName } : {}),
        ...(description !== undefined ? { description } : {}) });
      if (!r.ok) return netErr(io, r.error, ['UserExists', 'GroupExists'].includes(r.code) ? 2224 : r.code === 'InvalidPassword' ? 2245 : 87);
      return netOk(io);
    }
    if (!u) return netErr(io, 'The user name could not be found.', 2221);
    if (flags.includes('/delete')) { const r = await WS.sam.deleteUser(u.sid); return r.ok ? netOk(io) : netErr(io, 'Access is denied.', 2123); }
    if (args[1]) {
      let pw = args[1];
      if (pw === '*') pw = await askPassword(io);
      if (pw == null) return 2;
      const r = await WS.sam.setPassword(u.sid, pw);
      if (!r.ok) return netErr(io, r.error, r.code === 'InvalidPassword' ? 2245 : 5);
    }
    const updates = {
      ...(active ? { enabled: active.endsWith(':yes') } : {}),
      ...(fullName !== undefined ? { fullName } : {}),
      ...(description !== undefined ? { description } : {})
    };
    if (Object.keys(updates).length) {
      const result = await WS.sam.setUser(u.sid, updates);
      if (!result.ok) return netErr(io, result.error, 5);
    }
    if (active || args[1] || fullName !== undefined || description !== undefined) return netOk(io);
    // details
    if (WS.sam.note) WS.sam.note('net-user', u.name, true,
      { targetSid: u.sid, targetEnabled: !!u.enabled });
    if (flags.length === 0) recordQuery(io, 'net-user', u.name);
    const sam = u.name;
    const groups = WS.sam.groupsOf(u.name).map(n => ({ name: n, builtin: true }));
    const local = groups.filter(g => g.builtin).map(g => '*' + g.name);
    const global = groups.filter(g => !g.builtin).map(g => '*' + g.name);
    const set = u.passwordLastSet;
    const lines = [
      ['User name', sam], ['Full Name', u.displayName || u.fullName || ''], ['Comment', u.description || ''], ["User's comment", ''], ['Country/region code', '000 (System Default)'],
      ['Account active', !u.enabled ? 'No' : u.locked ? 'Locked' : 'Yes'], ['Account expires', 'Never'], null,
      ['Password last set', set ? PSDate(set) : 'Never'], ['Password expires', u.passwordExpires ? PSDate(new Date(u.passwordExpires)) : 'Never'],
      ['Password changeable', u.passwordChangeableDate ? PSDate(new Date(u.passwordChangeableDate)) : 'Never'],
      ['Password required', u.hasPassword ? 'Yes' : 'No'], ['User may change password', u.cannotChange ? 'No' : 'Yes'], null,
      ['Workstations allowed', 'All'], ['Logon script', u.scriptPath || ''], ['User profile', u.profilePath || ''], ['Home directory', u.homeDirectory || ''], ['Last logon', u.lastLogon ? PSDate(u.lastLogon) : 'Never'], null,
      ['Logon hours allowed', 'All'], null,
      ['Local Group Memberships', local.length ? local.join('  ') : '*None'], ['Global Group memberships', global.length ? global.join('  ') : '*None']
    ];
    for (const l of lines) io.writeLine(l ? (l[0].padEnd(29) + l[1]).replace(/\s+$/, '') : '');
    return netOk(io);
  }
  const PSDate = d => `${U.fmtDate(d)} ${U.fmtTime(d, true)}`;
  async function askPassword(io) {
    const a = await io.readLine({ prompt: 'Type a password for the user:', secure: true });
    if (a == null) return null;
    const b = await io.readLine({ prompt: 'Retype the password to confirm:', secure: true });
    if (b == null) return null;
    if (a !== b) { io.writeLine('The passwords do not match.\n\nMore help is available by typing NET HELPMSG 2219.\n'); return null; }
    return a;
  }
  async function netGroup(argv, io, localgroup, domainFlag = false) {
    const useDomain = isDomainController() || domainFlag;
    if (useDomain) {
      if (!WS.domain) return unsupportedDomainTool(io, 'net group/localgroup');
      const args = argv.filter(a => !/^\//.test(a));
      const flags = argv.filter(a => /^\//.test(a)).map(lc);
      if (flags.includes('/add') || flags.includes('/delete')) {
        return unsupportedDomainTool(io, 'net group /domain mutation (use Add-ADGroupMember / Remove-ADGroupMember or ADUC)');
      }
      try {
        const info = await WS.domain.getDomainInfo();
        if (!info) return netErr(io, 'The request will be processed at a domain controller for domain.', 1355);
        const name = args[0];
        if (!name) {
          const allGroups = await WS.domain.listGroups(localgroup ? { builtinOnly: true } : { excludeBuiltin: true });
          io.writeLine(`The request will be processed at a domain controller for domain ${info.dnsName}.\n`);
          io.writeLine(`${localgroup ? 'Aliases' : 'Group Accounts'} for \\\\${info.dnsName}\n\n-------------------------------------------------------------------------------`);
          allGroups.forEach(g => io.writeLine('*' + g.name));
          return netOk(io);
        }
        const g = await WS.domain.getGroup(name);
        if (!g) return netErr(io, localgroup ? 'The specified local group does not exist.' : 'The group name could not be found.', localgroup ? 1376 : 2220);
        io.writeLine(`The request will be processed at a domain controller for domain ${info.dnsName}.\n`);
        io.writeLine(`${localgroup ? 'Alias name' : 'Group name'}     ${g.name}\nComment        ${g.description || ''}\n\nMembers\n\n-------------------------------------------------------------------------------`);
        (localgroup ? (g.members || []).map(m => [m]) : cols3(g.members || []).map(l => [l])).forEach(l => io.writeLine(l[0]));
        return netOk(io);
      } catch (cause) {
        io.writeLine('System error: ' + (cause instanceof Error ? cause.message : String(cause)));
        return 2;
      }
    }
    await WS.sam.refresh();
    const args = argv.filter(a => !/^\//.test(a));
    const flags = argv.filter(a => /^\//.test(a)).map(lc);
    const name = args[0];
    if (!localgroup) { io.writeLine('This command can be used only on a Windows Domain Controller.\n\nMore help is available by typing NET HELPMSG 3515.\n'); return 2; }
    if (!name) {
      const groups = WS.sam.groups().map(g => g.name).sort((a, b) => a.localeCompare(b));
      io.writeLine(`\n${localgroup ? 'Aliases' : 'Group Accounts'} for \\\\${WS.sys.name}\n\n-------------------------------------------------------------------------------`);
      groups.forEach(g => io.writeLine('*' + g));
      if (flags.length === 0) recordQuery(io, 'net-localgroup-list', groups.join(' '));
      return netOk(io);
    }
    const g = WS.sam.group(name);
    if (flags.includes('/add') && args.length === 1) {
      if (g) return netErr(io, localgroup ? 'The specified local group already exists.' : 'The group already exists.', localgroup ? 1379 : 2223);
      const r = await WS.sam.createGroup(name);
      return r.ok ? netOk(io) : netErr(io, r.error, 2223);
    }
    if (!g) return netErr(io, localgroup ? 'The specified local group does not exist.' : 'The group name could not be found.', localgroup ? 1376 : 2220);
    if (flags.includes('/delete') && args.length === 1) { const r = await WS.sam.deleteGroup(g.sid); return r.ok ? netOk(io) : netErr(io, 'Access is denied.', 5); }
    if (args.length > 1 && (flags.includes('/add') || flags.includes('/delete'))) {
      for (const m of args.slice(1)) {
        const r = await WS.sam[flags.includes('/add') ? 'addMember' : 'removeMember'](g.sid, m);
        if (!r.ok) {
          if (r.code === 'AlreadyMember' || r.code === 'MemberExists') { io.writeLine('System error 1378 has occurred.\n\nThe specified account name is already a member of the group.\n'); return 2; }
          if (r.code === 'NotFound' || r.code === 'PrincipalNotFound') return netErr(io, `There is no such global user or group: ${m}.`, 3783);
          io.writeLine(r.error); return 2;
        }
      }
      return netOk(io);
    }
    const members = [...g.members, ...g.domainMembers.map(member => member.name)];
    // Member listing is a query only when no /add or /delete ran above.
    if (args.length === 1 && flags.length === 0) recordQuery(io, 'net-localgroup', g.name);
    io.writeLine(`${localgroup ? 'Alias name' : 'Group name'}     ${g.name}\nComment        ${g.description || ''}\n\nMembers\n\n-------------------------------------------------------------------------------`);
    (localgroup ? members.map(m => [m]) : cols3(members).map(l => [l])).forEach(l => io.writeLine(l[0]));
    return netOk(io);
  }
  async function netStartStop(argv, io, start) {
    const name = argv.join(' ').replace(/^"|"$/g, '');
    if (!name) {
      if (!start) { io.writeLine('The syntax of this command is:\n\nNET STOP\nservice\n'); return 1; }
      io.writeLine('These Windows services are started:\n');
      WS.svc.list().filter(s => s.status === 'Running').forEach(s => io.writeLine('   ' + s.display));
      io.writeLine('');
      return netOk(io);
    }
    const s = WS.svc.get(name);
    if (!s) return netErr(io, 'The service name is invalid.', 2185);
    if (start) {
      if (!WS.svc.accessCheck(s.name, 'start')) { io.writeLine('System error 5 has occurred.\n\nAccess is denied.\n'); return 2; }
      if (s.status === 'Running') return netErr(io, 'The requested service has already been started.', 2182);
      const r = await WS.svc.start(s.name);
      if (!r.ok) { io.writeLine(`System error ${r.code === 1058 ? 1058 : 1068} has occurred.\n\n${r.detail || r.error}\n`); return 2; }
      io.writeLine(`The ${s.display} service is starting.`);
      await io.wait(400);
      io.writeLine(`The ${s.display} service was started successfully.\n`);
      return 0;
    }
    if (!WS.svc.accessCheck(s.name, 'stop')) { io.writeLine('System error 5 has occurred.\n\nAccess is denied.\n'); return 2; }
    if (s.status !== 'Running') return netErr(io, `The ${s.display} service is not started.`, 3521);
    if (!s.canStop) return netErr(io, 'The requested pause, continue, or stop is not valid for this service.', 2191);
    const deps = WS.svc.dependents(s.name).filter(d => d.status === 'Running');
    if (deps.length) {
      io.writeLine(`The following services are dependent on the ${s.display} service.\nStopping the ${s.display} service will also stop these services.\n`);
      deps.forEach(d => io.writeLine('   ' + d.display));
      io.writeLine('');
      const ans = await io.readLine({ prompt: 'Do you want to continue this operation? (Y/N) [N]: ' });
      if (!ans || !/^y/i.test(ans.trim())) return 2;
      for (const d of deps) { io.writeLine(`The ${d.display} service is stopping.`); await WS.svc.stop(d.name, { force: true }); io.writeLine(`The ${d.display} service was stopped successfully.\n`); }
    }
    io.writeLine(`The ${s.display} service is stopping.`);
    await io.wait(400);
    const r = await WS.svc.stop(s.name, { force: true });
    if (!r.ok) { io.writeLine(`System error ${typeof r.code === 'number' ? r.code : 5} has occurred.\n\n${r.detail || r.error}\n`); return 2; }
    io.writeLine(`The ${s.display} service was stopped successfully.\n`);
    return 0;
  }
  function netShare(argv, io) {
    if (!argv.length) {
      io.writeLine('\nShare name   Resource                        Remark\n\n-------------------------------------------------------------------------------');
      for (const s of WS.smb.shares()) io.writeLine(`${s.name.padEnd(12)} ${(s.path || '').padEnd(31)} ${s.description}`.replace(/\s+$/, ''));
      return netOk(io);
    }
    const first = argv[0];
    const flags = argv.slice(1).map(x => x);
    if (first.includes('=')) {
      const [name, path] = first.split('=');
      const grants = flags.filter(f => /^\/grant:/i.test(f)).map(f => f.slice(7).split(','));
      const remark = (flags.find(f => /^\/remark:/i.test(f)) || '').slice(8).replace(/^"|"$/g, '');
      const o = { name, path: path.replace(/^"|"$/g, ''), description: remark, fullAccess: [], changeAccess: [], readAccess: [] };
      for (const [acct, right] of grants) o[{ full: 'fullAccess', change: 'changeAccess', read: 'readAccess' }[lc(right || 'read')] || 'readAccess'].push(acct);
      const r = WS.smb.newShare(o);
      if (!r.ok) { io.writeLine(r.code === 'Exists' ? 'The name has already been shared.\n\nMore help is available by typing NET HELPMSG 2118.\n' : `The device or directory does not exist.\n\nMore help is available by typing NET HELPMSG 2116.\n`); return 2; }
      io.writeLine(`${name} was shared successfully.\n`);
      return 0;
    }
    if (flags.some(f => lc(f) === '/delete')) {
      const r = WS.smb.removeShare(first);
      if (!r.ok) return netErr(io, 'This shared resource does not exist.', 2310);
      io.writeLine(`${first} was deleted successfully.\n`);
      return 0;
    }
    const s = WS.smb.get(first);
    if (!s) return netErr(io, 'This shared resource does not exist.', 2310);
    io.writeLine(`Share name        ${s.name}\nPath              ${s.path}\nRemark            ${s.description}\nMaximum users     No limit\nUsers\nCaching           Manual caching of documents\nPermission        ${s.access.map(a => `${a.account}, ${a.right.toUpperCase()}`).join('\n                  ')}\n`);
    return netOk(io);
  }
  async function netAccounts(argv, io, domainFlag = false) {
    const useDomain = isDomainController() || domainFlag;
    let p;
    let role = WS.sys.isDC() ? 'PRIMARY' : 'SERVER';
    if (useDomain) {
      if (!WS.domain) return unsupportedDomainTool(io, 'net accounts');
      try {
        const info = await WS.domain.getDomainInfo();
        if (!info) return netErr(io, 'The request will be processed at a domain controller for domain.', 1355);
        p = await WS.domain.getPasswordPolicy();
        io.writeLine(`The request will be processed at a domain controller for domain ${info.dnsName}.\n`);
        role = 'PRIMARY';
      } catch (cause) {
        io.writeLine('System error: ' + (cause instanceof Error ? cause.message : String(cause)));
        return 2;
      }
    } else {
      p = WS.sec.policy();
    }
    const row = (k, v) => io.writeLine((k + ':').padEnd(54) + v);
    row('Force user logoff how long after time expires?', 'Never');
    row('Minimum password age (days)', p.minAgeDays);
    row('Maximum password age (days)', p.maxAgeDays || 'Unlimited');
    row('Minimum password length', p.minLength);
    row('Length of password history maintained', p.history || 'None');
    row('Lockout threshold', p.lockoutThreshold || 'Never');
    row('Lockout duration (minutes)', p.lockoutMinutes ?? 10);
    row('Lockout observation window (minutes)', p.lockoutWindowMinutes ?? 10);
    row('Computer role', role);
    return netOk(io);
  }
  /** net use: mapped network drives (WS.netuse; Group Policy Drive Maps and New-SmbMapping make the same connections). */
  async function connectRemoteShare(unc, io, connect, dev, persistent, o = {}) {
    const parts = /^\\\\([^\\/\s]+)(?:\\([^\\/\s]+))?$/.exec(unc || '');
    if (!parts || Boolean(parts[2]) !== connect) return netErr(io, 'Invalid network path.', 67);
    const identity = (io.session && io.session.identity) || WS.session;
    if (!connect) {
      // net view \\SERVER: authenticate, then enumerate visible shares.
      let result = await WS.smbClient.listShares(parts[1], { identity, username: o.username, password: o.password });
      if (!result.ok && result.needCredential) {
        const cred = await promptSmbCredential(io, parts[1], o.username);
        if (!cred) return 1;
        result = await WS.smbClient.listShares(parts[1], { identity, ...cred });
      }
      if (!result.ok) return netErr(io, result.error, result.code || 53);
      io.writeLine(`Shared resources at \\\\${parts[1]}\n\nShare name   Type  Used as  Comment\n\n-------------------------------------------------------------------------------`);
      for (const share of result.shares || []) {
        io.writeLine(`${share.name.padEnd(13)}Disk           ${share.description || ''}`.replace(/\s+$/, ''));
      }
      recordQuery(io, 'net-view', unc);
      return netOk(io);
    }
    let result = await WS.smbClient.connectShare(parts[1], parts[2],
      { identity, username: o.username, password: o.password });
    if (!result.ok && result.needCredential) {
      const cred = await promptSmbCredential(io, parts[1], o.username);
      if (!cred) return 1;
      result = await WS.smbClient.connectShare(parts[1], parts[2], { identity, ...cred });
    }
    if (!result.ok) {
      recordQuery(io, 'net-use', `${unc} ${o.username || ''}`.trim(), false);
      return netErr(io, result.error, result.code || 53);
    }
    if (dev) {
      const letter = dev === '*' ? '*' : dev.replace(/:$/, '');
      const mapped = WS.netuse.connect(letter, unc, { persistent: !!persistent, remoteShare: true });
      if (!mapped.ok) return netErr(io, mapped.error, mapped.sys || 53);
      if (mapped.drive) io.writeLine(`Drive ${mapped.drive.letter}: is now connected to ${unc}.`);
    }
    recordQuery(io, 'net-use', `${unc} ${result.connection?.userName || o.username || ''}`.trim());
    return netOk(io);
  }
  async function promptSmbCredential(io, server, username) {
    const user = username || await io.readLine({ prompt: `Enter the user name for '${server}': ` });
    if (user == null || !String(user).trim()) return null;
    const password = await io.readLine({ prompt: `Enter the password for ${user}: `, password: true });
    if (password == null) return null;
    return { username: String(user).trim(), password };
  }

  async function netUse(argv, io) {
    const NU = WS.netuse;
    const flags = argv.filter(a => a.startsWith('/')), args = argv.filter(a => !a.startsWith('/'));
    const flag = re => flags.find(f => re.test(f));
    const pers = flag(/^\/persistent:/i);
    if (pers && !/^\/persistent:(yes|no)$/i.test(pers)) { io.writeLine('The syntax of this command is:\n\nNET USE\n[devicename | *] [\\\\computername\\sharename[\\volume] [password | *]]\n        [/USER:[domainname\\]username]\n        [/USER:[dotted domain name\\]username]\n        [/USER:[username@dotted domain name]\n        [/SMARTCARD]\n        [/SAVECRED]\n        [/REQUIREINTEGRITY]\n        [/REQUIREPRIVACY]\n        [/WRITETHROUGH]\n        [[/DELETE] | [/PERSISTENT:{YES | NO}]]\n\nNET USE {devicename | *} [password | *] /HOME\n\nNET USE [/PERSISTENT:{YES | NO}]\n'); return 1; }
    const del = flag(/^\/d(el(ete)?)?$/i);
    if (!args.length && !del) {
      if (pers) { NU.setRemember(/yes$/i.test(pers)); return netOk(io); }
      const list = NU.list();
      io.writeLine(`New connections will ${NU.remember ? '' : 'not '}be remembered.\n`);
      if (!list.length) { io.writeLine('There are no entries in the list.\n'); return 0; }
      io.writeLine(`\nStatus       Local     Remote                    Network\n\n-------------------------------------------------------------------------------`);
      for (const d of list) {
        const remote = d.remote.length > 25 ? d.remote + '\n' + ' '.repeat(48) : d.remote.padEnd(26);
        io.writeLine(`${NU.status(d).padEnd(13)}${(d.letter + ':').padEnd(10)}${remote}Microsoft Windows Network`);
      }
      return netOk(io);
    }
    const dev = args[0] && /^([a-z]:|\*)$/i.test(args[0]) ? args[0] : null;
    const remote = args.find(a => /^\\\\/.test(a));
    if (remote && !del) {
      // Lab 22 loopback SMB: authenticate as the named local account
      // (Network logon, type 3) before any drive mapping is created.
      const parts = NU.uncParts(remote);
      if (parts && NU.isLocalServer(parts.server)
        && WS.context && ['windows-logon-types', 'windows-share-ntfs'].includes(WS.context.labId) && WS.sec.connectSmbShare) {
        const caller = (io.session && io.session.identity) || WS.session;
        const userFlag = flag(/^\/user:/i);
        const username = userFlag ? userFlag.slice(6)
          : (caller.outboundUserName || caller.principalName || caller.user);
        let password = args.find(a => a !== remote && a !== dev && !a.startsWith('/'));
        if (!password || password === '*')
          password = await io.readLine({ prompt: `Enter the password for ${username}:`, secure: true });
        if (password == null) return 1;
        const r = await WS.sec.connectSmbShare({ caller, share: parts.share, username, password });
        if (!r.ok) return netErr(io, r.code === 'AccessDenied'
          ? 'Access is denied.' : r.code === 'CredentialConflict' ? r.error
          : 'The user name or password is incorrect.',
          r.code === 'AccessDenied' ? 5 : r.code === 'CredentialConflict' ? 1219 : 1326);
        if (dev) {
          const letter = dev === '*' ? '*' : dev.replace(/:$/, '');
          const mapped = NU.connect(letter, remote, { persistent: pers ? /yes$/i.test(pers) : NU.remember });
          if (!mapped.ok) return netErr(io, mapped.error, mapped.sys || 53);
          if (mapped.drive) io.writeLine(`Drive ${mapped.drive.letter}: is now connected to ${remote}.`);
        }
        return netOk(io);
      }
      const userFlag = flag(/^\/user:/i);
      let password = args.find(a => a !== remote && a !== dev && !a.startsWith('/'));
      if (password === '*') {
        password = await io.readLine({ prompt: 'Type the password for ' + remote + ': ', password: true });
        if (password == null) return 1;
      }
      return connectRemoteShare(remote, io, true, dev, pers ? /yes$/i.test(pers) : NU.remember,
        { username: userFlag ? userFlag.slice(6) : undefined, password });
    }
    if (del) {
      if (dev === '*') {
        const list = NU.list();
        if (!list.length) { io.writeLine('There are no entries in the list.\n'); return 0; }
        io.writeLine('You have these remote connections:\n');
        list.forEach(d => io.writeLine(`    ${(d.letter + ':').padEnd(14)}${d.remote}`));
        io.writeLine('Continuing will cancel the connections.\n');
        const ans = flag(/^\/y(es)?$/i) ? 'Y' : await io.readLine({ prompt: 'Do you want to continue this operation? (Y/N) [N]: ' });
        if (!ans || !/^y/i.test(ans.trim())) { io.writeLine('The command completed successfully.\n'); return 0; }
        list.forEach(d => NU.disconnect(d.letter));
        return netOk(io);
      }
      const target = dev || remote;
      const d = dev ? NU.get(dev) : NU.list().find(x => x.remote.toLowerCase() === String(remote).toLowerCase());
      if (remote && WS.context && ['windows-logon-types', 'windows-share-ntfs'].includes(WS.context.labId) && WS.sec.closeSmbShare) {
        const parts = NU.uncParts(remote);
        const closed = parts ? WS.sec.closeSmbShare({ share: parts.share,
          caller: (io.session && io.session.identity) || WS.session }) : { ok: false };
        if (d) NU.disconnect(d.letter);
        if (closed.ok || d) { io.writeLine(`${target} was deleted successfully.\n`); return 0; }
        return netErr(io, 'The network connection could not be found.', 2250);
      }
      if (!target || (!d && !remote)) return netErr(io, 'The network connection could not be found.', 2250);
      if (d) NU.disconnect(d.letter);
      if (remote) {
        const parts = NU.uncParts(remote);
        if (parts && !NU.isLocalServer(parts.server)) {
          await WS.smbClient.disconnect(parts.server, parts.share,
            { identity: (io.session && io.session.identity) || WS.session });
        }
      }
      recordQuery(io, 'net-use-delete', target);
      io.writeLine(`${target} was deleted successfully.\n`);
      return 0;
    }
    if (dev && dev !== '*' && !remote) {
      const d = NU.get(dev);
      if (!d) return netErr(io, 'The network connection could not be found.', 2250);
      io.writeLine(`Local name        ${d.letter}:\nRemote name       ${d.remote}\nResource type     Disk\nStatus            ${NU.status(d)}\n# Opens           0\n# Connections     1`);
      return netOk(io);
    }
    return netErr(io, 'Supply a UNC share path or the name of an existing mapping.', 67);
  }
  defineNative('net', async (argv, io) => {
    const sub = lc(argv[0] || '');
    const domainFlag = argv.slice(1).some(a => lc(a) === '/domain');
    const rest = argv.slice(1).filter(a => lc(a) !== '/domain');
    switch (sub) {
      case 'user': case 'users': return netUser(rest, io, domainFlag);
      case 'localgroup': return netGroup(rest, io, true, domainFlag);
      case 'group': return netGroup(rest, io, false, domainFlag);
      case 'start': return netStartStop(rest, io, true);
      case 'stop': return netStartStop(rest, io, false);
      case 'share': { const code = netShare(rest, io); recordQuery(io, 'net-share', rest.join(' '), code === 0); return code; }
      case 'accounts': return netAccounts(rest, io, domainFlag);
      case 'use': return netUse(rest, io);
      case 'session': {
        const view = await WS.smbClient.view('server');
        if (!view.sessions?.length) { io.writeLine('There are no entries in the list.\n'); return 0; }
        io.writeLine('Computer               User name            Client Type     Opens Idle time\n\n-------------------------------------------------------------------------------');
        for (const session of view.sessions) {
          io.writeLine(`\\\\${session.clientComputerName}`.padEnd(23) + session.clientUserName.padEnd(21) + 'Windows'.padEnd(16) + session.numOpens);
        }
        recordQuery(io, 'net-session', '');
        return netOk(io);
      }
      case 'view': return connectRemoteShare(rest[0], io, false);
      case 'helpmsg': io.writeLine(`\n${{ 2221: 'The user name could not be found.', 2224: 'The account already exists.', 2245: 'The password does not meet the password policy requirements.', 2182: 'The requested service has already been started.', 3521: '*** service is not started.' }[argv[1]] || 'The message number is not valid.'}\n`); return 0;
      default:
        io.writeLine('The syntax of this command is:\n\nNET\n    [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USE | USER | VIEW ]\n');
        return 1;
    }
  });
  natives.net1 = natives.net;

  /* ================================================================ nltest / setspn / netstat */
  defineNative('nltest', async (argv, io) => {
    if (!argv.length || argv.some(a => /^\/?\?$/.test(a))) {
      io.writeLine('Usage: nltest [/dclist:<DomainName>] [/dsgetdc:<DomainName>] [/domain_trusts]');
      return 0;
    }
    if (!WS.domain) { io.writeLine('ERROR: Domain services are unavailable.'); return 1; }
    try {
      const dclistArg = argv.find(a => /^\/dclist(?::|$)/i.test(a));
      if (dclistArg) {
        const dcs = await WS.domain.listDomainControllers(dclistArg.split(':')[1]);
        if (!dcs.length) {
          io.writeLine('ERROR: No domain controllers are registered for this domain.');
          return 1;
        }
        io.writeLine(`Get list of DCs in domain '${dcs[0].domainDnsName}'.`);
        for (const dc of dcs) {
          if (!dc.dnsHostName) throw new Error('Directory server object is missing for domain controller ' + dc.id);
          const flags = [dc.isPdcEmulator ? '[PDC]' : '', dc.isGlobalCatalog ? '[GC]' : '',
            dc.promotionState === 'active' ? '[DS]' : `[${dc.promotionState}]`].filter(Boolean).join(' ');
          io.writeLine(`    ${dc.dnsHostName.padEnd(32)} ${flags}${dc.siteName ? ` [site: ${dc.siteName}]` : ''}`);
        }
        io.writeLine('The command completed successfully');
        return 0;
      }
      const dsgetdcArg = argv.find(a => /^\/dsgetdc(?::|$)/i.test(a));
      if (dsgetdcArg) {
        const dc = await WS.domain.locateDomainController(dsgetdcArg.split(':')[1]);
        const netlogonFlags = { PDC: 1, GC: 4, LDAP: 8, DS: 16, KDC: 32, TIMESERV: 64, CLOSEST: 128, WRITABLE: 256 };
        const flags = Object.keys(netlogonFlags).filter(name => dc.flags & netlogonFlags[name]).join(' ');
        io.writeLine(`           DC: \\\\${dc.dnsHostName}`);
        io.writeLine(`      Address: \\\\${dc.address}`);
        io.writeLine(`     Dom Name: ${dc.dnsDomainName}`);
        io.writeLine(`  Forest Name: ${dc.dnsForestName}`);
        io.writeLine(` Dc Site Name: ${dc.dcSiteName}`);
        io.writeLine(`        Flags: ${flags}`);
        io.writeLine('The command completed successfully');
        return 0;
      }
      if (argv.some(a => lc(a) === '/domain_trusts')) {
        const info = await WS.domain.getDomainInfo();
        io.writeLine('List of domain trusts:');
        io.writeLine(`    0: ${info.netbiosName} ${info.dnsName} (NT 5) (Forest Tree Root) (Primary Domain) (Native)`);
        io.writeLine('The command completed successfully');
        return 0;
      }
      io.writeLine('ERROR: Unsupported nltest option. Supported: /dclist, /dsgetdc, /domain_trusts');
      return 1;
    } catch (cause) {
      io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : String(cause)));
      return 1;
    }
  });

  defineNative('setspn', async (argv, io) => {
    if (!argv.length || argv.some(a => /^[/-]\?$/.test(a))) {
      io.writeLine('Usage: setspn [-T <domain>] -Q <SPN> | -L <account>');
      return 0;
    }
    if (!WS.domain) { io.writeLine('ERROR: Domain services are unavailable.'); return 1; }
    let queryPattern = null;
    let listAccount = null;
    for (let i = 0; i < argv.length; i++) {
      const f = lc(argv[i]);
      if (f === '-t' || f === '/t') { i++; continue; }
      if (f === '-q' || f === '/q') { queryPattern = argv[++i] || '*/*'; }
      else if (f === '-l' || f === '/l') { listAccount = argv[++i] || ''; }
    }
    if (!queryPattern && !listAccount) {
      io.writeLine('Usage: setspn [-T <domain>] -Q <SPN> | -L <account>');
      return 1;
    }
    try {
      const info = await WS.domain.getDomainInfo();
      if (!info) { io.writeLine('ERROR: Unable to locate a domain controller.'); return 1; }
      const entries = await WS.domain.listSpns(listAccount ? { account: listAccount } : { pattern: queryPattern });
      if (listAccount) {
        io.writeLine(`Registered ServicePrincipalNames for ${entries[0]?.dn || listAccount}:`);
        for (const spn of entries[0]?.spns || []) io.writeLine('        ' + spn);
        return 0;
      }
      io.writeLine(`Checking domain ${info.distinguishedName || info.dnsName}`);
      for (const entry of entries) {
        io.writeLine(entry.dn || entry.account);
        for (const spn of entry.spns) io.writeLine('        ' + spn);
      }
      io.writeLine('');
      io.writeLine(entries.length ? `Existing SPN found! (${entries.reduce((n, e) => n + e.spns.length, 0)} SPN(s))` : 'No such SPN found.');
      return 0;
    } catch (cause) {
      io.writeLine('ERROR: ' + (cause instanceof Error ? cause.message : String(cause)));
      return 1;
    }
  });

  defineNative('netstat', (argv, io) => {
    const flags = argv.join(' ').toLowerCase();
    if (flags.includes('/?') || flags.includes('-?')) {
      io.writeLine('\nDisplays protocol statistics and current TCP/IP network connections.\n\nNETSTAT [-a] [-n] [-o]\n');
      return 0;
    }
    const showPid = flags.includes('o');
    const numeric = flags.includes('n');
    const procs = WS.proc?.list ? WS.proc.list() : [];
    const pidForService = svcName => {
      const hit = procs.find(p => Array.isArray(p.services) && p.services.some(s => lc(s) === lc(svcName)));
      return hit ? hit.pid : (procs.find(p => p.key === 'lsass')?.pid || 4);
    };
    const bindings = WS.kvm?.machine()?.ports?.list ? WS.kvm.machine().ports.list() : [];
    const sorted = bindings.slice().sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
    io.writeLine('\nActive Connections\n');
    io.writeLine(showPid
      ? '  Proto  Local Address          Foreign Address        State           PID'
      : '  Proto  Local Address          Foreign Address        State');
    const foreignAddr = '0.0.0.0:0';
    for (const item of sorted) {
      const proto = String(item.protocol).toUpperCase();
      const local = `${item.address || '0.0.0.0'}:${item.port}`;
      const state = proto === 'TCP' ? 'LISTENING' : '';
      const pid = showPid ? String(pidForService(item.serviceName || '')) : '';
      io.writeLine(
        `  ${proto.padEnd(6)} ${local.padEnd(22)} ${foreignAddr.padEnd(22)} ${state.padEnd(15)}${showPid ? ' ' + pid : ''}`.replace(/\s+$/, '')
      );
    }
    // Established SMB sessions/connections are real volatile state.
    const machine = WS.kvm?.machine();
    const ephemeral = sessionId => 49152 + (parseInt(String(sessionId).replace(/^0x/, ''), 16) % 16000 || 0);
    const clientState = machine?.getVolatile?.('lab.smbClient');
    for (const c of clientState?.connections || []) {
      const localIp = WS.net.resolveRoute(c.serverAddress)?.srcIp || '0.0.0.0';
      const local = `${localIp}:${ephemeral(c.sessionId)}`;
      const foreign = `${c.serverAddress}:445`;
      io.writeLine(`  TCP    ${local.padEnd(22)} ${foreign.padEnd(22)} ${'ESTABLISHED'.padEnd(15)}${showPid ? ' 4' : ''}`.replace(/\s+$/, ''));
    }
    const serverState = machine?.getVolatile?.('lab.smbServer');
    for (const session of serverState?.sessions || []) {
      const localIp = WS.net.primaryIp() || '0.0.0.0';
      const local = `${localIp}:445`;
      const foreign = `${session.clientAddress}:${ephemeral(session.sessionId)}`;
      io.writeLine(`  TCP    ${local.padEnd(22)} ${foreign.padEnd(22)} ${'ESTABLISHED'.padEnd(15)}${showPid ? ' 4' : ''}`.replace(/\s+$/, ''));
    }
    recordQuery(io, 'netstat', argv.join(' '));
    return 0;
  });

  /* ================================================================ sc */
  const SC_START = { Automatic: '2   AUTO_START', AutomaticDelayedStart: '2   AUTO_START  (DELAYED)', Manual: '3   DEMAND_START', Disabled: '4   DISABLED' };
  function scTypeLine(s) { return s.serviceType === 'share' ? '20  WIN32_SHARE_PROCESS' : '10  WIN32_OWN_PROCESS'; }
  function scState(io, s, display) {
    io.writeLine(`\nSERVICE_NAME: ${s.name}`);
    if (display) io.writeLine(`DISPLAY_NAME: ${s.display}`);
    io.writeLine(`        TYPE               : ${scTypeLine(s)}`);
    io.writeLine(`        STATE              : ${s.status === 'Running' ? '4  RUNNING' : '1  STOPPED'}`);
    if (s.status === 'Running') io.writeLine(`                                (${s.canStop ? 'STOPPABLE' : 'NOT_STOPPABLE'}, NOT_PAUSABLE, ${s.canStop ? 'ACCEPTS_SHUTDOWN' : 'IGNORES_SHUTDOWN'})`);
    io.writeLine(`        WIN32_EXIT_CODE    : ${s.status === 'Running' ? '0  (0x0)' : '1077  (0x435)'}`);
    io.writeLine('        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0');
  }
  defineNative('sc', async (argv, io) => {
    const a = argv.slice();
    let remoteServer = null;
    if (a[0] && /^\\\\/.test(a[0])) remoteServer = a.shift().replace(/^\\\\/, '');
    const cmd = lc(a[0] || '');
    const name = a[1];
    if (remoteServer && (cmd === 'query' || cmd === 'queryex' || cmd === 'qc')) {
      // Remote SCM access is an RPC call to the svcctl interface on
      // the target: mapper -> endpoint -> bind -> authn -> authz.
      const identity = (io.session && io.session.identity) || WS.session;
      const r = WS.rpcLab ? WS.rpcLab.call({ target: remoteServer,
        uuid: '367abb81-9844-35f1-ad32-98f038001003', version: '2.0',
        protocol: 'ncacn_np',
        operation: name && !/^(type|state|bufsize|ri|group)=$/i.test(name)
          ? 'QueryServiceStatus' : 'EnumServicesStatus',
        identity, args: { service: name } })
        : { ok: false, code: 1722, message: 'The RPC server is unavailable.' };
      if (WS.rpcLab) WS.rpcLab.record('sc-remote-' + cmd,
        '\\\\' + remoteServer + ' ' + (name || ''), r.ok, identity,
        { callId: r.trace && r.trace.id, code: r.ok ? 0 : r.code, stage: r.stage || null });
      if (!r.ok) {
        io.writeLine(`[SC] ${cmd === 'qc' ? 'OpenSCManager' : 'EnumQueryServicesStatus:OpenService'} FAILED ${r.code}:\n\n${r.message}\n`);
        return r.code;
      }
      if (r.result.services) {
        for (const svc of r.result.services.filter(x => x.status === 'Running'))
          scState(io, WS.svc.get(svc.name), true);
        return 0;
      }
      const svc = WS.svc.get(r.result.name);
      recordQuery(io, 'sc-' + cmd, svc.name);
      if (cmd === 'qc') {
        io.writeLine('[SC] QueryServiceConfig SUCCESS\n');
        io.writeLine(`SERVICE_NAME: ${svc.name}\n        TYPE               : ${scTypeLine(svc)}\n        START_TYPE         : ${SC_START[svc.startType]}\n        ERROR_CONTROL      : 1   NORMAL\n        BINARY_PATH_NAME   : ${svc.path || ''}\n        LOAD_ORDER_GROUP   :\n        TAG                : 0\n        DISPLAY_NAME       : ${svc.display}`);
        io.writeLine(`        DEPENDENCIES       : ${svc.dependsOn.join('\n                           : ')}`);
        io.writeLine(`        SERVICE_START_NAME : ${svc.logon === 'Local System' ? 'LocalSystem' : 'NT AUTHORITY\\' + svc.logon.replace(/ /g, '')}`);
        return 0;
      }
      scState(io, svc, false);
      if (cmd === 'queryex') io.writeLine(`        PID                : ${r.result.pid}\n        FLAGS              :`);
      return 0;
    }
    if (remoteServer) {
      io.writeLine(`[SC] OpenSCManager FAILED 1722:\n\nThe RPC server is unavailable.\n`);
      return 1722;
    }
    const notFound = op => { io.writeLine(`[SC] ${op} FAILED 1060:\n\nThe specified service does not exist as an installed service.\n`); return 1060; };
    if (cmd === 'query' || cmd === 'queryex') {
      if (!name || /^(type|state|bufsize|ri|group)=$/i.test(name)) {
        recordQuery(io, 'sc-' + cmd, a.join(' '));
        const all = a.some((x, i) => lc(x) === 'state=' && lc(a[i + 1]) === 'all');
        const inactive = a.some((x, i) => lc(x) === 'state=' && lc(a[i + 1]) === 'inactive');
        for (const s of WS.svc.list().filter(x => all || (inactive ? x.status !== 'Running' : x.status === 'Running'))) scState(io, s, true);
        return 0;
      }
      const found = WS.svc.get(name);
      if (!found) {
        if (WS.rpcLab) WS.rpcLab.record('sc-local-' + cmd, name, false,
          (io.session && io.session.identity) || WS.session, { code: 1060 });
        return notFound('EnumQueryServicesStatus:OpenService');
      }
      // Named query opens the service object with SERVICE_QUERY_STATUS.
      const q = WS.svc.queryStatus(found.name);
      if (!q.ok) {
        if (WS.rpcLab) WS.rpcLab.record('sc-local-' + cmd, found.name, false,
          (io.session && io.session.identity) || WS.session, { code: q.code || 5 });
        io.writeLine(`[SC] EnumQueryServicesStatus:OpenService FAILED ${q.code || 5}:\n\n${q.error || 'Access is denied.'}\n`);
        return q.code || 5;
      }
      const s = q.service;
      recordQuery(io, 'sc-' + cmd, s.name);
      if (WS.rpcLab) WS.rpcLab.record('sc-local-' + cmd, s.name, true,
        (io.session && io.session.identity) || WS.session, { code: 0 });
      scState(io, s, false);
      if (cmd === 'queryex') io.writeLine(`        PID                : ${s.status === 'Running' ? WS.proc.pidOfService(s.name) : 0}\n        FLAGS              :`);
      return 0;
    }
    if (cmd === 'qc') {
      const found = WS.svc.get(name || '');
      if (!found) return notFound('OpenService');
      const q = WS.svc.queryConfig(found.name);
      if (!q.ok) { io.writeLine(`[SC] OpenService FAILED ${q.code || 5}:\n\n${q.error || 'Access is denied.'}\n`); return q.code || 5; }
      const s = q.service;
      recordQuery(io, 'sc-qc', s.name);
      io.writeLine('[SC] QueryServiceConfig SUCCESS\n');
      io.writeLine(`SERVICE_NAME: ${s.name}\n        TYPE               : ${scTypeLine(s)}\n        START_TYPE         : ${SC_START[s.startType]}\n        ERROR_CONTROL      : 1   NORMAL\n        BINARY_PATH_NAME   : ${s.path || ''}\n        LOAD_ORDER_GROUP   :\n        TAG                : 0\n        DISPLAY_NAME       : ${s.display}`);
      io.writeLine(`        DEPENDENCIES       : ${s.dependsOn.join('\n                           : ')}`);
      io.writeLine(`        SERVICE_START_NAME : ${s.logon === 'Local System' ? 'LocalSystem' : 'NT AUTHORITY\\' + s.logon.replace(/ /g, '')}`);
      return 0;
    }
    if (cmd === 'start') {
      const s = WS.svc.get(name || '');
      if (!s) return notFound('StartService: OpenService');
      // SCM checks SERVICE_START before the already-running state
      // error: no access means 5, not 1056.
      const r = await WS.svc.start(s.name);
      if (!r.ok) { const code = typeof r.code === 'number' ? r.code : 1068; io.writeLine(`[SC] StartService FAILED ${code}:\n\n${r.detail || r.error}\n`); return code; }
      io.writeLine(`\nSERVICE_NAME: ${s.name}\n        TYPE               : ${scTypeLine(s)}\n        STATE              : 2  START_PENDING\n                                (NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\n        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x7d0\n        PID                : ${1000 + U.hashStr(s.name) % 4000}\n        FLAGS              :`);
      return 0;
    }
    if (cmd === 'stop') {
      const s = WS.svc.get(name || '');
      if (!s) return notFound('ControlService: OpenService');
      // SCM checks SERVICE_STOP before state errors (1062/1052/1051).
      const r = await WS.svc.stop(s.name);
      if (!r.ok) { const code = typeof r.code === 'number' ? r.code : 5; io.writeLine(`[SC] ControlService FAILED ${code}:\n\n${r.detail || r.error}\n`); return code; }
      io.writeLine(`\nSERVICE_NAME: ${s.name}\n        TYPE               : ${scTypeLine(s)}\n        STATE              : 3  STOP_PENDING\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0`);
      return 0;
    }
    if (cmd === 'config') {
      const s = WS.svc.get(name || '');
      if (!s) return notFound('OpenService');
      const i = a.findIndex(x => /^start=/i.test(x));
      if (i < 0 || lc(a[i]) !== 'start=' || !a[i + 1]) {
        io.writeLine('DESCRIPTION:\n        Modifies a service entry in the registry and Service Database.\nUSAGE:\n        sc <server> config [service name] <option1> <option2>...\n\nOPTIONS:\nNOTE: The option name includes the equal sign.\n      A space is required between the equal sign and the value.\n      To remove the dependency, use a single / as dependency value.\n type= <own|share|interact|kernel|filesys|rec|adapt|userown|usershare>\n start= <boot|system|auto|demand|disabled|delayed-auto>');
        return 1639;
      }
      if (!WS.svc.accessCheck(s.name, 'changeConfig')) { io.writeLine('[SC] OpenService FAILED 5:\n\nAccess is denied.\n'); return 5; }
      const map = { auto: 'Automatic', demand: 'Manual', disabled: 'Disabled', 'delayed-auto': 'AutomaticDelayedStart' };
      const v = map[lc(a[i + 1])];
      if (!v) { io.writeLine('[SC] ChangeServiceConfig FAILED 87:\n\nThe parameter is incorrect.\n'); return 87; }
      const r = WS.svc.setStartup(s.name, v);
      if (!r.ok) { const code = typeof r.code === 'number' ? r.code : 5; io.writeLine(`[SC] ChangeServiceConfig FAILED ${code}:\n\n${r.detail || r.error}\n`); return code; }
      io.writeLine('[SC] ChangeServiceConfig SUCCESS');
      return 0;
    }
    if (cmd === 'sdshow') {
      const s = WS.svc.get(name || '');
      if (!s) return notFound('OpenService');
      const r = WS.svc.sdshow(s.name);
      if (!r || !r.ok) { io.writeLine(`[SC] QueryServiceObjectSecurity FAILED ${r && r.code || 5}:\n\n${r && r.error || 'Access is denied.'}\n`); return r && r.code || 5; }
      if (WS.fs.recordDacl) WS.fs.recordDacl('sdshow', s.name, true);
      if (WS.fs.recordSd) WS.fs.recordSd('sdshow', s.name, true);
      recordQuery(io, 'sc-sdshow', s.name);
      io.writeLine('[SC] QueryServiceObjectSecurity SUCCESS\n');
      io.writeLine(r.sddl + '\n');
      return 0;
    }
    if (cmd === 'sdset') {
      const s = WS.svc.get(name || '');
      if (!s) return notFound('OpenService');
      if (!a[2]) {
        io.writeLine('DESCRIPTION:\n        Sets the security descriptor of a service object.\nUSAGE:\n        sc <server> sdset [service name] [service security descriptor in SDDL form]');
        return 1639;
      }
      const r = WS.svc.sdset(s.name, a[2]);
      if (!r || !r.ok) { io.writeLine(`[SC] SetServiceObjectSecurity FAILED ${r && r.code || 5}:\n\n${r && r.error || 'Access is denied.'}\n`); return r && r.code || 5; }
      if (WS.fs.recordDacl) WS.fs.recordDacl('sdset', s.name, true);
      if (WS.fs.recordSd) WS.fs.recordSd('sdset', s.name, true);
      recordQuery(io, 'sc-sdset', s.name);
      io.writeLine('[SC] SetServiceObjectSecurity SUCCESS');
      return 0;
    }
    io.writeLine('DESCRIPTION:\n        SC is a command line program used for communicating with the\n        Service Control Manager and services.\nUSAGE:\n        sc <server> [command] [service name] <option1> <option2>...\n\n        Commands:\n          query-----------Queries the status for a service, or\n                          enumerates the status for types of services.\n          queryex---------Queries the extended status for a service.\n          start-----------Starts a service.\n          stop------------Sends a STOP request to a service.\n          config----------Changes the configuration of a service (persistent).\n          qc--------------Queries the configuration information for a service.\n          sdshow----------Displays the security descriptor of a service.\n          sdset-----------Sets the security descriptor of a service.');
    return 0;
  });

  /* ================================================================ netsh */
  function kv(args) {
    const o = {}; const pos = [];
    for (const a of args) { const m = a.match(/^(\w+)=(.*)$/); if (m) o[lc(m[1])] = m[2].replace(/^"|"$/g, ''); else pos.push(a.replace(/^"|"$/g, '')); }
    return { o, pos };
  }
  function netshFirewallRule(rest, io) {
    const op = lc(rest[0] || '');
    const { o } = kv(rest.slice(1));
    if (op === 'add' && lc(rest[1]) === 'rule') {
      if (!o.name || !o.dir || !o.action) { io.writeLine('\nA specified value is not valid.\n\nUsage: add rule name=<string>\n      dir=in|out\n      action=allow|block|bypass\n      [program=<program path>]\n      [service=<service short name>|any]\n      [description=<string>]\n      [enable=yes|no (default=yes)]\n      [profile=public|private|domain|any[,...]]\n      [localip=any|<IPv4 address>|<IPv6 address>|<subnet>|<range>|<list>]\n      [protocol=0-255|icmpv4|icmpv6|icmpv4:type,code|icmpv6:type,code|\n         tcp|udp|any (default=any)]\n      [localport=0-65535|<port range>[,...]|RPC|RPC-EPMap|IPHTTPS|any (default=any)]\n'); return 1; }
      const r = WS.fw.newRule({ displayName: o.name, direction: lc(o.dir) === 'out' ? 'Outbound' : 'Inbound', action: lc(o.action) === 'block' ? 'Block' : 'Allow', protocol: o.protocol ? o.protocol.toUpperCase().replace('ICMPV4', 'ICMPv4').replace('ICMPV6', 'ICMPv6') : 'Any', localPort: o.localport, remotePort: o.remoteport,
        localAddress: o.localip, remoteAddress: o.remoteip, enabled: lc(o.enable || 'yes') !== 'no', profile: o.profile || 'Any', program: o.program, service: o.service, description: o.description });
      if (!r.ok) { io.writeLine(r.error); return 1; }
      io.writeLine('Ok.\n'); return 0;
    }
    if (op === 'delete' && lc(rest[1]) === 'rule') {
      const r = WS.fw.removeRule(o.name || '');
      if (!r.ok) { io.writeLine('\nNo rules match the specified criteria.\n'); return 1; }
      io.writeLine(`\nDeleted ${r.count} rule(s).\nOk.\n`); return 0;
    }
    if (op === 'set' && lc(rest[1]) === 'rule') {
      const ni = rest.findIndex(x => lc(x) === 'new');
      const sel = kv(rest.slice(2, ni < 0 ? undefined : ni)).o;
      const nw = ni < 0 ? {} : kv(rest.slice(ni + 1)).o;
      const rules = sel.group ? WS.fw.rules({ group: sel.group }) : WS.fw.find(sel.name || '');
      if (!rules.length) { io.writeLine('\nNo rules match the specified criteria.\n'); return 1; }
      const props = {};
      if (nw.enable) props.enabled = /yes/i.test(nw.enable);
      if (nw.action) props.action = lc(nw.action) === 'block' ? 'Block' : 'Allow';
      if (nw.name) props.displayName = nw.name;
      if (nw.description != null) props.description = nw.description;
      if (nw.profile) props.profile = nw.profile;
      if (nw.protocol) props.protocol = nw.protocol;
      if (nw.localport) props.localPort = nw.localport;
      if (nw.remoteport) props.remotePort = nw.remoteport;
      if (nw.localip) props.localAddress = nw.localip;
      if (nw.remoteip) props.remoteAddress = nw.remoteip;
      if (nw.program) props.program = nw.program;
      for (const r of rules) { const res = WS.fw.setRule(r.name, props); if (!res.ok) { io.writeLine(`\n${res.error}\n`); return 1; } }
      io.writeLine(`\nUpdated ${rules.length} rule(s).\nOk.\n`); return 0;
    }
    if (op === 'show' && lc(rest[1]) === 'rule') {
      const rules = !o.name || lc(o.name) === 'all' ? WS.fw.rules() : WS.fw.find(o.name);
      if (!rules.length) { io.writeLine('No rules match the specified criteria.'); return 1; }
      for (const r of rules) {
        const f = WS.fw.ruleDefaults(r);
        io.writeLine(`\nRule Name:                            ${r.displayName}\n----------------------------------------------------------------------\nEnabled:                              ${r.enabled ? 'Yes' : 'No'}\nDirection:                            ${r.direction === 'Inbound' ? 'In' : 'Out'}\nProfiles:                             ${r.profile === 'Any' ? 'Domain,Private,Public' : r.profile.replace(/\s/g, '')}\nGrouping:                             ${r.group}\nLocalIP:                              ${f.localAddress}\nRemoteIP:                             ${f.remoteAddress}\nProtocol:                             ${r.protocol}${['TCP', 'UDP'].includes(r.protocol) ? `\nLocalPort:                            ${r.localPort}\nRemotePort:                           ${f.remotePort}` : ''}\nEdge traversal:                       ${f.edgeTraversal === 'Allow' ? 'Yes' : 'No'}\nAction:                               ${r.action}`);
      }
      io.writeLine('Ok.\n'); return 0;
    }
    io.writeLine(`The following command was not found: advfirewall firewall ${rest.join(' ')}.`);
    return 1;
  }
  function netshAdvfirewall(rest, io) {
    const op = lc(rest[0] || '');
    if (op === 'firewall') return netshFirewallRule(rest.slice(1), io);
    const profMap = { allprofiles: ['Domain', 'Private', 'Public'], domainprofile: ['Domain'], privateprofile: ['Private'], publicprofile: ['Public'], currentprofile: [WS.fw.activeProfile()] };
    if (op === 'set' && profMap[lc(rest[1])]) {
      const what = lc(rest[2] || '');
      if (what === 'state') {
        const on = lc(rest[3] || '') === 'on';
        if (!['on', 'off'].includes(lc(rest[3] || ''))) { io.writeLine('\nA specified value is not valid.\n'); return 1; }
        for (const p of profMap[lc(rest[1])]) WS.fw.setProfile(p, { enabled: on });
        io.writeLine('Ok.\n'); return 0;
      }
      if (what === 'firewallpolicy') {
        const [inb, outb] = String(rest[3] || '').split(',');
        for (const p of profMap[lc(rest[1])]) WS.fw.setProfile(p, { inbound: /allow/i.test(inb) ? 'Allow' : 'Block', blockAll: /blockinboundalways/i.test(inb), outbound: /block/i.test(outb) ? 'Block' : 'Allow' });
        io.writeLine('Ok.\n'); return 0;
      }
      if (what === 'logging') {
        const key = lc(rest[3] || ''), val = rest.slice(4).join(' ').replace(/^"|"$/g, '');
        const props = key === 'droppedconnections' ? { logDropped: lc(val) === 'enable' } : key === 'allowedconnections' ? { logAllowed: lc(val) === 'enable' }
          : key === 'filename' ? { logFile: val } : key === 'maxfilesize' ? { logMaxKB: +val } : null;
        if (!props || ((key === 'droppedconnections' || key === 'allowedconnections') && !/^(enable|disable|notconfigured)$/i.test(val))) { io.writeLine('\nA specified value is not valid.\n'); return 1; }
        for (const p of profMap[lc(rest[1])]) { const r = WS.fw.setProfile(p, props); if (!r.ok) { io.writeLine(`\n${r.error}\n`); return 1; } }
        io.writeLine('Ok.\n'); return 0;
      }
    }
    if (op === 'show' && profMap[lc(rest[1])]) {
      for (const p of profMap[lc(rest[1])]) {
        const pr = WS.fw.profile(p);
        io.writeLine(`\n${p} Profile Settings: \n----------------------------------------------------------------------\nState                                 ${pr.enabled ? 'ON' : 'OFF'}\nFirewall Policy                       ${pr.blockAll ? 'BlockInboundAlways' : pr.inbound + 'Inbound'},${pr.outbound}Outbound\nLocalFirewallRules                    N/A (GPO-store only)\nLocalConSecRules                      N/A (GPO-store only)\nInboundUserNotification               ${pr.notify ? 'Enable' : 'Disable'}\nRemoteManagement                      Disable\nUnicastResponseToMulticast            Enable\n\nLogging:\nLogAllowedConnections                 ${pr.logAllowed ? 'Enable' : 'Disable'}\nLogDroppedConnections                 ${pr.logDropped ? 'Enable' : 'Disable'}\nFileName                              ${pr.logFile}\nMaxFileSize                           ${pr.logMaxKB}`);
      }
      io.writeLine('Ok.\n'); return 0;
    }
    if (op === 'reset') { WS.fw.restoreDefaults(); io.writeLine('Ok.\n'); return 0; }
    if (op === 'export' || op === 'import') {
      const path = rest.slice(1).join(' ').replace(/^"|"$/g, '');
      if (!path) { io.writeLine(`\nUsage: ${op} <path>\n`); return 1; }
      try {
        if (op === 'export') WS.fs.writeFile(path, WS.fw.exportPolicy(), io.cwd);
        else { const r = WS.fw.importPolicy(WS.fs.readFile(path, io.cwd)); if (!r.ok) { io.writeLine(`\n${r.error}\n`); return 1; } }
      } catch (e) { io.writeLine(`\nAn error occurred while attempting to contact the Windows Defender Firewall service. Make sure that the service is running and try your request again.\n`); return 1; }
      io.writeLine('Ok.\n'); return 0;
    }
    io.writeLine(`The following command was not found: advfirewall ${rest.join(' ')}.`);
    return 1;
  }
  function netshInterface(rest, io) {
    let r = rest.slice();
    const fam = lc(r[0] || '');
    if (fam === 'show' && lc(r[1] || '') === 'interface') {
      io.writeLine('\nAdmin State    State          Type             Interface Name\n-------------------------------------------------------------------------');
      for (const a of WS.net.adapters()) io.writeLine(`${(a.enabled ? 'Enabled' : 'Disabled').padEnd(15)}${(WS.net.status(a) === 'Up' || WS.net.status(a) === 'Duplicate' ? 'Connected' : 'Disconnected').padEnd(15)}${'Dedicated'.padEnd(17)}${a.name}`);
      io.writeLine(''); return 0;
    }
    if (fam === 'set' && lc(r[1] || '') === 'interface') {
      const { o, pos } = kv(r.slice(2));
      const name = o.name || o.interface || pos[0];
      const ad = WS.net.adapter(name);
      if (!ad) { io.writeLine('The filename, directory name, or volume label syntax is incorrect.\n'); return 1; }
      if (o.admin) WS.net.setEnabled(ad.name, /enable/i.test(o.admin));
      if (o.newname) WS.net.rename(ad.name, o.newname);
      return 0;
    }
    if (!['ipv4', 'ip'].includes(fam)) { io.writeLine(`The following command was not found: interface ${rest.join(' ')}.`); return 1; }
    r = r.slice(1);
    const op = lc(r[0] || ''), what = lc(r[1] || '');
    const { o, pos } = kv(r.slice(2));
    // Tagged arguments occupy their normal slots; remaining positionals fill the gaps.
    // e.g. name=Ethernet static 192.168.1.10 255.255.255.0 192.168.1.1
    if (o.interface && !o.name) o.name = o.interface;
    if (o.addr && !o.address) o.address = o.addr;
    const slots = what === 'address' ? ['name', 'source', 'address', 'mask', 'gateway']
      : op === 'set' ? ['name', 'source', 'address'] : ['name', 'address', 'index'];
    let pi = 0;
    for (const slot of slots) if (o[slot] == null && pi < pos.length) o[slot] = pos[pi++];
    const name = o.name;
    if (op === 'show' && (what === 'config' || what === 'addresses' || what === 'dnsservers' || what === 'dns')) {
      for (const a of WS.net.adapters().filter(x => !name || x.name.toLowerCase() === name.toLowerCase())) {
        if (!a.enabled) continue;
        io.writeLine(`\nConfiguration for interface "${a.name}"`);
        if (what !== 'dnsservers' && what !== 'dns') {
          io.writeLine(`    DHCP enabled:                         ${a.dhcp ? 'Yes' : 'No'}`);
          if (a.ip) io.writeLine(`    IP Address:                           ${a.ip}\n    Subnet Prefix:                        ${U.networkOf(a.ip, a.prefix)}/${a.prefix} (mask ${U.prefixToMask(a.prefix)})`);
          if (a.gateway) io.writeLine(`    Default Gateway:                      ${a.gateway}\n    Gateway Metric:                       ${a.dhcp ? 0 : 256}`);
          io.writeLine('    InterfaceMetric:                      15');
        }
        if (what !== 'addresses') {
          if (a.dnsDhcp) io.writeLine(`    DNS servers configured through DHCP:  ${a.dnsServers.join('\n                                          ') || 'None'}`);
          else io.writeLine(`    Statically Configured DNS Servers:    ${a.dnsServers.join('\n                                          ') || 'None'}`);
          io.writeLine('    Register with which suffix:           Primary only');
        }
        if (what === 'config') io.writeLine(`    ${a.dhcp ? 'WINS servers configured through DHCP:' : 'Statically Configured WINS Servers:'}   None`);
      }
      if (!name && what === 'config') io.writeLine('\nConfiguration for interface "Loopback Pseudo-Interface 1"\n    DHCP enabled:                         No\n    IP Address:                           127.0.0.1\n    Subnet Prefix:                        127.0.0.0/8 (mask 255.0.0.0)\n    InterfaceMetric:                      75\n    Statically Configured DNS Servers:    None\n    Register with which suffix:           Primary only\n    Statically Configured WINS Servers:   None');
      io.writeLine('');
      return 0;
    }
    const ad = WS.net.adapter(name || '');
    if ((op === 'set' || op === 'add' || op === 'delete') && !ad) { io.writeLine('The filename, directory name, or volume label syntax is incorrect.\n'); return 1; }
    if (op === 'set' && what === 'address') {
      const source = lc(o.source || '');
      if (source === 'dhcp') { WS.net.setDhcp(ad.name); io.writeLine(''); return 0; }
      const ip = o.address, mask = o.mask, gw = o.gateway;
      if (!U.isValidIp(ip || '')) { io.writeLine(`Invalid address parameter (${ip}). It should be a valid IPv4 address.\n`); return 1; }
      if (mask && !U.isValidMask(mask)) { io.writeLine(`Invalid mask parameter (${mask}).\n`); return 1; }
      const res = WS.net.setStatic(ad.name, { ip, mask: mask || '255.255.255.0', gateway: gw && lc(gw) !== 'none' ? gw : null });
      if (!res.ok) { io.writeLine(res.error + '\n'); return 1; }
      io.writeLine('');
      return 0;
    }
    if (op === 'set' && (what === 'dnsservers' || what === 'dnsserver' || what === 'dns')) {
      const source = lc(o.source || '');
      if (source === 'dhcp') { WS.net.setDnsServers(ad.name, null); io.writeLine(''); return 0; }
      const addr = o.address;
      if (!addr || lc(addr) === 'none') { WS.net.setDnsServers(ad.name, []); io.writeLine(''); return 0; }
      if (!U.isValidIp(addr)) { io.writeLine(`The configured DNS server is incorrect or does not exist.\n`); return 1; }
      WS.net.setDnsServers(ad.name, [addr]);
      io.writeLine('');
      return 0;
    }
    if (op === 'add' && (what === 'dnsservers' || what === 'dnsserver' || what === 'dns')) {
      const addr = o.address;
      if (!U.isValidIp(addr || '')) { io.writeLine(`The configured DNS server is incorrect or does not exist.\n`); return 1; }
      const list = ad.dnsServers.filter(x => x !== addr);
      const idx = o.index ? Math.max(0, +o.index - 1) : list.length;
      list.splice(idx, 0, addr);
      WS.net.setDnsServers(ad.name, list);
      io.writeLine('');
      return 0;
    }
    if (op === 'delete' && (what === 'dnsservers' || what === 'dnsserver' || what === 'dns')) {
      const addr = o.address;
      WS.net.setDnsServers(ad.name, !addr || lc(addr) === 'all' ? [] : ad.dnsServers.filter(x => x !== addr));
      io.writeLine('');
      return 0;
    }
    io.writeLine(`The following command was not found: interface ${rest.join(' ')}.`);
    return 1;
  }
  async function netshRun(args, io) {
    const ctx = lc(args[0] || '');
    if ((ctx === 'int' || ctx === 'interface')
      && lc(args[1] || '') === 'ipv4' && lc(args[2] || '') === 'show'
      && lc(args[3] || '') === 'dynamicport') {
      io.writeLine(`\nProtocol ${lc(args[4] || 'tcp')} Dynamic Port Range\n---------------------------------\nStart Port      : 49152\nNumber of Ports : 16384\n`);
      if (WS.rpcLab) WS.rpcLab.record('netsh-dynamicport', args.join(' '), true,
        (io.session && io.session.identity) || WS.session);
      return 0;
    }
    if ((((ctx === 'interface' || ctx === 'int')))) {
      io.writeLine('netsh interface is not supported in Hosted mode yet. Use the migrated NetTCPIP cmdlets for shared Lab network configuration.');
      return 1;
    }
    if (ctx === 'interface' || ctx === 'int') return netshInterface(args.slice(1), io);
    if (ctx === 'advfirewall') return netshAdvfirewall(args.slice(1), io);
    if (ctx === 'firewall') { io.writeLine('\nIMPORTANT: Command executed successfully.\nHowever, "netsh firewall" is deprecated;\nuse "netsh advfirewall firewall" instead.\nFor more information on using "netsh advfirewall firewall" commands\ninstead of "netsh firewall", see KB article 947709\nat https://go.microsoft.com/fwlink/?linkid=121488 .\n'); return 0; }
    if (ctx === 'winsock' && lc(args[1] || '') === 'reset') { io.writeLine('NotSupported: netsh winsock reset is not implemented in this simulation.'); return 1; }
    if (ctx === '/?' || ctx === '?' || ctx === 'help') { io.writeLine('\nUsage: netsh [-a AliasFile] [-c Context] [-r RemoteMachine] [-u [DomainName\\]UserName] [-p Password | *]\n             [Command | -f ScriptFile]\n\nThe following commands are available:\n\nCommands in this context:\n?              - Displays a list of commands.\nadvfirewall    - Changes to the `netsh advfirewall\' context.\ninterface      - Changes to the `netsh interface\' context.\nwinsock        - Changes to the `netsh winsock\' context.\n'); return 0; }
    io.writeLine(`The following command was not found: ${args.join(' ')}.`);
    return 1;
  }
  defineNative('netsh', async (argv, io) => {
    if (argv.length) return netshRun(argv, io);
    for (;;) {
      const line = await io.readLine({ prompt: 'netsh>' });
      if (line === null) return 0;
      const t = line.trim();
      if (!t) continue;
      if (/^(exit|bye|quit)$/i.test(t)) return 0;
      await netshRun(t.match(/(?:[^\s"]+|"[^"]*")+/g).map(x => x.replace(/^"|"$/g, '')), io);
    }
  });

  /* ================================================================ text filters for pipes */
  defineNative('findstr', (argv, io) => {
    // PowerShell argument mode splits /C:"Domain Admins" at the space;
    // rejoin the quoted literal before parsing flags.
    const joined = [];
    let pending = null;
    for (const arg of argv) {
      if (pending !== null) {
        pending += ' ' + arg;
        if (/["']$/.test(arg)) { joined.push(pending); pending = null; }
        continue;
      }
      if (/^\/c:["'][^"']*$/i.test(arg)) { pending = arg; continue; }
      joined.push(arg);
    }
    if (pending !== null) joined.push(pending);
    const flags = joined.filter(a => /^\/\w/.test(a)).map(lc);
    const terms = joined.filter(a => !/^\/\w/.test(a));
    const ci = flags.includes('/i');
    const lit = (joined.find(f => /^\/c:/i.test(f)) || '').slice(3).replace(/^["']|["']$/g, '');
    const words = lit ? [lit] : (terms[0] || '').replace(/^"|"$/g, '').split(/\s+/).filter(Boolean);
    const lines = io.input || [];
    let hit = 0;
    for (const l of lines) {
      const t = ci ? l.toLowerCase() : l;
      const m = words.some(w => t.includes(ci ? w.toLowerCase() : w));
      if (flags.includes('/v') ? !m : m) { io.writeLine(l); hit++; }
    }
    return hit ? 0 : 1;
  });
  defineNative('find', (argv, io) => {
    const flags = argv.filter(a => /^\/\w/.test(a)).map(lc);
    const term = (argv.find(a => !/^\/\w/.test(a)) || '').replace(/^"|"$/g, '');
    const ci = flags.includes('/i');
    let hit = 0;
    for (const l of io.input || []) {
      const m = (ci ? l.toLowerCase() : l).includes(ci ? term.toLowerCase() : term);
      if (flags.includes('/v') ? !m : m) { if (!flags.includes('/c')) io.writeLine(l); hit++; }
    }
    if (flags.includes('/c')) io.writeLine(String(hit));
    return hit ? 0 : 1;
  });
  defineNative('more', (argv, io) => { for (const l of io.input || []) io.writeLine(l); return 0; });
  defineNative('sort', (argv, io) => { const l = (io.input || []).slice().sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' })); if (argv.map(lc).includes('/r')) l.reverse(); l.forEach(x => io.writeLine(x)); return 0; });
  defineNative('clip', () => 0);
  defineNative('timeout', async (argv, io) => {
    const i = argv.findIndex(a => lc(a) === '/t');
    const n = Math.min(+argv[i + 1] || 0, 60);
    for (let s = n; s > 0; s--) { io.write(`\rWaiting for ${String(s).padStart(2)} seconds, press a key to continue ...`); if (!(await io.wait(1000))) { io.writeLine('\n^C'); return 1; } }
    io.writeLine(`\rWaiting for  0 seconds, press a key to continue ...`);
    return 0;
  });
  /* ================================================================ attrib / fsutil (file system tools, shared by CMD and PowerShell) */
  defineNative('attrib', (argv, io) => {
    const set = argv.filter(a => /^[+-][rhsa]+$/i.test(a));
    const flags = argv.filter(a => /^\//.test(a)).map(lc);
    const files = argv.filter(a => !/^[+-][rhsa]+$/i.test(a) && !/^\//.test(a));
    if (flags.some(f => !['/s', '/d', '/l'].includes(f))) { io.writeLine('Parameter format not correct -'); return 1; }
    const targets = files.length ? files : ['*'];
    let code = 0;
    const apply = f => {
      if (set.length) {
        let a = f.attrs || '';
        for (const s of set) for (const ch of s.slice(1)) {
          const c = ch.toUpperCase();
          a = s[0] === '+' ? (a.includes(c) ? a : a + c) : a.replace(c, '');
        }
        try { WS.fs.setAttrs(f.path, a); } catch (e) { io.writeLine(`Access denied - ${f.path}`); code = 1; }
        return;
      }
      const at = f.attrs || '';
      io.writeLine(`${at.includes('A') ? 'A' : ' '}    ${at.includes('S') ? 'S' : ' '}${at.includes('H') ? 'H' : ' '}${at.includes('R') ? 'R' : ' '}        ${f.path}`);
    };
    for (const t of targets) {
      const p = WS.fs.full(t, io.cwd);
      let list;
      if (/[*?]/.test(t)) {
        const dir = p.replace(/\\[^\\]*$/, '') || p.slice(0, 3);
        try { list = WS.fs.list(dir, null, { hidden: true }).filter(x => U.wildcardToRegex(p.replace(/^.*\\/, '')).test(x.name) && (flags.includes('/d') || x.type === 'file')); }
        catch (e) { list = []; }
        if (flags.includes('/s')) {
          // /s with a wildcard also descends: collect matches from subfolders
          const collect = d => { let items = []; try { items = WS.fs.list(d, null, { hidden: true }); } catch (e) { return; }
            for (const it of items) {
              if (U.wildcardToRegex(p.replace(/^.*\\/, '')).test(it.name) && (flags.includes('/d') || it.type === 'file') && !list.some(x => x.path === it.path)) list.push(it);
              if (it.type === 'dir' && !(it.linkType === 'Junction' && !it.junction)) collect(it.path);
            } };
          collect(dir);
        }
      } else {
        const st = WS.fs.stat(p);
        list = st ? [st] : [];
        if (st && flags.includes('/s') && st.type === 'dir') {
          const collect = d => { let items = []; try { items = WS.fs.list(d, null, { hidden: true }); } catch (e) { return; }
            for (const it of items) { if (flags.includes('/d') || it.type === 'file') list.push(it); if (it.type === 'dir' && !(it.linkType === 'Junction' && !it.junction)) collect(it.path); } };
          collect(p);
        }
      }
      if (!list.length) { io.writeLine(`File not found - ${p}`); code = 1; continue; }
      list.forEach(apply);
    }
    return code;
  });
  defineNative('fsutil', (argv, io) => {
    const [cmd, sub, ...rest] = argv.map(a => a);
    if (lc(cmd || '') === 'hardlink' && lc(sub || '') === 'list') {
      if (!rest[0]) { io.writeLine('Usage : fsutil hardlink list <filename>'); return 1; }
      try { WS.fs.hardlinkList(WS.fs.full(rest[0], io.cwd)).forEach(p => io.writeLine(p)); return 0; }
      catch (e) { io.writeLine(`Error:  ${e.message}`); return 1; }
    }
    if (lc(cmd || '') === 'hardlink' && lc(sub || '') === 'create') {
      if (!rest[0] || !rest[1]) { io.writeLine('Usage : fsutil hardlink create <newfilename> <existingfilename>'); return 1; }
      try { WS.fs.createHardLink(WS.fs.full(rest[0], io.cwd), WS.fs.full(rest[1], io.cwd)); io.writeLine(`Hardlink created for ${WS.fs.full(rest[0], io.cwd)} <<===>> ${WS.fs.full(rest[1], io.cwd)}`); return 0; }
      catch (e) { io.writeLine(`Error:  ${e.message}`); return 1; }
    }
    if (!cmd) {
      io.writeLine('---- Commands Supported ----\n\nhardlink        Hardlink management');
      return 0;
    }
    io.writeLine(`Error:  fsutil ${argv.join(' ')} is not implemented in the lab simulator.`);
    return 1;
  });
  // where.exe: searches current directory then PATH in order; PATHEXT
  // extensions appended when the pattern has none. Real files win;
  // native tools without a seeded file still resolve in System32 when
  // that directory is on the caller's PATH.
  function searchPath(name, io, includeCwd = true) {
    const env = io.session && io.session.environment ? io.session.environment() : {};
    const get = n => { const k = Object.keys(env).find(x => x.toUpperCase() === n); return k ? env[k] : ''; };
    const exts = /\.[^.\\]+$/.test(name) ? [''] : get('PATHEXT').split(';').filter(Boolean);
    const dirs = [...(includeCwd ? [io.cwd] : []), ...get('PATH').split(';').filter(Boolean)];
    const hits = [];
    for (const dir of dirs) for (const ext of exts) {
      const candidate = dir.replace(/\\$/, '') + '\\' + name + ext;
      let full;
      try { full = WS.fs.full(candidate, io.cwd); } catch (e) { continue; }
      if (WS.fs.exists(full) && !WS.fs.isDir(full) && !hits.some(h => h.toLowerCase() === full.toLowerCase())) hits.push(full);
      else if (/^c:\\windows\\system32$/i.test(dir.replace(/\\$/, ''))) {
        const nat = native(name + ext);
        if (nat && !hits.some(h => h.toLowerCase() === full.toLowerCase())) hits.push(full);
      }
    }
    return hits;
  }
  defineNative('where', (argv, io) => {
    const quiet = argv.some(a => /^\/q$/i.test(a));
    const name = argv.find(a => !/^\//.test(a));
    if (!name) { io.writeLine('INFO: Could not find files for the given pattern(s).'); return 1; }
    const hits = searchPath(name, io, true);
    if (WS.env) WS.env.record({ action: 'where', name, value: hits.join(';'), source: io.kind,
      identity: io.session.identity || WS.session, pid: io.session.pid || null, detail: io.cwd });
    if (!hits.length) { if (!quiet) io.writeLine('INFO: Could not find files for the given pattern(s).'); return 1; }
    if (!quiet) hits.forEach(h => io.writeLine(h));
    return 0;
  }, { hidden: true });
  // setx.exe: writes persistent User (or Machine with /M) registry config;
  // does not modify the calling process environment. 1024-char truncation.
  defineNative('setx', (argv, io) => {
    const machine = argv.some(a => /^\/m$/i.test(a));
    const args = argv.filter(a => !/^\/m$/i.test(a));
    if (args.length < 2) { io.writeLine('ERROR: Invalid syntax.'); return 1; }
    const name = args[0];
    let value = args.slice(1).join(' ');
    if (value.length > 1024) {
      io.writeLine('WARNING: The data being saved is truncated to 1024 characters.');
      value = value.slice(0, 1024);
    }
    try {
      WS.env.setPersistent(name, value, machine ? 'Machine' : 'User',
        io.session.identity || WS.session, { source: 'setx' });
    } catch (e) {
      io.writeLine('ERROR: Access to the registry path is denied.');
      return 1;
    }
    io.writeLine('SUCCESS: Specified value was saved.');
    return 0;
  }, { hidden: true });

  /* ================================================================ diskpart */
  /* Interactive (DISKPART> prompt) or `diskpart /s script.txt`. Works on a focus (selected disk / partition / volume) like
   * the real tool and changes disks only through WS.storage, so Disk Management and Get-Disk see every change. */
  const DP_VERSION = '10.0.26100.1';
  const VDS = 'Virtual Disk Service error:\n';
  /** diskpart's sizes stay in a unit while the value is under 10240: "1024 KB", "16 MB", "7633 MB", "40 GB". */
  function dpSize(b) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = b || 0, i = 0;
    while (v >= 10240 && i < units.length - 1) { v /= 1024; i++; }
    return `${Math.floor(v)} ${units[i]}`;
  }
  const DP_HELP = [
    ['ACTIVE', 'Mark the selected partition as active.'], ['ASSIGN', 'Assign a drive letter or mount point to the selected volume.'],
    ['ATTRIBUTES', 'Manipulate volume or disk attributes.'], ['CLEAN', 'Clear the configuration information, or all information, off the disk.'],
    ['CONVERT', 'Convert between different disk formats.'], ['CREATE', 'Create a volume, partition or virtual disk.'],
    ['DELETE', 'Delete an object.'], ['DETAIL', 'Provide details about an object.'], ['EXIT', 'Exit DiskPart.'],
    ['EXTEND', 'Extend a volume.'], ['FORMAT', 'Format the volume or partition.'], ['HELP', 'Display a list of commands.'],
    ['LIST', 'Display a list of objects.'], ['OFFLINE', 'Offline an object that is currently marked as online.'],
    ['ONLINE', 'Online an object that is currently marked as offline.'], ['REM', 'Does nothing. This is used to comment scripts.'],
    ['REMOVE', 'Remove a drive letter or mount point assignment.'], ['RESCAN', 'Rescan the computer looking for disks and volumes.'],
    ['SAN', 'Display or set the SAN policy for the currently booted OS.'], ['SELECT', 'Shift the focus to an object.'],
    ['SHRINK', 'Reduce the size of the selected volume.']
  ];
  const dpHelpText = () => [`Microsoft DiskPart version ${DP_VERSION}`, '', ...DP_HELP.map(([c, d]) => `${c.padEnd(11)} - ${d}`)].join('\n');
  async function diskpartSession(io, lines) {
    const S = WS.storage, MB = S.MB;
    const sel = { disk: null, part: null, vol: null };   // vol: 'cd' or 'n:p'
    const out = (...l) => io.writeLine(['', ...l, ''].join('\n'));
    const say = text => { out(text); return true; };
    const fail = text => { out(text); return false; };
    const vds = r => fail(VDS + (r.error || 'The operation failed.'));
    const disk = () => (sel.disk == null ? null : S.disks().find(d => d.number === sel.disk) || null);
    const part = () => { const d = disk(); return d && sel.part != null ? d.partitions.find(p => p.number === sel.part) || null : null; };
    /** Volumes in the order diskpart numbers them: the DVD drive, the boot volume, then the rest by disk and partition. */
    function volumes() {
      const v = [];
      const cd = S.cdrom();
      if (cd) v.push({ key: 'cd', cd: true, letter: cd.letter, label: '', fs: '', type: 'DVD-ROM', size: 0, status: 'No Media', info: '' });
      const parts = [];
      for (const d of S.disks()) if (d.online && d.style !== 'RAW') for (const p of d.partitions) if (p.type !== 'Reserved') parts.push({ d, p });
      parts.sort((a, b) => a.d.number - b.d.number || (b.p.letter === 'C') - (a.p.letter === 'C') || a.p.number - b.p.number);
      for (const { d, p } of parts) {
        const used = p.fs ? S.usedBytes(p) : 0;
        v.push({ key: `${d.number}:${p.number}`, disk: d.number, part: p.number, letter: p.letter, label: p.label || '', fs: p.fs || 'RAW', type: 'Partition', size: p.size, free: Math.max(0, p.size - used),
          status: 'Healthy', info: p.letter === 'C' ? 'Boot' : p.type === 'System' ? 'System' : p.type === 'Recovery' ? 'Hidden' : '', paths: (S.volumeAt(d.number, p.number) || {}).paths || [] });
      }
      return v.map((x, i) => ({ ...x, n: i }));
    }
    const volume = () => volumes().find(v => v.key === sel.vol) || null;
    const focusVolumeOf = (n, pn) => { const v = volumes().find(x => x.key === `${n}:${pn}`); sel.vol = v ? v.key : null; };
    const needDisk = () => (disk() ? null : fail('There is no disk selected.\nPlease select a disk and try again.'));
    const needPart = () => (part() ? null : fail('There is no partition selected.\nPlease select a partition and try again.'));
    const needVol = () => (volume() || part() ? null : fail('There is no volume selected.\nPlease select a volume and try again.'));
    /** The selected volume as a { disk, part } model target (a partition focus counts too). */
    const target = () => {
      const v = volume();
      if (v && v.cd) return { cd: true };
      const n = v ? v.disk : sel.disk, pn = v ? v.part : sel.part;
      const d = S.disk(n);
      const p = d && d.partitions.find(x => x.number === pn);
      return p ? { disk: d, part: p } : null;
    };
    const syntax = cmd => fail(`The arguments specified for this command are not valid.\nFor more information on the command type: HELP ${cmd}`);
    const diskTable = list => ['  Disk ###  Status         Size     Free     Dyn  Gpt', '  --------  -------------  -------  -------  ---  ---',
      ...list.map(d => `${d.number === sel.disk ? '*' : ' '} ${('Disk ' + d.number).padEnd(8)}  ${d.status.padEnd(13)}  ${dpSize(d.size).padStart(7)}  ${dpSize(d.style === 'RAW' ? d.size : d.unallocated).padStart(7)}  ${'   '}  ${d.style === 'GPT' ? ' * ' : ''}`.replace(/\s+$/, ''))].join('\n');
    const volTable = list => ['  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info', '  ----------  ---  -----------  -----  ----------  -------  ---------  --------',
      ...list.map(v => `${v.key === sel.vol ? '*' : ' '} ${('Volume ' + v.n).padEnd(10)}   ${v.letter || ' '}   ${v.label.slice(0, 11).padEnd(11)}  ${(v.fs || '').padEnd(5)}  ${v.type.padEnd(10)}  ${dpSize(v.size).padStart(7)}  ${v.status.padEnd(9)}  ${v.info}`.replace(/\s+$/, '') + (v.paths || []).map(x => '\n    ' + x).join(''))].join('\n');
    const word = (t, w) => !!t && w.startsWith(t) && t.length >= Math.min(3, w.length);
    const ptype = (d, p) => (p.type === 'Basic' ? 'Primary' : p.type);

    function run(line) {
      // a token may contain quoted parts: label="My Data" is one token
      const toks = (line.match(/(?:[^\s"]+|"[^"]*")+/g) || []).map(x => x.replace(/"/g, ''));
      if (!toks.length) return true;
      const [c0, c1] = [toks[0].toLowerCase(), (toks[1] || '').toLowerCase()];
      const args = {}, flags = new Set();
      for (const t of toks.slice(1)) { const m = t.match(/^([a-z]+)=(.*)$/i); if (m) args[m[1].toLowerCase()] = m[2]; else flags.add(t.toLowerCase()); }
      const num = x => (x != null && /^\d+$/.test(x) ? +x : null);
      if (c0 === 'rem') return true;
      if (word(c0, 'help') || c0 === '?') return say(dpHelpText());
      if (word(c0, 'list')) {
        if (word(c1, 'disk')) return say(diskTable(S.disks()));
        if (word(c1, 'volume')) return say(volTable(volumes()));
        if (word(c1, 'partition')) {
          const d = disk();
          if (!d) return fail('There is no disk selected to list partitions.\nSelect a disk and try again.');
          const ps = d.online && d.style !== 'RAW' ? d.partitions.slice().sort((a, b) => a.offset - b.offset) : [];
          if (!ps.length) return say('There are no partitions on this disk to show.');
          return say(['  Partition ###  Type              Size     Offset', '  -------------  ----------------  -------  -------',
            ...ps.map(p => `${p.number === sel.part ? '*' : ' '} ${('Partition ' + p.number).padEnd(13)}  ${ptype(d, p).padEnd(16)}  ${dpSize(p.size).padStart(7)}  ${dpSize(p.offset).padStart(7)}`)].join('\n'));
        }
        return say(['Microsoft DiskPart version ' + DP_VERSION, '', 'DISK        - Display a list of disks. For example, LIST DISK.', 'PARTITION   - Display a list of partitions on the selected disk.', 'VOLUME      - Display a list of volumes. For example, LIST VOLUME.'].join('\n'));
      }
      if (word(c0, 'select')) {
        const which = toks[2];
        if (word(c1, 'disk')) {
          const d = S.disks().find(x => x.number === num(which));
          if (!d) { sel.disk = null; sel.part = null; return fail('The disk you specified is not valid.\n\nThere is no disk selected.'); }
          sel.disk = d.number; sel.part = null; sel.vol = null;
          return say(`Disk ${d.number} is now the selected disk.`);
        }
        if (word(c1, 'partition')) {
          if (needDisk()) return false;
          const p = disk().partitions.find(x => x.number === num(which));
          if (!p || !disk().online) { sel.part = null; return fail('The partition you specified is not valid.\nPlease select a valid partition.\n\nThere is no partition selected.'); }
          sel.part = p.number; focusVolumeOf(sel.disk, p.number);
          return say(`Partition ${p.number} is now the selected partition.`);
        }
        if (word(c1, 'volume')) {
          const list = volumes();
          const v = num(which) != null ? list.find(x => x.n === num(which)) : list.find(x => x.letter && which && x.letter === which.replace(':', '').toUpperCase());
          if (!v) { sel.vol = null; return fail('The volume you selected is not valid or does not exist.'); }
          sel.vol = v.key;
          if (!v.cd) { sel.disk = v.disk; sel.part = v.part; }
          return say(`Volume ${v.n} is the selected volume.`);
        }
        return syntax('SELECT');
      }
      if (word(c0, 'online') || word(c0, 'offline')) {
        const on = word(c0, 'online');
        if (!word(c1, 'disk')) return syntax(on ? 'ONLINE' : 'OFFLINE');
        if (needDisk()) return false;
        if (disk().online === on) return fail(VDS + `This disk is already ${on ? 'online' : 'offline'}.`);
        const r = S.setOnline(sel.disk, on);
        if (!r.ok) return vds(r);
        return say(`DiskPart successfully ${on ? 'onlined' : 'offlined'} the selected disk.`);
      }
      if (word(c0, 'attributes')) {
        if (!word(c1, 'disk')) return syntax('ATTRIBUTES');
        if (needDisk()) return false;
        const d = disk();
        if (flags.has('readonly') && (flags.has('set') || flags.has('clear'))) {
          const r = S.setReadOnly(d.number, flags.has('set'));
          if (!r.ok) return vds(r);
          return say(`Disk attributes ${flags.has('set') ? 'set' : 'cleared'} successfully.`);
        }
        const yn = v => (v ? 'Yes' : 'No');
        return say([`Current Read-only State : ${yn(d.readOnly)}`, `Read-only  : ${yn(d.readOnly)}`, `Boot Disk  : ${yn(d.boot)}`, `Pagefile Disk  : ${yn(d.boot)}`,
          'Hibernation File Disk  : No', `Crashdump Disk  : ${yn(d.boot)}`, 'Clustered Disk  : No'].join('\n'));
      }
      if (word(c0, 'clean')) {
        if (needDisk()) return false;
        if (disk().boot) return fail(VDS + 'Clean is not allowed on the disk containing the current boot, system, pagefile, crashdump or hibernation volume.');
        if (!disk().online) return fail(VDS + 'The disk is offline.');
        const r = S.clearDisk(sel.disk);
        if (!r.ok) return vds(r);
        sel.part = null; sel.vol = null;
        return say('DiskPart succeeded in cleaning the disk.');
      }
      if (word(c0, 'convert')) {
        const style = c1 === 'gpt' ? 'GPT' : c1 === 'mbr' ? 'MBR' : null;
        if (!style) return c1 === 'dynamic' || c1 === 'basic' ? fail(VDS + 'The operation is not supported on this disk.') : syntax('CONVERT');
        if (needDisk()) return false;
        const d = disk();
        if (!d.online) return fail(VDS + 'The disk is offline.');
        if (d.style === style) return fail(VDS + 'The specified disk is not convertible. CDROMs and DVDs are examples of disks that are not convertible.');
        const r = d.style === 'RAW' ? S.initialize(d.number, style) : S.convertStyle(d.number, style);
        if (!r.ok) return fail(VDS + (r.code === 'NotEmpty' ? 'The specified disk is not convertible because it contains partitions. Delete them, or use CLEAN, and try again.' : r.error));
        return say(`DiskPart successfully converted the selected disk to ${style} format.`);
      }
      if (word(c0, 'create')) {
        if (!word(c1, 'partition')) return c1 === 'volume' || c1 === 'vdisk' ? fail(VDS + 'The operation is not supported in this lab.') : syntax('CREATE');
        const kind = (toks[2] || '').toLowerCase();
        if (!word(kind, 'primary')) return word(kind, 'extended') || word(kind, 'logical') || kind === 'efi' || kind === 'msr' ? fail(VDS + 'The specified command or parameters are not supported on this system.') : syntax('CREATE PARTITION');
        if (needDisk()) return false;
        let d = disk();
        if (!d.online) return fail(VDS + 'The disk is offline.');
        if (d.style === 'RAW') { const i = S.initialize(d.number, 'MBR'); if (!i.ok) return vds(i); d = disk(); }   // diskpart initializes a RAW disk as MBR
        const size = args.size != null ? num(args.size) : null;
        if (args.size != null && !size) return syntax('CREATE PARTITION PRIMARY');
        const r = S.newPartition(d.number, { size: size ? size * MB : 'max', letter: null });
        if (!r.ok) return fail(VDS + (r.code === 'NotEnoughSpace' ? 'There is not enough usable space for this operation.' : r.error));
        sel.part = r.partition.number; focusVolumeOf(d.number, r.partition.number);
        return say('DiskPart succeeded in creating the specified partition.');
      }
      if (word(c0, 'format')) {
        if (needVol()) return false;
        const t = target();
        if (!t || t.cd) return fail(VDS + 'The device is not ready.');
        const unit = args.unit ? (/^(\d+)k$/i.test(args.unit) ? +args.unit.slice(0, -1) * 1024 : num(args.unit)) : 0;
        if (args.unit && !unit) return syntax('FORMAT');
        const r = S.format(t, { fs: args.fs || 'NTFS', label: args.label || '', au: unit, compress: flags.has('compress') });
        if (!r.ok) return vds(r);
        focusVolumeOf(t.disk.number, t.part.number);
        return say('  100 percent completed\n\nDiskPart successfully formatted the volume.');
      }
      if (word(c0, 'assign') || word(c0, 'remove')) {
        const add = word(c0, 'assign');
        if (needVol()) return false;
        const t = target();
        const letter = args.letter ? args.letter.replace(':', '').toUpperCase() : null;
        let r;
        if (args.mount != null) {
          // assign/remove mount=<empty NTFS folder>: a folder access path
          if (t.cd || !args.mount) return syntax(add ? 'ASSIGN' : 'REMOVE');
          r = add ? S.addAccessPath(t.disk.number, t.part.number, args.mount) : S.removeAccessPath(t.disk.number, t.part.number, args.mount);
          if (!r.ok) return fail(VDS + (r.code === 'NotEmpty' ? 'The directory is not empty.' : r.code === 'PathNotFound' ? 'The system cannot find the path specified.' : r.code === 'NotFound' ? 'The specified mount point is not valid.' : r.error));
          return say(`DiskPart successfully ${add ? 'assigned' : 'removed'} the drive letter or mount point.`);
        }
        if (t.cd) r = S.setCdromLetter(add ? letter || S.nextLetter() : null);
        else if (add) r = t.part.letter ? (letter ? S.setLetter(t.part.letter, letter) : { ok: false, error: 'The volume already has a drive letter.' }) : S.assignLetter(t.disk.number, t.part.number, letter || 'auto');
        else r = t.part.letter ? S.setLetter(t.part.letter, null) : { ok: false, error: 'The volume does not have a drive letter or mount point.' };
        if (!r.ok) return fail(VDS + (r.code === 'LetterInUse' ? 'The specified drive letter is not free to be assigned.' : r.error));
        return say(`DiskPart successfully ${add ? 'assigned' : 'removed'} the drive letter or mount point.`);
      }
      if (word(c0, 'delete')) {
        const vol = word(c1, 'volume');
        if (!vol && !word(c1, 'partition')) return c1 === 'disk' ? fail(VDS + 'The operation is not supported on basic disks.') : syntax('DELETE');
        if (vol ? needVol() : needPart()) return false;
        const t = target();
        if (!t || t.cd) return fail(VDS + 'The operation is not supported on this volume.');
        const r = S.deletePartition(t.disk.number, t.part.number);
        if (!r.ok) return vds(r);
        sel.part = null; sel.vol = null;
        return say(vol ? 'DiskPart successfully deleted the volume.' : 'DiskPart successfully deleted the selected partition.');
      }
      if (word(c0, 'extend') || word(c0, 'shrink')) {
        const grow = word(c0, 'extend');
        if (needVol()) return false;
        const t = target();
        if (!t || t.cd || !t.part.letter || !t.part.fs) return fail(VDS + 'The volume cannot be extended because the file system does not support it.');
        const sz = S.supportedSize(t.part.letter);
        if (grow) {
          const max = Math.floor((sz.max - t.part.size) / MB);
          const want = args.size != null ? num(args.size) : max;
          if (want == null) return syntax('EXTEND');
          if (max < 1 || want > max) return fail(VDS + 'There is not enough usable space for this operation.');
          const r = S.resize(t.part.letter, t.part.size + want * MB);
          return r.ok ? say('DiskPart successfully extended the volume.') : vds(r);
        }
        if (t.part.fs !== 'NTFS') return fail(VDS + 'The volume cannot be shrunk because the file system does not support it.');
        const max = Math.max(0, Math.floor((t.part.size - sz.min) / MB));
        if (flags.has('querymax')) return say(`The maximum number of reclaimable bytes is:  ${dpSize(max * MB)}`);
        const want = args.desired != null ? num(args.desired) : max;
        if (want == null || want < 1) return syntax('SHRINK');
        if (want > max) return fail(VDS + 'The specified shrink size is too big and will cause the volume to be smaller than the minimum volume size.');
        const r = S.resize(t.part.letter, t.part.size - want * MB);
        return r.ok ? say(`DiskPart successfully shrunk the volume by:  ${dpSize(want * MB)}`) : vds(r);
      }
      if (word(c0, 'active')) {
        if (needPart()) return false;
        if (disk().style !== 'MBR') return fail(VDS + 'The selected disk is not a fixed MBR disk.\nThe ACTIVE command can only be used on fixed MBR disks.');
        const r = S.setActive(sel.disk, sel.part);
        return r.ok ? say('DiskPart marked the current partition as active.') : vds(r);
      }
      if (word(c0, 'detail')) {
        if (word(c1, 'disk')) {
          if (needDisk()) return false;
          const d = disk(), yn = v => (v ? 'Yes' : 'No');
          const mine = volumes().filter(v => v.disk === d.number);
          return say([d.model, `Disk ID: ${d.style === 'GPT' ? '{' + U.hashStr('disk' + d.number).toString(16).toUpperCase().padStart(8, '0') + '-0000-4000-8000-00155D010000}' : U.hashStr('disk' + d.number).toString(16).toUpperCase().padStart(8, '0')}`,
            'Type   : SCSI', `Status : ${d.status}`, 'Path   : 0', 'Target : 0', `LUN ID : ${d.number}`, 'Location Path : UNAVAILABLE', `Current Read-only State : ${yn(d.readOnly)}`, `Read-only  : ${yn(d.readOnly)}`,
            `Boot Disk  : ${yn(d.boot)}`, `Pagefile Disk  : ${yn(d.boot)}`, 'Hibernation File Disk  : No', `Crashdump Disk  : ${yn(d.boot)}`, 'Clustered Disk  : No', '',
            mine.length ? volTable(mine) : 'There are no volumes.'].join('\n'));
        }
        if (word(c1, 'partition')) {
          if (needPart()) return false;
          const p = part(), v = volumes().find(x => x.key === `${sel.disk}:${p.number}`);
          const gptType = { System: 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b', Reserved: 'e3c9e316-0b5c-4db8-817d-f92df00215ae', Recovery: 'de94bba4-06d1-4d40-a16a-bfd50179d6ac', Basic: 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7' }[p.type];
          return say([`Partition ${p.number}`, `Type    : ${disk().style === 'GPT' ? gptType : p.type === 'Basic' ? '07' : '27'}`, `Hidden  : ${p.type === 'Basic' ? 'No' : 'Yes'}`, `Required: ${p.type === 'System' || p.type === 'Recovery' ? 'Yes' : 'No'}`,
            'Attrib  : 0000000000000000', `Offset in Bytes: ${p.offset}`, '', v ? volTable([v]) : 'There is no volume associated with this partition.'].join('\n'));
        }
        if (word(c1, 'volume')) {
          if (needVol()) return false;
          const v = volume() || volumes().find(x => x.key === `${sel.disk}:${sel.part}`);
          if (!v || v.cd) return fail('There are no disks attached to this volume.');
          return say([diskTable(S.disks().filter(d => d.number === v.disk)), '', 'Read-only              : No', `Hidden                 : ${v.info === 'Hidden' || v.info === 'System' ? 'Yes' : 'No'}`, 'No Default Drive Letter: No', 'Shadow Copy            : No',
            'Offline                : No', 'BitLocker Encrypted    : No', 'Installable            : Yes', '', `Volume Capacity        : ${dpSize(v.size).padStart(7)}`, `Volume Free Space      : ${dpSize(v.free).padStart(7)}`].join('\n'));
        }
        return syntax('DETAIL');
      }
      if (word(c0, 'rescan')) return say('Please wait while DiskPart scans your configuration...\n\nDiskPart has finished scanning your configuration.');
      if (c0 === 'san') {
        if (args.policy) { const r = S.setSanPolicy(args.policy); return r.ok ? say('DiskPart successfully changed the SAN policy for the current operating system.') : syntax('SAN'); }
        const label = { OnlineAll: 'Online All', OfflineAll: 'Offline All', OfflineShared: 'Offline Shared', OfflineInternal: 'Offline Internal' }[S.sanPolicy()];
        return say(`SAN Policy  : ${label}`);
      }
      return say(dpHelpText());
    }

    io.writeLine(`\nMicrosoft DiskPart version ${DP_VERSION}\n\nCopyright (C) Microsoft Corporation.\nOn computer: ${WS.sys.name}`);
    if (lines) {   // /s script: no prompts; stop at the first error (unless the line ends in NOERR)
      for (const raw of lines) {
        const l = raw.replace(/\s+noerr\s*$/i, '');
        if (/^\s*exit\s*$/i.test(l)) break;
        if (!run(l) && l === raw) { io.writeLine('DiskPart has encountered an error: The operation failed.\nSee the System Event Log for more information.\n'); return 1; }
      }
      io.writeLine('\nLeaving DiskPart...');
      return 0;
    }
    io.writeLine('');
    for (;;) {
      const line = await io.readLine({ prompt: 'DISKPART> ' });
      if (line === null) return 0;
      if (/^\s*exit\s*$/i.test(line)) { io.writeLine('\nLeaving DiskPart...'); return 0; }
      run(line.trim());
    }
  }
  defineNative('diskpart', async (argv, io) => {
    const si = argv.findIndex(a => /^[/-]s$/i.test(a));
    if (si >= 0) {
      const path = argv[si + 1];
      let text;
      try { text = WS.fs.readFile(path, io.cwd); } catch (e) { io.writeLine(`\nMicrosoft DiskPart version ${DP_VERSION}\n\nThe system cannot find the file specified.\n`); return 1; }
      return diskpartSession(io, text.split(/\r?\n/).map(l => l.trim()).filter(Boolean));
    }
    if (argv.some(a => /^[/-]\?$/.test(a))) { io.writeLine(`\nMicrosoft DiskPart version ${DP_VERSION}\n\nDISKPART [/add | /delete] <device type> <device name>\nDISKPART /s <script>\nDISKPART /?`); return 0; }
    return diskpartSession(io, null);
  });

  /* ================================================================ mountvol */
  const MOUNTVOL_HELP = `Creates, deletes, or lists a volume mount point.

MOUNTVOL [drive:]path VolumeName
MOUNTVOL [drive:]path /D
MOUNTVOL [drive:]path /L
MOUNTVOL [drive:]path /P
MOUNTVOL /R
MOUNTVOL /N
MOUNTVOL /E
MOUNTVOL drive: /S

    path        Specifies the existing NTFS directory where the mount
                point will reside.
    VolumeName  Specifies the volume name that is the target of the mount
                point.
    /D          Removes the volume mount point from the specified directory.
    /L          Lists the mounted volume name for the specified directory.
    /P          Removes the volume mount point from the specified directory,
                dismounts the volume, and makes the volume not mountable.
                You can make the volume mountable again by creating a volume
                mount point.
    /R          Removes volume mount point directories and registry settings
                for volumes that are no longer in the system.
    /N          Disables automatic mounting of new volumes.
    /E          Re-enables automatic mounting of new volumes.
    /S          Mount the EFI System Partition on the given drive.
`;
  defineNative('mountvol', (argv, io) => {
    const S = WS.storage;
    const vols = () => S.volumes().filter(v => v.type !== 'Reserved');
    const flag = f => argv.some(a => a.toLowerCase() === f);
    const fail = msg => { io.writeLine(msg); return 1; };
    if (!argv.length || argv.some(a => a === '/?')) {
      io.writeLine(MOUNTVOL_HELP + '\nPossible values for VolumeName along with current mount points are:\n');
      const cd = S.cdrom();
      const list = vols().map(v => [v.path, v.letter || v.paths.length ? [...(v.letter ? [v.letter + ':\\'] : []), ...v.paths] : null]);
      if (cd) list.push([`\\\\?\\Volume{${U.hashStr('cdrom').toString(16).padStart(8, '0')}-0000-0000-0000-000000000000}\\`, cd.letter ? [cd.letter + ':\\'] : null]);
      for (const [path, mounts] of list) io.writeLine(`    ${path}\n${mounts ? mounts.map(m => '        ' + m).join('\n') : '        *** NO MOUNT POINTS ***'}\n`);
      return 0;
    }
    if (flag('/r') || flag('/n') || flag('/e')) return 0;
    const rest = argv.filter(a => !/^\/[a-z]$/i.test(a));
    if (!rest.length) return fail('The parameter is incorrect.\n');
    let dir;
    try { dir = WS.fs.full(rest[0].replace(/\\+$/, ''), io.cwd); } catch (e) { return fail('The system cannot find the path specified.\n'); }
    if (flag('/d') || flag('/p')) {
      const v = S.volumeByPath(dir);
      if (!v) return fail('The file or directory is not a reparse point.\n');
      const r = S.removeAccessPath(v.disk, v.partition, dir);
      return r.ok ? 0 : fail(r.error + '\n');
    }
    if (flag('/l')) {
      const v = S.volumeByPath(dir);
      if (!v) return fail('The file or directory is not a reparse point.\n');
      io.writeLine('    ' + v.path);
      return 0;
    }
    if (rest.length < 2) return fail('The parameter is incorrect.\n');
    const target = vols().find(v => v.path.toLowerCase() === rest[1].toLowerCase());
    if (!target) return fail('The parameter is incorrect.\n');
    const r = S.addAccessPath(target.disk, target.partition, dir);
    if (r.ok) return 0;
    return fail((r.code === 'PathNotFound' ? 'The system cannot find the file specified.' : r.code === 'InUse' ? 'The volume mount point already exists.' : r.error) + '\n');
  });

  /* ================================================================ secedit */
  // secedit /export /cfg <file> /areas USER_RIGHTS writes the effective
  // User Rights Assignment as a security template ([Privilege Rights],
  // principals as *SID) from the same policy secpol.msc edits.
  // Exporting requires an elevated token, as on Windows.
  defineNative('secedit', async (argv, io) => {
    const identity = (io.session && io.session.identity) || WS.session;
    const elevated = !!(identity && identity.uac && identity.uac.currentToken
      && identity.uac.currentToken.isElevated);
    const args = argv.slice();
    const verb = (args.shift() || '').toLowerCase().replace(/^\//, '');
    const opt = name => {
      const i = args.findIndex(a => lc(a) === '/' + name);
      return i >= 0 ? args[i + 1] : null;
    };
    if (verb !== 'export') {
      io.writeLine('NotSupported: only secedit /export is modelled in WinLab.');
      return 1;
    }
    const cfg = opt('cfg');
    const areas = opt('areas');
    if (!cfg) { io.writeLine('The parameter is incorrect.'); return 1; }
    if (areas && lc(areas) !== 'user_rights') {
      io.writeLine('NotSupported: only /areas USER_RIGHTS is modelled in WinLab.');
      return 1;
    }
    if (!elevated) {
      io.writeLine('You do not have sufficient permissions to perform this operation.');
      if (WS.sec && WS.sec.recordPrivilegeQuery)
        WS.sec.recordPrivilegeQuery('secedit-export', cfg, identity, false);
      if (WS.sec.recordLsa) WS.sec.recordLsa('secedit-export', cfg, false, identity);
      return 1;
    }
    const rights = WS.sec.effectiveUserRights();
    const lines = ['[Unicode]', 'Unicode=yes', '[Version]',
      'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]'];
    for (const name of Object.keys(rights).sort()) {
      const sids = rights[name];
      // Defined-but-empty assignments export as a bare "Name =" line so
      // the template distinguishes them from undefined rights.
      lines.push(sids.length
        ? name + ' = ' + sids.map(sid => '*' + sid).join(',')
        : name + ' =');
    }
    try {
      await WS.fs.withIdentity(identity, () =>
        WS.fs.writeFile(cfg, lines.join('\r\n') + '\r\n', io.cwd));
    } catch (e) {
      io.writeLine('An error occurred while exporting the security template.');
      return 1;
    }
    io.writeLine('The task has completed successfully.');
    io.writeLine('See log %windir%\\security\\logs\\scesrv.log for detail info.');
    if (WS.sec && WS.sec.recordPrivilegeQuery)
      WS.sec.recordPrivilegeQuery('secedit-export', cfg, identity, true);
    if (WS.sec.recordLsa) WS.sec.recordLsa('secedit-export', cfg, true, identity);
    if (WS.remote) WS.remote.record('secedit-export', cfg, true, identity, {});
    return 0;
  });


  /* ================================================================ winrm */
  // winrm enumerate/get/set/delete over the machine remote.config
  // listener + service-auth state (the same state the host protocol
  // handler gates WinRM connections on).
  defineNative('winrm', async (argv, io) => {
    const identity = (io.session && io.session.identity) || WS.session;
    const elevated = !!(identity && identity.uac && identity.uac.currentToken
      && identity.uac.currentToken.isElevated);
    const args = argv.slice();
    const verb = (args.shift() || '').toLowerCase();
    const resource = (args.shift() || '').toLowerCase();
    const cfg = WS.remote ? WS.remote.config() : null;
    if (!cfg) { io.writeLine('WinRM is not available.'); return 1; }
    const listeners = cfg.winrm.listeners || [];
    const printListener = l => {
      io.writeLine('Listener');
      io.writeLine('    Address = ' + (l.address || '*'));
      io.writeLine('    Transport = ' + l.transport);
      io.writeLine('    Port = ' + l.port);
      io.writeLine('    Hostname = ' + (l.hostname || ''));
      io.writeLine('    Enabled = ' + (l.enabled ? 'true' : 'false'));
      io.writeLine('    URLPrefix = wsman');
      io.writeLine('    CertificateThumbprint = ' + (l.thumbprint || ''));
      io.writeLine('    ListeningOn = ' + (l.enabled && WS.svc.isRunning('WinRM')
        ? (WS.net.primaryIp() || '127.0.0.1') : 'null'));
      io.writeLine('');
    };
    if (verb === 'enumerate' && resource.startsWith('winrm/config/listener')) {
      listeners.forEach(printListener);
      if (WS.remote) WS.remote.record('winrm-enumerate', 'listener', true, identity,
        { listeners: listeners.map(l => ({ transport: l.transport, port: l.port, enabled: !!l.enabled, hostname: l.hostname || '' })) });
      return 0;
    }
    if (verb === 'get' && resource.startsWith('winrm/config/service')) {
      io.writeLine('Service');
      io.writeLine('    AllowUnencrypted = ' + (cfg.winrm.allowUnencrypted ? 'true' : 'false'));
      io.writeLine('    Auth');
      for (const [k, v] of Object.entries(cfg.winrm.auth || {}))
        io.writeLine('        ' + k + ' = ' + (v ? 'true' : 'false'));
      if (WS.remote) WS.remote.record('winrm-get', 'service', true, identity, {});
      return 0;
    }
    if (verb === 'get' && resource.startsWith('winrm/config/client')) {
      io.writeLine('Client');
      io.writeLine('    TrustedHosts = ' + (cfg.winrm.trustedHosts || ''));
      io.writeLine('    Auth');
      for (const [k, v] of Object.entries(cfg.winrm.auth || {}))
        io.writeLine('        ' + k + ' = ' + (v ? 'true' : 'false'));
      if (WS.remote) WS.remote.record('winrm-get', 'client', true, identity, {});
      return 0;
    }
    if ((verb === 'set' || verb === 'delete')
      && resource.startsWith('winrm/config/listener')) {
      if (!elevated) {
        io.writeLine('Error: Access is denied. Run winrm from an elevated prompt.');
        return 1;
      }
      const text = resource + ' ' + args.join(' ');
      const transport = /transport\s*=\s*(https|http)/i.exec(text);
      const enabled = /enabled\s*=\s*\"?(true|false)/i.exec(text);
      const want = transport ? transport[1].toUpperCase() : 'HTTPS';
      const next = listeners.map(l => l.transport === want
        ? { ...l, enabled: verb === 'delete' ? false
            : enabled ? enabled[1].toLowerCase() === 'true' : l.enabled }
        : l);
      WS.remote.updateConfig({ winrm: { ...cfg.winrm, listeners: next } });
      if (WS.remote) WS.remote.record('winrm-' + verb, want, true, identity,
        { enabled: next.find(l => l.transport === want)?.enabled ?? false });
      next.filter(l => l.transport === want).forEach(printListener);
      return 0;
    }
    if (verb === 'quickconfig') {
      if (!elevated) { io.writeLine('Error: Access is denied.'); return 1; }
      await WS.svc.start('WinRM');
      const next = listeners.map(l => l.transport === 'HTTP'
        ? { ...l, enabled: true } : l);
      WS.remote.updateConfig({ winrm: { ...cfg.winrm, listeners: next } });
      if (WS.fw) WS.fw.setGroupEnabled('Windows Remote Management', true);
      io.writeLine('WinRM is already set up to receive requests on this computer.');
      io.writeLine('WinRM is already set up for remote management on this computer.');
      if (WS.remote) WS.remote.record('winrm-quickconfig', WS.sys.name, true, identity, {});
      return 0;
    }
    io.writeLine('NotSupported: winrm ' + verb + ' ' + resource
      + ' is not modelled. Supported: enumerate winrm/config/listener, '
      + 'get winrm/config/service|client, set/delete listener, quickconfig.');
    return 1;
  });

  /* ================================================================ auditpol */
  // auditpol /list /subcategory:* [/v], /get and /set read/write the
  // advanced audit policy subcategories (GUID-keyed) in WS.evt — the
  // same effective policy the SACL audit engine consults. /set needs
  // an elevated token, as on Windows.
  defineNative('auditpol', (argv, io) => {
    const identity = (io.session && io.session.identity) || WS.session;
    const elevated = !!(identity && identity.uac && identity.uac.currentToken
      && identity.uac.currentToken.isElevated);
    const args = argv.slice();
    const verb = (args.shift() || '').toLowerCase().replace(/^\//, '');
    const opt = name => {
      const i = args.findIndex(a => lc(a).startsWith('/' + name + ':') || lc(a) === '/' + name);
      if (i < 0) return null;
      const a = args[i];
      return a.includes(':') ? a.slice(a.indexOf(':') + 1) : (args[i + 1] || '');
    };
    const setting = mode => mode === 3 ? 'Success and Failure'
      : mode === 1 ? 'Success' : mode === 2 ? 'Failure' : 'No Auditing';
    const record = (action, ok) => {
      if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession(action, args.join(' '), ok, identity, {});
      if (WS.fs && WS.fs.recordSacl) WS.fs.recordSacl(action, 'File System', ok, {}, identity);
      if (WS.fs && WS.fs.recordInherit) WS.fs.recordInherit(action, 'File System', ok, {}, identity);
      if (WS.fs && WS.fs.recordSd) WS.fs.recordSd(action, 'File System', ok, {}, identity);
    };
    if (verb === 'list') {
      const verbose = args.some(a => lc(a) === '/v');
      io.writeLine('Category/Subcategory');
      let category = null;
      for (const sub of WS.evt.AUDIT_SUBCATEGORIES) {
        if (sub.category !== category) { category = sub.category; io.writeLine(category); }
        io.writeLine('  ' + sub.name + (verbose ? '\n    ' + sub.guid : ''));
      }
      record('auditpol-list', true);
      return 0;
    }
    if (verb === 'get' || verb === 'set') {
      const key = opt('subcategory');
      const sub = key && WS.evt.subcategoryOf(key);
      if (!sub) {
        io.writeLine('Error: The subcategory specified is not valid.');
        record('auditpol-' + verb, false);
        return 1;
      }
      if (verb === 'set') {
        if (!elevated) {
          io.writeLine('Error 0x00000522 occurred:');
          io.writeLine('A required privilege is not held by the client.');
          record('auditpol-set', false);
          return 1;
        }
        let mode = WS.evt.auditSubcategoryMode(sub.guid);
        const apply = (name, bit) => {
          const v = opt(name);
          if (v == null) return true;
          if (/^enable$/i.test(v)) mode |= bit;
          else if (/^disable$/i.test(v)) mode &= ~bit;
          else return false;
          return true;
        };
        if (!apply('success', 1) || !apply('failure', 2)) {
          io.writeLine('The parameter is incorrect.');
          record('auditpol-set', false);
          return 1;
        }
        WS.evt.setAuditSubcategory(sub.guid, mode);
        io.writeLine('The command was successfully executed.');
        record('auditpol-set', true);
        if (WS.fs && WS.fs.publishSaclLab) WS.fs.publishSaclLab();
        return 0;
      }
      io.writeLine('System audit policy');
      io.writeLine('Category/Subcategory                      Setting');
      io.writeLine(sub.category);
      io.writeLine('  ' + sub.name.padEnd(40) + setting(WS.evt.auditSubcategoryMode(sub.guid)));
      record('auditpol-get', true);
      return 0;
    }
    io.writeLine('NotSupported: only auditpol /list, /get and /set are modelled in WinLab.');
    return 1;
  });

  /* ================================================================ schtasks */
  defineNative('schtasks', (argv, io) => {
    const T = WS.tasks;
    const args = argv.slice();
    const verb = (args.shift() || '').toLowerCase().replace(/^\//, '');
    const opt = name => {
      const i = args.findIndex(a => lc(a) === '/' + name);
      return i >= 0 ? args[i + 1] : null;
    };
    const flag = name => args.some(a => lc(a) === '/' + name);
    const err = msg => { io.writeLine('ERROR: ' + msg); return 1; };
    const fmtTime = iso => {
      if (!iso) return 'N/A';
      const d = WS.sys.now(new Date(iso));
      let h = d.getHours(); const ap = h >= 12 ? 'PM' : 'AM'; h = h % 12 || 12;
      return `${d.getMonth() + 1}/${d.getDate()}/${d.getFullYear()} ${h}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')} ${ap}`;
    };
    const tn = opt('tn');
    const resolve = () => {
      if (!tn) return null;
      const s = T.splitFull(tn.startsWith('\\') ? tn : '\\' + tn);
      return T.get(s.path, s.name);
    };
    if (verb === 'query') {
      recordQuery(io, 'schtasks-query', (tn || 'all') + (flag('xml') ? '|xml' : ''));
      if (flag('xml')) {
        const task = resolve();
        if (!task) return err('The system cannot find the file specified.');
        io.writeLine(T.toXml(task.path, task.name));
        return 0;
      }
      const tasks = tn ? [resolve()].filter(Boolean) : T.list();
      if (tn && !tasks.length) return err('The system cannot find the file specified.');
      const fo = (opt('fo') || 'TABLE').toUpperCase();
      if (fo === 'LIST') {
        for (const t of tasks) {
          const a = t.actions[0] || {};
          const rows = [
            ['Folder', t.path.replace(/\\$/, '') || '\\'],
            ['HostName', WS.sys.name],
            ['TaskName', t.path + t.name],
            ['Next Run Time', fmtTime(t.nextRunTime)],
            ['Status', t.state],
            ['Logon Mode', t.principal.logonType === 'Interactive' ? 'Interactive only'
              : t.principal.logonType === 'ServiceAccount' ? 'Interactive/Background' : t.principal.logonType],
            ['Last Run Time', t.lastRunTime ? fmtTime(t.lastRunTime) : '11/30/1999 12:00:00 AM'],
            ['Last Result', String(t.lastTaskResult)],
            ['Author', t.author],
            ['Task To Run', (a.execute + ' ' + a.arguments).trim()],
            ['Start In', a.workingDirectory],
            ['Comment', t.description || ''],
            ['Scheduled Task State', t.settings.enabled ? 'Enabled' : 'Disabled'],
            ['Idle Time', 'Disabled'],
            ['Power Management', ''],
            ['Run As User', t.principal.userId],
            ['Delete Task If Not Rescheduled', 'Disabled'],
            ['Stop Task If Runs X Hours and X Mins', '72:00:00'],
            ['Schedule', (t.triggers[0] && t.triggers[0].enabled) ? 'Scheduling data is not available in this format.' : 'Disabled'],
            ['Schedule Type', t.triggers[0] ? 'Daily' : 'One Time Only'],
            ['Start Time', t.triggers[0] ? fmtTime(new Date(new Date().setHours(...(t.triggers[0].at || '09:00').split(':').map(Number), 0, 0)).toISOString()) : 'N/A'],
            ['Start Date', fmtTime(new Date().toISOString()).split(' ')[0]],
            ['End Date', 'N/A'],
            ['Days', 'Every 1 day(s)'],
            ['Months', ''],
            ['Repeat: Every', 'Disabled'],
            ['Repeat: Until: Time', 'Disabled'],
            ['Repeat: Until: Duration', 'Disabled'],
            ['Repeat: Stop If Still Running', 'Disabled']
          ];
          if (!flag('v')) rows.splice(8);
          for (const [k, v] of rows) io.writeLine((k + ':').padEnd(38) + v);
          io.writeLine('');
        }
        return 0;
      }
      if (fo === 'CSV') {
        io.writeLine('"TaskName","Next Run Time","Status"');
        for (const t of tasks) io.writeLine(`"${t.path + t.name}","${fmtTime(t.nextRunTime)}","${t.state}"`);
        return 0;
      }
      const folders = [...new Set(tasks.map(t => t.path))];
      for (const folder of folders) {
        io.writeLine('');
        io.writeLine('Folder: ' + (folder.replace(/\\$/, '') || '\\'));
        io.writeLine('TaskName'.padEnd(40) + 'Next Run Time'.padEnd(23) + 'Status');
        io.writeLine('='.repeat(40) + ' ' + '='.repeat(22) + ' ' + '='.repeat(15));
        for (const t of tasks.filter(x => x.path === folder))
          io.writeLine(t.name.padEnd(40) + fmtTime(t.nextRunTime).padEnd(23) + t.state);
      }
      io.writeLine('');
      return 0;
    }
    if (verb === 'run' || verb === 'end' || verb === 'delete' || verb === 'change') {
      if (!tn) return err('Invalid syntax. Mandatory option \'tn\' is missing.');
      const s = T.splitFull(tn.startsWith('\\') ? tn : '\\' + tn);
      if (verb === 'change') {
        if (!flag('enable') && !flag('disable')) return err('Invalid syntax. No options were specified.');
        const r = T.setEnabled(s.path, s.name, flag('enable'));
        if (!r.ok) return err(r.error);
        io.writeLine(`SUCCESS: The parameters of scheduled task "${s.path + s.name}" have been changed.`);
        return 0;
      }
      const r = verb === 'run' ? T.run(s.path, s.name, { source: 'schtasks' })
        : verb === 'end' ? T.stop(s.path, s.name)
        : T.remove(s.path, s.name);
      if (!r.ok) return err(r.error);
      io.writeLine(verb === 'run'
        ? `SUCCESS: Attempted to run the scheduled task "${s.path + s.name}".`
        : verb === 'end'
          ? `SUCCESS: The scheduled task "${s.path + s.name}" has been terminated successfully.`
          : `SUCCESS: The scheduled task "${s.path + s.name}" was successfully deleted.`);
      return 0;
    }
    if (verb === 'create') {
      if (!tn || !opt('tr')) return err('Invalid syntax. Mandatory option \'tn\' or \'tr\' is missing.');
      const s = T.splitFull(tn.startsWith('\\') ? tn : '\\' + tn);
      const tr = opt('tr');
      const m = tr.match(/^"?([A-Za-z]:\\[^"]+?\.exe)"?\s*(.*)$/i) || [null, tr, ''];
      const ru = opt('ru');
      const r = T.register({
        name: s.name, path: s.path,
        principal: {
          userId: ru || (WS.session ? WS.sys.name + '\\' + WS.session.user : ''),
          logonType: ru && /system/i.test(ru) ? 'ServiceAccount' : 'Interactive',
          runLevel: (opt('rl') || '').toUpperCase() === 'HIGHEST' ? 'Highest' : 'Limited'
        },
        triggers: [{ type: 'Daily', at: opt('st') || '09:00', enabled: true }],
        actions: [{ execute: m[1], arguments: m[2] || '', workingDirectory: '' }],
        settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' }
      }, { force: flag('f') });
      if (!r.ok) return err(r.code === 'AlreadyExists'
        ? `The task "${s.path + s.name}" already exists. Use /F to overwrite.` : r.error);
      io.writeLine(`SUCCESS: The scheduled task "${s.path + s.name}" has successfully been created.`);
      return 0;
    }
    io.writeLine('SCHTASKS /parameter [arguments]');
    io.writeLine('    /Create         Creates a new scheduled task.');
    io.writeLine('    /Delete         Deletes the scheduled task(s).');
    io.writeLine('    /Query          Displays all scheduled tasks.');
    io.writeLine('    /Change         Changes the properties of scheduled task.');
    io.writeLine('    /Run            Runs the scheduled task on demand.');
    io.writeLine('    /End            Stops the currently running scheduled task.');
    return verb ? 1 : 0;
  });

  /* ================================================================ launchers */
  const LAUNCH = [
    ['notepad', 'notepad', 'Notepad'], ['servermanager', 'servermanager', 'Server Manager'], ['services.msc', 'services', 'Services'], ['sysdm.cpl', 'sysdm', 'System Properties'],
    ['timedate.cpl', 'timedate', 'Date and Time'], ['control', 'control', 'Control Panel'], ['ncpa.cpl', 'ncpa', 'Network Connections'], ['dsa.msc', 'dsa', 'Active Directory Users and Computers'], ['adsiedit.msc', 'adsiedit', 'ADSI Edit'],
    ['dnsmgmt.msc', 'dnsmgmt', 'DNS Manager'], ['dhcpmgmt.msc', 'dhcpmgmt', 'DHCP'], ['eventvwr', 'eventvwr', 'Event Viewer'], ['eventvwr.msc', 'eventvwr', 'Event Viewer'],
    ['compmgmt.msc', 'compmgmt', 'Computer Management'], ['diskmgmt.msc', 'diskmgmt', 'Disk Management'], ['gpmc.msc', 'gpmc', 'Group Policy Management'], ['wf.msc', 'wf', 'Windows Defender Firewall with Advanced Security'],
    ['firewall.cpl', 'firewall', 'Windows Defender Firewall'], ['lusrmgr.msc', 'lusrmgr', 'Local Users and Groups'], ['taskmgr', 'taskmgr', 'Task Manager'], ['explorer', 'explorer', 'File Explorer'],
    ['msinfo32', 'msinfo32', 'System Information'], ['token-inspector', 'tokeninspector', 'Token Inspector'], ['privilege-inspector', 'privilegeinspector', 'Privilege Inspector'], ['sd-inspector', 'sdinspector', 'Security Descriptor Inspector'], ['dacl-inspector', 'daclinpector', 'Access Check Observer'], ['sacl-inspector', 'saclinspector', 'Audit Observer'], ['inherit-inspector', 'inheritinspector', 'Inheritance Observer'], ['mic-probe', 'micprobe', 'MIC Probe'], ['sam-inspector', 'saminspector', 'SAM Inspector'], ['lsa-inspector', 'lsainspector', 'LSA Inspector'], ['logon-inspector', 'logoninspector', 'Logon Inspector'], ['session-inspector', 'sessioninspector', 'Session Inspector'], ['impersonation-inspector', 'impersonationinspector', 'Impersonation Inspector'], ['share-inspector', 'shareinspector', 'SMB Permission Observer'], ['rpc-inspector', 'rpcinspector', 'RPC Observer'], ['regedit', 'regedit', 'Registry Editor'], ['mstsc', 'mstsc', 'Remote Desktop Connection'], ['mmc', 'mmc', 'Microsoft Management Console'],
    ['dsac', 'dsac', 'Active Directory Administrative Center'], ['gpedit.msc', 'gpedit', 'Local Group Policy Editor'], ['secpol.msc', 'secpol', 'Local Security Policy'], ['inetmgr', 'inetmgr', 'Internet Information Services (IIS) Manager'],
    ['perfmon', 'perfmon', 'Performance Monitor'], ['resmon', 'resmon', 'Resource Monitor'], ['msconfig', 'msconfig', 'System Configuration'],
    ['appwiz.cpl', 'appwiz', 'Programs and Features'], ['powershell_ise', 'ise', 'Windows PowerShell ISE'], ['taskschd.msc', 'taskschd', 'Task Scheduler'], ['certlm.msc', 'certlm', 'Certificates - Local Computer'],
    ['fsmgmt.msc', 'fsmgmt', 'Shared Folders'], ['devmgmt.msc', 'devmgmt', 'Device Manager'], ['hdwwiz.cpl', 'devmgmt', 'Device Manager'],
    ['msedge', 'edge', 'Microsoft Edge'], ['systemsettings', 'settings', 'Settings'], ['control.exe', 'control', 'Control Panel'], ['inetcpl.cpl', 'inetcpl', 'Internet Properties']
  ];
  const unsupportedHyperV = [
    'virtmgmt.msc', 'vmconnect', 'vmconnect.exe', 'Add-VMDvdDrive', 'Add-VMHardDiskDrive',
    'Add-VMNetworkAdapter', 'Checkpoint-VM', 'Connect-VMNetworkAdapter', 'Disable-VMIntegrationService',
    'Disable-VMTPM', 'Disconnect-VMNetworkAdapter', 'Enable-VMIntegrationService', 'Enable-VMTPM',
    'Export-VM', 'Get-VHD', 'Get-VM', 'Get-VMCheckpoint', 'Get-VMDvdDrive', 'Get-VMFirmware',
    'Get-VMHardDiskDrive', 'Get-VMHost', 'Get-VMIntegrationService', 'Get-VMMemory', 'Get-VMNetworkAdapter',
    'Get-VMNetworkAdapterVlan', 'Get-VMProcessor', 'Get-VMSnapshot', 'Get-VMSwitch', 'New-VHD', 'New-VM',
    'New-VMSwitch', 'Remove-VM', 'Remove-VMCheckpoint', 'Remove-VMDvdDrive', 'Remove-VMHardDiskDrive',
    'Remove-VMNetworkAdapter', 'Remove-VMSnapshot', 'Remove-VMSwitch', 'Rename-VM', 'Rename-VMCheckpoint',
    'Rename-VMSnapshot', 'Rename-VMSwitch', 'Resize-VHD', 'Restart-VM', 'Restore-VMCheckpoint',
    'Restore-VMSnapshot', 'Resume-VM', 'Save-VM', 'Set-VM', 'Set-VMDvdDrive', 'Set-VMFirmware',
    'Set-VMHost', 'Set-VMKeyProtector', 'Set-VMMemory', 'Set-VMNetworkAdapter', 'Set-VMNetworkAdapterVlan',
    'Set-VMProcessor', 'Set-VMSwitch', 'Start-VM', 'Stop-VM', 'Suspend-VM'
  ];
  for (const command of unsupportedHyperV) {
    defineNative(command, (_args, io) => {
      io.writeLine('NotSupported: Hyper-V simulation is outside the scope of WinLab.');
      return 1;
    }, { hidden: true });
  }
  /* Control Panel applets that open a Settings page on Windows Server 2025 */
  const CPL_SETTINGS = { 'desk.cpl': 'display', 'mmsys.cpl': 'sound', 'powercfg.cpl': 'power', 'intl.cpl': 'regionlanguage', 'main.cpl': 'bluetooth' };
  for (const [cmd, app, label] of LAUNCH) defineNative(cmd, (argv, io) => {
    // mstsc /v:<computer> prefills the target computer, as on Windows.
    const v = cmd === 'mstsc' ? argv.find(a => /^\/v:/i.test(a)) : null;
    io.launch(app, label, v ? { target: v.slice(3) } : undefined);
    return 0;
  }, { launcher: true, hidden: /\./.test(cmd) });
  const SHELLS = { cmd: 'cmd', powershell: 'powershell', wt: 'terminal', windowsterminal: 'terminal', notepad: 'notepad', explorer: 'explorer', taskmgr: 'taskmgr', servermanager: 'servermanager' };
  const EDITABLE = /\.(txt|log|ini|inf|ps1|psm1|cmd|bat|xml|csv|cfg|conf|json|md|reg)$/i;
  /**
   * What Run, Task Manager's Create new task, Start-Process and start open for some text:
   * { app, label, args } or null ("Windows cannot find ...").
   */
  function resolveLaunch(text, cwd) {
    const raw = String(text || '').trim();
    if (!raw) return null;
    const m = /^"([^"]+)"\s*(.*)$/.exec(raw) || /^(\S+)\s*(.*)$/.exec(raw);
    const first = m[1], rest = m[2].replace(/^"|"$/g, '');
    const base = first.replace(/^.*\\/, '').toLowerCase(), plain = base.replace(/\.(exe|com)$/, '');
    if (plain === 'mmc' && rest) return resolveLaunch(rest.replace(/^.*\\/, ''), cwd);
    const known = LAUNCH.find(([c]) => c === base || c === plain);
    // ms-settings:<page> opens Settings; web addresses open Microsoft Edge
    const ms = /^ms-settings:(\S*)$/i.exec(raw);
    if (ms) return { app: 'settings', label: 'Settings', args: { page: ms[1] || 'system' } };
    if (/^(https?|ftp):\/\//i.test(raw) || /^www\.[^\s]+$/i.test(raw)) return { app: 'edge', label: 'Microsoft Edge', args: { url: raw } };
    if (CPL_SETTINGS[base]) return { app: 'settings', label: 'Settings', args: { page: CPL_SETTINGS[base] } };
    if (plain === 'msedge' && rest) return { app: 'edge', label: 'Microsoft Edge', args: { url: rest } };
    if (plain === 'control' && rest) { const sub = rest.toLowerCase().replace(/^\/name\s+/, ''); const page = { 'microsoft.programsandfeatures': 'appwiz', 'appwiz.cpl': 'appwiz', 'microsoft.administrativetools': null, 'admintools': null }; if (sub in page) return page[sub] ? { app: page[sub], label: 'Programs and Features', args: {} } : { app: 'control', label: 'Control Panel', args: { page: 'tools' } }; return resolveLaunch(rest, cwd) || { app: 'control', label: 'Control Panel', args: {} }; }
    if (SHELLS[plain]) {
      const app = SHELLS[plain];
      if (app === 'explorer' && rest) return { app, label: 'File Explorer', args: { path: rest } };
      if (app === 'notepad' && rest) return { app, label: 'Notepad', args: { path: WS.fs.full(rest, cwd) } };
      if (app === 'cmd' || app === 'powershell' || app === 'terminal') {
        // cmd.exe /d /k title WinLab-A: the new process keeps its real
        // command line and window title (Task Manager / Win32_Process).
        const titleMatch = /\/k\s+title\s+(.+)$/i.exec(rest);
        return { app, label: (known && known[2]) || app,
          args: { cmdLine: raw, title: titleMatch ? titleMatch[1].trim() : undefined } };
      }
      return { app, label: (known && known[2]) || app, args: {} };
    }
    if (known) {
      const v = plain === 'mstsc' ? /(?:^|\s)\/v:(\S+)/i.exec(rest) : null;
      return { app: known[1], label: known[2], args: v ? { target: v[1] } : {} };
    }
    let st = null;
    try { st = WS.fs.stat(raw.replace(/^"|"$/g, ''), cwd); } catch (e) { st = null; }
    if (st && st.type === 'dir') return { app: 'explorer', label: 'File Explorer', args: { path: st.path } };
    if (st && EDITABLE.test(st.path)) return { app: 'notepad', label: 'Notepad', args: { path: st.path } };
    if (st && /\.html?$/i.test(st.path)) return { app: 'edge', label: 'Microsoft Edge', args: { url: st.path } };
    if (st && /\.msc$/i.test(st.path)) return resolveLaunch(st.name, cwd);
    if (st && /\.exe$/i.test(st.path)) { const k = LAUNCH.find(([c]) => c === st.name.toLowerCase().replace(/\.exe$/, '')); return k ? { app: k[1], label: k[2], args: {} } : { app: null, label: st.name, args: {} }; }
    return null;
  }
  function launchResolved(r) { if (!r) return false; if (r.app && WS.apps.get(r.app)) WS.apps.launch(r.app, r.args); else WS.apps.notImplemented(r.label); return true; }
  defineNative('start', (argv, io) => {
    const args = argv.filter(x => !/^\/(min|max|wait|b|i|normal|high|low|realtime|abovenormal|belownormal)$/i.test(x));
    if (args.length && /^".*"$/.test(args[0]) && args.length > 1) args.shift(); // the window title
    if (!args.length) { io.launch('cmd', 'Command Prompt'); return 0; }
    const r = resolveLaunch(args.join(' '), io.cwd);
    if (!r) { WS.ui.msgbox({ title: args[0], icon: 'error', message: `Windows cannot find '${args[0]}'. Make sure you typed the name correctly, and then try again.` }); return 1; }
    launchResolved(r);
    return 0;
  }, { hidden: true });
  defineNative('winver', (argv, io) => { const inf = WS.sys.info(); if (WS.sys.recordQuery) WS.sys.recordQuery('winver', inf.fullBuild, (io.session && io.session.identity) || WS.session); WS.ui.msgbox({ title: 'About Windows', icon: 'info', message: inf.caption + '\nVersion ' + inf.displayVersion + ' (OS Build ' + inf.fullBuild + ')', detail: '© Microsoft Corporation. All rights reserved.\n\nWinLab training simulator - not affiliated with Microsoft.' }); return 0; });
  defineNative('dcpromo', (argv, io) => {
    WS.ui.msgbox({ title: 'Active Directory Domain Services Installation Wizard', icon: 'info', message: 'The Active Directory Domain Services Installation Wizard is relocated in Server Manager. For more information, see http://go.microsoft.com/fwlink/?LinkId=220921.' });
    io.writeLine('');
    return 0;
  });
  defineNative('sconfig', async (argv, io) => {
    if (!WS.term.sconfig) { io.writeLine('SConfig is not available.'); return 1; }
    return WS.term.sconfig(io);
  });


  /* DISM read-only package query (Lab 12): /Online /Get-Packages.
   * Real DISM requires elevation for servicing operations. */
  defineNative('dism', (argv, io) => {
    const a = argv.map(lc);
    const identity = (io.session && io.session.identity) || WS.session;
    if (!a.includes('/online') || !a.includes('/get-packages')) {
      io.writeLine('Deployment Image Servicing and Management tool\nVersion: 10.0.26100.1\n\nError: 87\n\nThe online/get-packages option is missing or unknown.\nFor more information, refer to the help by running DISM.exe /?.');
      return 87;
    }
    const elevated = !!(identity && (identity.isElevated || identity.elevated || (identity.uac && identity.uac.currentToken && identity.uac.currentToken.isElevated)));
    if (WS.sys.recordQuery) WS.sys.recordQuery('dism-get-packages', elevated ? 'elevated' : 'not-elevated', identity, elevated);
    if (!elevated) {
      io.writeLine('Deployment Image Servicing and Management tool\nVersion: 10.0.26100.1\n\nError: 740\n\nElevated permissions are required to run DISM. \nUse an elevated command prompt to complete these tasks.');
      return 740;
    }
    const inf = WS.sys.info();
    io.writeLine('Deployment Image Servicing and Management tool');
    io.writeLine('Version: 10.0.26100.1');
    io.writeLine('');
    io.writeLine(`Image Version: ${inf.fullBuild}`);
    io.writeLine('');
    io.writeLine('Packages listing:');
    io.writeLine('');
    for (const pkg of (WS.wu && WS.wu.packages ? WS.wu.packages() : [])) {
      io.writeLine('Package Identity : ' + pkg.identity);
      io.writeLine('State : ' + pkg.state);
      io.writeLine('Release Type : ' + pkg.releaseType);
      io.writeLine('Install Time : ' + (pkg.installTime ? `${U.fmtDate(pkg.installTime)} ${U.fmtTime(pkg.installTime, true)}` : ''));
      io.writeLine('');
    }
    io.writeLine('The operation completed successfully.');
    return 0;
  });

  /* ================================================================ nested shells */
  defineNative('cmd', async (argv, io) => {
    if (!WS.term.CmdSession) return 1;
    const titleMatch = /\/k\s+title\s+(.+)$/i.exec(argv.join(' '));
    const s = new WS.term.CmdSession({ console: io.console, cwd: io.cwd, history: io.session.lineHistory,
      identity: io.session.identity || null, env: io.session.environment ? io.session.environment() : undefined,
      title: titleMatch ? titleMatch[1].trim() : undefined });
    // nested shell = real child process (parent = calling shell)
    const child = WS.proc && WS.proc.spawn ? WS.proc.spawn({ image: 'cmd.exe',
      cmdLine: 'cmd.exe' + (argv.length ? ' ' + argv.join(' ') : ''),
      title: titleMatch ? titleMatch[1].trim() : null,
      parentPid: io.session.pid || null, identity: io.session.identity || null }) : null;
    if (child) s.pid = child.pid;
    if (WS.env) WS.env.record({ action: 'child-process', name: 'cmd.exe', value: JSON.stringify(s.environment()), source: io.kind, identity: io.session.identity || WS.session, pid: s.pid || null, parentPid: io.session.pid || null });
    try { return await runNestedCmd(s, argv, io); }
    finally { if (child) WS.proc.exitSpawn(child.pid); }
  });
  async function runNestedCmd(s, argv, io) {
    const ci = argv.findIndex(a => /^\/[ck]$/i.test(a));
    if (s.disabledByPolicy() === 1 || (s.disabledByPolicy() && ci < 0)) { io.writeLine('The command prompt has been disabled by your administrator.\n'); return 1; }
    if (ci >= 0) {
      const line = argv.slice(ci + 1).join(' ');
      // /c output goes through io so PowerShell can capture or pipe it
      s.console = { write: t => io.write(t), writeLine: t => io.writeLine(t), readLine: o => io.readLine(o), cols: () => (io.console && io.console.cols ? io.console.cols() : 120),
        setTitle() {}, setProgress() {}, clear() {}, onInterrupt: () => () => {} };
      await s.execute(line);
      if (/^\/c$/i.test(argv[ci])) return s.lastExit || 0;
    }
    s.console = io.console;
    if (ci < 0) s.banner();
    await s.repl();
    return s.exitCode || 0;
  }
  defineNative('powershell', async (argv, io) => {
    const x86 = /syswow64/i.test(io.invokedPath || '');
    const env = io.session.environment ? io.session.environment() : undefined;
    if (x86 && env) { env.PROCESSOR_ARCHITECTURE = 'x86'; env.PROCESSOR_ARCHITEW6432 = 'AMD64'; }
    const s = new WS.ps.Session({ console: io.console, cwd: io.cwd, history: io.session.lineHistory,
      identity: io.session.identity || null, env, arch: x86 ? 'x86' : 'x64' });
    const child = WS.proc && WS.proc.spawn ? WS.proc.spawn({ image: 'powershell.exe',
      path: x86 ? 'C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe' : 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      cmdLine: 'powershell.exe' + (argv.length ? ' ' + argv.join(' ') : ''),
      parentPid: io.session.pid || null, identity: io.session.identity || null,
      threads: 22, handles: 690, mem: 72400 }) : null;
    if (child) s.pid = child.pid;
    if (WS.env) WS.env.record({ action: 'child-process', name: 'powershell.exe', value: JSON.stringify(s.environment()), source: io.kind, identity: io.session.identity || WS.session, pid: s.pid || null, parentPid: io.session.pid || null });
    try { return await runNestedPs(s, argv, io); }
    finally { if (child) WS.proc.exitSpawn(child.pid); }
  });
  async function runNestedPs(s, argv, io) {
    const ci = argv.findIndex(a => /^-c(ommand)?$/i.test(a));
    const cmdText = ci >= 0 ? argv.slice(ci + 1).join(' ') : argv.filter(a => !/^-/.test(a)).join(' ');
    if (cmdText) {
      const out = [];
      await s.execute(cmdText, { capture: out });
      PS().formatOut(out, 120).forEach(l => io.writeLine(l));
      return s.lastSuccess ? 0 : 1;
    }
    s.banner();
    await s.repl();
    return s.exitCode || 0;
  }
  const PS = () => WS.ps;

  WS.term = WS.term || {};
  Object.assign(WS.term, { defineNative, native, reachable, nativeNames, makeIO, natives, processList, resolveLaunch, launchResolved, searchPath });
})();
