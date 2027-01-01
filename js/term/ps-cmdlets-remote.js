/* PowerShell Remoting client cmdlets (Lab 30) and remote-access
 * inspection cmdlets (Lab 29/30): Invoke-Command, PSSession lifecycle,
 * Get-PSSessionConfiguration, Get-NetTCPConnection and the WSMan:
 * provider. Execution happens on the target machine's guest under a
 * real Network (type 3) logon token; returned objects are serialized
 * snapshots (Deserialized.*) with PSComputerName/RunspaceId metadata.
 */
(function () {
  'use strict';
  const WS = window.WS;
  const PS = WS.ps;
  const { psobj, toStr, toArray, getProp, cmdlet, view } = PS;
  const REMOTING = 'Microsoft.PowerShell.Core';

  const record = (action, detail, ok, ctx, extra) => {
    if (WS.remote) WS.remote.record(action, detail, ok,
      ctx && ctx.session ? ctx.session.identity || WS.session : WS.session, extra);
  };
  function credentialOf(p) {
    const cred = p.Credential;
    if (!cred) return null;
    if (typeof cred === 'string') return { username: cred, password: '' };
    let password = '';
    try {
      const net = cred.__methods && cred.__methods.GetNetworkCredential
        ? cred.__methods.GetNetworkCredential() : null;
      password = net ? net.Password : (cred.Password && cred.Password.value) || '';
    } catch (e) { password = ''; }
    return { username: toStr(getProp(cred, 'UserName')), password };
  }
  function usingVars(ctx, script) {
    const out = {};
    for (const m of String(script).matchAll(/\$using:([A-Za-z_][\w]*)/gi))
      out[m[1]] = ctx.session.getVar(m[1]);
    return out;
  }
  function deserialize(v, computerName, runspaceId) {
    if (v == null || typeof v !== 'object') return v;
    if (v.__date) return new Date(v.__date);
    if (v.__hash) return new PS.PSHashtable(
      v.__hash.map(([k, val]) => [k, deserialize(val, computerName, runspaceId)]));
    if (Array.isArray(v)) return v.map(x => deserialize(x, computerName, runspaceId));
    if (v.__type) {
      const props = {};
      for (const [k, val] of Object.entries(v.props || {}))
        props[k] = deserialize(val, computerName, runspaceId);
      props.PSComputerName = computerName;
      props.RunspaceId = runspaceId;
      return psobj('Deserialized.' + v.__type, props);
    }
    return v;
  }
  function emitResult(ctx, r, computerName) {
    if (r.text) ctx.host(r.text.endsWith('\n') ? r.text : r.text + '\n');
    for (const item of r.output || [])
      ctx.out(deserialize(item, computerName, r.runspaceId));
    for (const e of r.errors || [])
      ctx.error({ message: e.message, category: e.category || 'NotSpecified',
        exception: 'RemoteException', id: e.id || 'RemoteError' });
  }
  function remoteError(ctx, r, target) {
    record('invoke-command', target, false, ctx,
      { code: r.code || null, stage: r.stage || null });
    ctx.throw({ message: r.message || 'The remote command failed.',
      category: r.stage === 'authentication' || r.stage === 'endpoint'
        ? 'PermissionDenied' : 'InvalidOperation',
      exception: 'PSRemotingTransportException',
      id: 'PSSessionOpenFailed' });
  }
  const sessionMap = ctx => {
    if (!ctx.session.remoteSessions) ctx.session.remoteSessions = new Map();
    return ctx.session.remoteSessions;
  };
  function sessionObj(entry) {
    return psobj('System.Management.Automation.Runspaces.PSSession', {
      Id: entry.clientId, Name: entry.name || ('WinRM' + entry.clientId),
      ComputerName: entry.computerName, ComputerType: 'RemoteMachine',
      State: entry.state, ConfigurationName: entry.configurationName,
      Availability: entry.state === 'Opened' ? 'Available' : 'None'
    }, { hidden: { __remote: entry } });
  }
  const entryOf = v => v && v.__hidden && v.__hidden.__remote;

  cmdlet({ name: 'Invoke-Command', module: REMOTING,
    synopsis: 'Runs commands on local and remote computers.',
    params: { ComputerName: { type: 'string[]', alias: ['Cn'] },
      Session: { type: 'object[]' }, Credential: { type: 'object' },
      UseSSL: { type: 'switch' }, Port: { type: 'int' },
      ConfigurationName: {}, Authentication: {},
      ScriptBlock: { type: 'scriptblock', pos: 0 },
      ArgumentList: { type: 'object[]', alias: ['Args'] } },
    async process(ctx, p) {
      if (!p.ScriptBlock) return ctx.throw({ message: 'A ScriptBlock is required.',
        category: 'InvalidArgument', exception: 'ParameterBindingException',
        id: 'MissingScriptBlock' });
      const script = p.ScriptBlock.toString();
      const using = usingVars(ctx, script);
      const argumentList = p.ArgumentList ? toArray(p.ArgumentList) : [];
      if (p.Session && p.Session.length) {
        for (const s of p.Session) {
          const entry = entryOf(s);
          if (!entry || entry.state !== 'Opened')
            return ctx.throw({ message: 'The session is closed or does not exist. '
              + 'Create a new session with New-PSSession.',
              category: 'InvalidOperation', exception: 'InvalidOperationException',
              id: 'PSSessionClosed' });
          const r = await WS.remote.client.request({ kind: 'winrm-session-invoke',
            target: entry.computerName, sessionId: entry.remoteId,
            script, using, argumentList });
          if (!r.ok) return remoteError(ctx, r, entry.computerName);
          record('invoke-command', entry.computerName + ' (session)', true, ctx,
            { hostPid: r.hostPid, endpoint: entry.configurationName });
          emitResult(ctx, r, entry.computerName);
        }
        return;
      }
      const targets = p.ComputerName && p.ComputerName.length
        ? p.ComputerName : [WS.sys.name];
      const cred = credentialOf(p);
      for (const target of targets) {
        if (target.toLowerCase() === WS.sys.name.toLowerCase()) {
          // Local Invoke-Command runs in a child runspace of this machine.
          const child = new PS.Session({ identity: ctx.session.identity || WS.session,
            cwd: ctx.session.cwd });
          for (const [k, v] of Object.entries(using))
            child.globals.set('using:' + k.toLowerCase(), { name: 'using:' + k, value: v });
          const capture = [];
          await child.executeAs(script, { capture });
          capture.forEach(v => ctx.out(v));
          continue;
        }
        if (!cred) return ctx.throw({ message: 'Access is denied. '
          + 'Workgroup remoting requires explicit credentials: '
          + 'use Get-Credential and pass -Credential.',
          category: 'PermissionDenied', exception: 'PSRemotingTransportException',
          id: 'PSSessionOpenFailed' });
        const r = await WS.remote.client.request({ kind: 'winrm-invoke', target,
          username: cred.username, password: cred.password,
          useSsl: !!p.UseSSL, configurationName: p.ConfigurationName,
          script, using, argumentList });
        if (!r.ok) return remoteError(ctx, r, target);
        record('invoke-command', target, true, ctx,
          { hostPid: r.hostPid, endpoint: p.ConfigurationName || 'microsoft.powershell',
            useSsl: !!p.UseSSL });
        emitResult(ctx, r, target.toUpperCase());
      }
    } });

  cmdlet({ name: 'New-PSSession', module: REMOTING,
    synopsis: 'Creates a persistent connection to a remote computer.',
    params: { ComputerName: { type: 'string[]', pos: 0, alias: ['Cn'] },
      Credential: { type: 'object' }, UseSSL: { type: 'switch' },
      Port: { type: 'int' }, ConfigurationName: {}, Authentication: {},
      Name: {} },
    async process(ctx, p) {
      const cred = credentialOf(p);
      for (const target of p.ComputerName || []) {
        if (!cred) return ctx.throw({ message: 'Access is denied. '
          + 'Workgroup remoting requires explicit credentials (-Credential).',
          category: 'PermissionDenied', exception: 'PSRemotingTransportException',
          id: 'PSSessionOpenFailed' });
        const r = await WS.remote.client.request({ kind: 'winrm-session-create',
          target, username: cred.username, password: cred.password,
          useSsl: !!p.UseSSL, configurationName: p.ConfigurationName });
        if (!r.ok) return remoteError(ctx, r, target);
        const map = sessionMap(ctx);
        const entry = { clientId: map.size + 1, remoteId: r.session.id,
          computerName: target.toUpperCase(), state: 'Opened',
          configurationName: r.session.endpoint, name: p.Name || null,
          hostPid: r.session.hostPid, userName: r.session.userName };
        map.set(entry.remoteId, entry);
        record('new-pssession', target, true, ctx,
          { hostPid: entry.hostPid, endpoint: entry.configurationName });
        ctx.out(sessionObj(entry));
      }
    } });
  view('System.Management.Automation.Runspaces.PSSession', { table: { columns: [
    { label: 'Id', width: 4, value: 'Id' }, { label: 'Name', width: 16, value: 'Name' },
    { label: 'ComputerName', width: 16, value: 'ComputerName' },
    { label: 'State', width: 12, value: 'State' },
    { label: 'ConfigurationName', width: 22, value: 'ConfigurationName' },
    { label: 'Availability', value: 'Availability' }] } });

  cmdlet({ name: 'Get-PSSession', module: REMOTING,
    params: { Id: { type: 'int[]', pos: 0 }, Name: { type: 'string[]' },
      ComputerName: { type: 'string[]' } },
    process(ctx, p) {
      const entries = [...sessionMap(ctx).values()].filter(e =>
        (!p.Id || p.Id.includes(e.clientId))
        && (!p.Name || p.Name.some(n => n.toLowerCase() === (e.name || '').toLowerCase()))
        && (!p.ComputerName || p.ComputerName.some(
          n => n.toLowerCase() === e.computerName.toLowerCase())));
      record('get-pssession', entries.map(e => e.computerName + ':' + e.state).join(','),
        true, ctx, { count: entries.length });
      entries.forEach(e => ctx.out(sessionObj(e)));
    } });

  cmdlet({ name: 'Remove-PSSession', module: REMOTING, shouldProcess: true,
    params: { Session: { type: 'object[]', pos: 0, pipe: 'value' },
      Id: { type: 'int[]' }, Name: { type: 'string[]' } },
    async process(ctx, p, item) {
      const map = sessionMap(ctx);
      let entries = [];
      if (item) entries = [entryOf(item)].filter(Boolean);
      else if (p.Session) entries = p.Session.map(entryOf).filter(Boolean);
      else entries = [...map.values()].filter(e =>
        (p.Id && p.Id.includes(e.clientId))
        || (p.Name && p.Name.some(n => n.toLowerCase() === (e.name || '').toLowerCase())));
      for (const entry of entries) {
        if (entry.state === 'Opened') {
          await WS.remote.client.request({ kind: 'winrm-session-remove',
            target: entry.computerName, sessionId: entry.remoteId });
        }
        entry.state = 'Closed';
        map.delete(entry.remoteId);
        record('remove-pssession', entry.computerName, true, ctx, {});
      }
    } });

  cmdlet({ name: 'Enter-PSSession', module: REMOTING,
    params: { ComputerName: { pos: 0, alias: ['Cn'] },
      Session: { type: 'object' }, Credential: { type: 'object' },
      UseSSL: { type: 'switch' }, ConfigurationName: {} },
    async process(ctx, p) {
      let entry = entryOf(p.Session);
      let temporary = false;
      if (!entry && p.ComputerName) {
        const cred = credentialOf(p);
        if (!cred) return ctx.throw({ message: 'Access is denied. '
          + 'Workgroup remoting requires explicit credentials (-Credential).',
          category: 'PermissionDenied', exception: 'PSRemotingTransportException',
          id: 'PSSessionOpenFailed' });
        const r = await WS.remote.client.request({ kind: 'winrm-session-create',
          target: p.ComputerName, username: cred.username, password: cred.password,
          useSsl: !!p.UseSSL, configurationName: p.ConfigurationName });
        if (!r.ok) return remoteError(ctx, r, p.ComputerName);
        entry = { clientId: 0, remoteId: r.session.id,
          computerName: p.ComputerName.toUpperCase(), state: 'Opened',
          configurationName: r.session.endpoint, hostPid: r.session.hostPid };
        temporary = true;
      }
      if (!entry || entry.state !== 'Opened')
        return ctx.throw({ message: 'The session is closed or does not exist.',
          category: 'InvalidOperation', exception: 'InvalidOperationException',
          id: 'PSSessionClosed' });
      const console_ = ctx.session.console;
      if (!console_ || !console_.readLine)
        return ctx.throw({ message: 'Enter-PSSession requires an interactive console.',
          category: 'InvalidOperation', exception: 'InvalidOperationException',
          id: 'NoConsole' });
      record('enter-pssession', entry.computerName, true, ctx, {});
      for (;;) {
        const line = await console_.readLine({
          prompt: `[${entry.computerName}]: PS C:\\Users\\${entry.userName || ''}> ` });
        if (line == null || /^\s*(exit|Exit-PSSession)\s*$/i.test(line)) break;
        if (!line.trim()) continue;
        const r = await WS.remote.client.request({ kind: 'winrm-session-invoke',
          target: entry.computerName, sessionId: entry.remoteId, script: line });
        if (!r.ok) { ctx.host('Error: ' + (r.message || r.code) + '\n'); break; }
        record('invoke-command', entry.computerName + ' (interactive)', true, ctx,
          { hostPid: r.hostPid });
        const items = (r.output || []).map(v =>
          deserialize(v, entry.computerName, r.runspaceId));
        if (items.length) ctx.session.display(items);
        if (r.text) ctx.host(r.text);
        for (const e of r.errors || []) ctx.host('Error: ' + e.message + '\n');
      }
      record('exit-pssession', entry.computerName, true, ctx,
        { temporary, sessionRetained: !temporary });
      if (temporary) {
        await WS.remote.client.request({ kind: 'winrm-session-remove',
          target: entry.computerName, sessionId: entry.remoteId });
        entry.state = 'Closed';
      }
    } });

  cmdlet({ name: 'Exit-PSSession', module: REMOTING,
    process(ctx) {
      record('exit-pssession', 'local', true, ctx, {});
      ctx.error({ message: 'Exit-PSSession is only valid inside an interactive '
        + 'remote session started with Enter-PSSession.',
        category: 'InvalidOperation', exception: 'InvalidOperationException',
        id: 'ExitPSSessionNotInSession' });
    } });

  cmdlet({ name: 'Get-PSSessionConfiguration', module: REMOTING,
    params: { Name: { type: 'string[]', pos: 0 } },
    process(ctx, p) {
      const cfg = WS.remote.config();
      const names = p.Name && p.Name.length ? p.Name : ['*'];
      for (const endpoint of cfg.winrm.endpoints || []) {
        if (!names.some(n => n === '*'
          || n.toLowerCase() === endpoint.name.toLowerCase())) continue;
        const allow = [...(endpoint.allowGroups || []).map(sid => {
          const g = WS.sam && WS.sam.groups
            ? WS.sam.groups().find(x => x.sid === sid) : null;
          return (g ? g.name : sid) + ' AccessAllowed';
        }), ...(endpoint.allowUsers || []).map(u => u + ' AccessAllowed')];
        record('get-pssessionconfiguration', endpoint.name, true, ctx, {});
        ctx.out(psobj('Microsoft.PowerShell.Commands.PSSessionConfiguration', {
          Name: endpoint.name, Permission: allow.join(', '),
          RunAsUser: endpoint.runAsUser || '', Enabled: true,
          PSVersion: '5.1' }, { str: endpoint.name }));
      }
    } });
  view('Microsoft.PowerShell.Commands.PSSessionConfiguration', { table: { columns: [
    { label: 'Name', width: 24, value: 'Name' },
    { label: 'Permission', width: 44, value: 'Permission' },
    { label: 'RunAsUser', value: 'RunAsUser' }] } });

  cmdlet({ name: 'Get-NetTCPConnection', module: 'NetTCPIP',
    synopsis: 'Gets TCP connections.',
    params: { State: { type: 'string[]' }, LocalPort: { type: 'int[]' },
      LocalAddress: { type: 'string[]' }, RemotePort: { type: 'int[]' },
      OwningProcess: { type: 'int[]' } },
    process(ctx, p) {
      const machine = WS.kvm.machine();
      const bindings = machine && machine.ports ? machine.ports.list()
        .filter(b => b.protocol === 'tcp') : [];
      const states = p.State ? p.State.map(s => s.toLowerCase()) : null;
      for (const b of bindings) {
        if (states && !states.includes('listen')) continue;
        if (p.LocalPort && !p.LocalPort.includes(b.port)) continue;
        const pid = WS.proc && WS.proc.pidOfService
          ? WS.proc.pidOfService(b.serviceName) : 0;
        if (p.OwningProcess && !p.OwningProcess.includes(pid)) continue;
        record('get-nettcpconnection', String(b.port), true, ctx,
          { serviceName: b.serviceName, owningProcess: pid });
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#ROOT/StandardCimv2/MSFT_NetTCPConnection', {
          LocalAddress: b.address, LocalPort: b.port,
          RemoteAddress: '0.0.0.0', RemotePort: 0, State: 'Listen',
          OwningProcess: pid, CreationTime: new Date(b.boundAt) }));
      }
    } });
  view('Microsoft.Management.Infrastructure.CimInstance#ROOT/StandardCimv2/MSFT_NetTCPConnection',
    { table: { columns: [
      { label: 'LocalAddress', width: 16, value: 'LocalAddress' },
      { label: 'LocalPort', width: 10, value: 'LocalPort' },
      { label: 'RemoteAddress', width: 16, value: 'RemoteAddress' },
      { label: 'RemotePort', width: 11, value: 'RemotePort' },
      { label: 'State', width: 10, value: 'State' },
      { label: 'OwningProcess', value: 'OwningProcess' }] } });

  /* WSMan: provider (client TrustedHosts/auth, service auth/listeners) */
  function wsmanItems(ctx, raw) {
    const cfg = WS.remote.config();
    const path = raw.replace(/^wsman:\\?/i, '').replace(/\\/g, '\\')
      .replace(/^\\+|\\+$/g, '');
    const item = (name, value, type) => psobj(
      'Microsoft.WSMan.Management.WSManConfigLeafElement',
      { Name: name, Value: value, Type: type || 'System.String',
        SourceOfValue: 'Local' }, { str: String(value) });
    const lower = path.toLowerCase();
    record('wsman-get', path || 'localhost', true, ctx, {});
    if (lower === 'localhost\\client\\trustedhosts')
      return [item('TrustedHosts', cfg.winrm.trustedHosts || '')];
    if (lower === 'localhost\\client\\auth\\*' || lower === 'localhost\\client\\auth')
      return Object.entries(cfg.winrm.auth || {})
        .map(([k, v]) => item(k, v ? 'true' : 'false', 'System.Boolean'));
    if (lower === 'localhost\\service\\auth\\*' || lower === 'localhost\\service\\auth')
      return Object.entries(cfg.winrm.auth || {})
        .map(([k, v]) => item(k, v ? 'true' : 'false', 'System.Boolean'));
    if (lower === 'localhost\\service\\allowunencrypted')
      return [item('AllowUnencrypted', cfg.winrm.allowUnencrypted ? 'true' : 'false',
        'System.Boolean')];
    if (lower.startsWith('localhost\\service\\auth\\')) {
      const key = path.split('\\').pop();
      const found = Object.entries(cfg.winrm.auth || {})
        .find(([k]) => k.toLowerCase() === key.toLowerCase());
      if (found) return [item(found[0], found[1] ? 'true' : 'false', 'System.Boolean')];
    }
    if (lower.startsWith('localhost\\client\\auth\\')) {
      const key = path.split('\\').pop();
      const found = Object.entries(cfg.winrm.auth || {})
        .find(([k]) => k.toLowerCase() === key.toLowerCase());
      if (found) return [item(found[0], found[1] ? 'true' : 'false', 'System.Boolean')];
    }
    return null;
  }
  PS.providers = PS.providers || {};
  PS.providers.wsman = {
    childItems(ctx, raw) {
      const items = wsmanItems(ctx, raw);
      if (!items) return ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`,
        category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException',
        id: 'PathNotFound,Microsoft.PowerShell.Commands.GetChildItemCommand' });
      items.forEach(i => ctx.out(i));
    },
    item(ctx, raw) {
      const items = wsmanItems(ctx, raw);
      if (!items || !items.length) return null;
      return items;
    }
  };
  WS.remoteCmdlets = { wsmanItems };
})();
