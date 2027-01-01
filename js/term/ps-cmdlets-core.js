/* Core PowerShell cmdlets: file system, pipeline/objects, formatting, output, help/discovery, variables,
 * services, roles and features, event logs, computer/system. All state changes go through the models. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;
  const PS = WS.ps;
  const { psobj, toStr, toBool, toArray, unwrap, getProp, cmdlet, view, ScriptBlock, PSHashtable, SecureString } = PS;

  const MGMT = 'Microsoft.PowerShell.Management';
  const UTIL = 'Microsoft.PowerShell.Utility';
  const CORE = 'Microsoft.PowerShell.Core';
  const SEC = 'Microsoft.PowerShell.Security';
  const wild = (pat, s) => PS.wildcardRe(pat).test(String(s));
  /** Tool-query evidence for lab checkers (observation tasks). */
  const recordQuery = (ctx, action, detail, ok = true) => {
    if (WS.sys.recordQuery) WS.sys.recordQuery(action, detail,
      (ctx.session && ctx.session.identity) || WS.session, ok);
  };
  const hasWild = s => /[*?[]/.test(String(s));

  /* ================================================================ file system objects */
  function modeOf(st) {
    const a = st.attrs || '';
    return (st.type === 'dir' ? 'd' : '-') + (a.includes('A') ? 'a' : '-') + (a.includes('R') ? 'r' : '-') + (a.includes('H') ? 'h' : '-') + (a.includes('S') ? 's' : '-') + (st.linkType === 'Junction' ? 'l' : '-');
  }
  /** System.IO.FileAttributes as .NET prints it (enum order), from the real attribute letters. */
  function attributesOf(st) {
    const a = st.attrs || '';
    const parts = [];
    if (a.includes('R')) parts.push('ReadOnly');
    if (a.includes('H')) parts.push('Hidden');
    if (a.includes('S')) parts.push('System');
    if (st.type === 'dir') parts.push('Directory');
    if (a.includes('A')) parts.push('Archive');
    if (st.linkType === 'Junction') parts.push('ReparsePoint');
    return parts.join(', ') || 'Normal';
  }
  function itemObj(st) {
    const parent = st.path.replace(/\\[^\\]+$/, '') || st.path.slice(0, 3);
    const p = { Mode: modeOf(st), LastWriteTime: new Date(st.modified), Length: st.type === 'file' ? st.size : null, Name: st.name, FullName: st.path,
      Extension: st.extension, CreationTime: new Date(st.created), LastAccessTime: new Date(st.accessed || st.modified), Attributes: attributesOf(st), PSIsContainer: st.type === 'dir',
      PSPath: 'Microsoft.PowerShell.Core\\FileSystem::' + st.path, PSParentPath: 'Microsoft.PowerShell.Core\\FileSystem::' + (parent.length === 2 ? parent + '\\' : parent), PSChildName: st.name, PSDrive: st.path[0], PSProvider: 'Microsoft.PowerShell.Core\\FileSystem',
      BaseName: st.type === 'file' && st.extension ? st.name.slice(0, -st.extension.length) : st.name };
    if (st.type === 'dir') { delete p.Length; p.Parent = parent.replace(/^.*\\/, ''); p.Root = st.path.slice(0, 3); }
    else { p.DirectoryName = parent.length === 2 ? parent + '\\' : parent; p.IsReadOnly = (st.attrs || '').includes('R'); }
    if (st.linkType) { p.LinkType = st.linkType; p.Target = st.linkTarget || []; }
    return psobj(st.type === 'dir' ? 'System.IO.DirectoryInfo' : 'System.IO.FileInfo', p, { str: st.name, hidden: { __parent: p.PSParentPath.replace(/^.*::/, '') } });
  }
  const dirView = {
    table: {
      groupBy: { label: 'Directory', value: o => o.__hidden.__parent },
      columns: [
        { label: 'Mode', width: 6, value: 'Mode' },
        { label: 'LastWriteTime', width: 25, align: 'right', value: o => `${U.fmtDate(o.LastWriteTime).padStart(10)} ${U.fmtTime(o.LastWriteTime).padStart(8)}` },
        { label: 'Length', width: 14, align: 'right', value: o => (o.Length == null ? '' : o.Length) },
        { label: 'Name', value: 'Name' }
      ]
    }
  };
  view('System.IO.FileInfo', dirView);
  view('System.IO.DirectoryInfo', dirView);
  view('System.Management.Automation.PathInfo', { table: { columns: [{ label: 'Path', value: 'Path' }] } });
  view('System.Collections.DictionaryEntry', { table: { columns: [{ label: 'Name', width: 30, value: 'Name' }, { label: 'Value', value: 'Value' }] } });

  // FullyQualifiedErrorId prefix for an access-denied error names the
  // cmdlet that failed (RemoveItem... only for Remove-Item).
  function unauthorizedId(ctx) {
    return {
      'Get-Content': 'GetContentReaderUnauthorizedAccessError',
      'Set-Content': 'GetContentWriterUnauthorizedAccessError',
      'Add-Content': 'GetContentWriterUnauthorizedAccessError',
      'Clear-Content': 'GetContentWriterUnauthorizedAccessError',
      'Remove-Item': 'RemoveItemUnauthorizedAccessError',
      'Get-ChildItem': 'GetChildItemUnauthorizedAccessError',
      'Get-Item': 'GetItemUnauthorizedAccessError',
      'New-Item': 'NewItemUnauthorizedAccessError',
      'Copy-Item': 'CopyItemUnauthorizedAccessError',
      'Move-Item': 'MoveItemUnauthorizedAccessError',
      'Rename-Item': 'RenameItemUnauthorizedAccessError',
      'Set-Item': 'SetItemUnauthorizedAccessError'
    }[ctx.name] || 'UnauthorizedAccessError';
  }
  function fsError(ctx, e, path, o = {}) {
    const map = {
      NotFound: ['ObjectNotFound', 'ItemNotFoundException', 'PathNotFound', `Cannot find path '${path}' because it does not exist.`],
      PathNotFound: ['ObjectNotFound', 'ItemNotFoundException', 'PathNotFound', `Cannot find path '${path}' because it does not exist.`],
      NoDrive: ['ObjectNotFound', 'DriveNotFoundException', 'DriveNotFound', e.message],
      NotReady: ['ReadError', 'IOException', 'GetChildItemIOError', 'The device is not ready.'],
      Exists: ['ResourceExists', 'IOException', 'DirectoryExist', e.message],
      AccessDenied: ['PermissionDenied', 'UnauthorizedAccessException', unauthorizedId(ctx), `Access to the path '${path}' is denied.`],
      NotEmpty: ['WriteError', 'IOException', 'DirectoryNotEmpty', `The directory is not empty.`],
      InvalidName: ['InvalidArgument', 'ArgumentException', 'InvalidName', 'Illegal characters in path.'],
      StreamNotFound: ['ObjectNotFound', 'ItemNotFoundException', 'StreamNotFound', e.message],
      CrossVolume: ['InvalidOperation', 'IOException', 'HardLinkCrossVolume', e.message],
      NotSupported: ['NotImplemented', 'NotSupportedException', 'NotSupported', e.message],
      ReparseLoop: ['InvalidOperation', 'IOException', 'ReparsePointLoop', e.message],
      NotADirectory: ['InvalidArgument', 'ArgumentException', 'NotADirectory', e.message],
      IsADirectory: ['PermissionDenied', 'UnauthorizedAccessException', unauthorizedId(ctx), `Access to the path '${path}' is denied.`],
      SharingViolation: ['ReadError', 'IOException', 'GetContentReaderIOError', e.message]
    };
    const [category, exception, id, message] = map[e.code] || ['NotSpecified', 'Exception', 'Error', e.message];
    const rec = { message, category, target: path, targetType: 'String', exception, id: `${o.id || id},${ctx.def.cls}` };
    if (o.terminating) ctx.throw(rec); else ctx.error(rec);
  }
  const resolve = (ctx, p) => ctx.resolvePath(String(p));
  /** UNC parts when the path addresses another machine's share
   *  (directly or through a mapped drive), else null. */
  function remoteUncOf(raw) {
    const text = String(raw || '');
    const mapped = /^([a-z]):\\?(.*)$/i.exec(text);
    const drive = mapped ? WS.netuse.get(mapped[1]) : null;
    const uncText = drive ? drive.remote + (mapped[2] ? '\\' + mapped[2] : '')
      : /^\\\\/.test(text) ? text : null;
    const unc = uncText ? WS.netuse.uncParts(uncText) : null;
    return unc && !WS.netuse.isLocalServer(unc.server) ? unc : null;
  }
  /** Expand wildcards in a path argument to existing paths. A literal path (-LiteralPath) is never expanded:
   *  brackets in it name the file itself, they are not a character class. */
  function expandPaths(ctx, p, literal) {
    const full = resolve(ctx, p);
    if (literal || !hasWild(full)) return [full];
    const dir = full.replace(/\\[^\\]*$/, '') || full.slice(0, 3);
    const pat = full.replace(/^.*\\/, '');
    try { return WS.fs.list(dir, null, { hidden: true }).filter(x => wild(pat, x.name)).map(x => x.path); } catch (e) { return []; }
  }
  /** The path arguments of a cmdlet as [{ raw, literal }]: -Path entries expand wildcards, -LiteralPath do not. */
  const pathArgs = p => [...(p.Path || []).map(raw => ({ raw, literal: false })), ...(p.LiteralPath || []).map(raw => ({ raw, literal: true }))];
  const PATH_PARAMS = { Path: { type: 'string[]', pos: 0, pipe: 'both', mandatory: true, set: 'Path', alias: ['FullName'] }, LiteralPath: { type: 'string[]', set: 'LiteralPath' } };

  cmdlet({ name: 'Get-Location', module: MGMT, synopsis: 'Gets information about the current working location or a location stack.',
    process(ctx) { ctx.out(ctx.session.getVar('PWD')); } });
  cmdlet({ name: 'Set-Location', module: MGMT, synopsis: 'Sets the current working location to a specified location.',
    params: { Path: { pos: 0, pipe: 'both' }, LiteralPath: {}, PassThru: { type: 'switch' } },
    process(ctx, p) {
      let target = p.Path == null ? (p.LiteralPath == null ? ctx.session.getVar('HOME') : p.LiteralPath) : p.Path;
      const registryPath = /^(HKLM|HKCU|HKU|HKCR|HKCC):(?:\\)?(.*)$/i.exec(String(target));
      if (registryPath && WS.registry) {
        const hive = registryPath[1].toUpperCase();
        const tail = (registryPath[2] || '').replace(/^\\+|\\+$/g, '');
        const full = hive + (tail ? '\\' + tail : '');
        if (!WS.registry.keyExists(full, { user: true })) ctx.throw({ message: "Cannot find path '" + target + "' because it does not exist.", category: 'ObjectNotFound', target, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.SetLocationCommand' });
        ctx.session.registryLocation = { hive, full };
        if (p.PassThru) ctx.out(ctx.session.getVar('PWD'));
        return;
      }
      if (/^env:\\?$/i.test(target)) ctx.throw({ message: 'The Environment provider is read-only in the lab simulator. Use Get-ChildItem Env: instead.', category: 'NotImplemented', target, exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.SetLocationCommand' });
      if (/^[a-z]{2,}:/i.test(target)) ctx.throw({ message: "Cannot find drive. A drive with the name '" + target.split(':')[0] + "' does not exist.", category: 'ObjectNotFound', target: target.split(':')[0], exception: 'DriveNotFoundException', id: 'DriveNotFound,Microsoft.PowerShell.Commands.SetLocationCommand' });
      const path = resolve(ctx, target);
      const st = WS.fs.stat(path);
      if (!st) {
        if (WS.storage.isCdrom(path[0])) ctx.throw({ message: 'The device is not ready.', category: 'ReadError', target: path, exception: 'IOException', id: 'DriveNotReady,Microsoft.PowerShell.Commands.SetLocationCommand' });
        if (/^[a-z]:/i.test(path) && !WS.fs.hasDrive(path[0])) ctx.throw({ message: "Cannot find drive. A drive with the name '" + path[0] + "' does not exist.", category: 'ObjectNotFound', target: path[0], exception: 'DriveNotFoundException', id: 'DriveNotFound,Microsoft.PowerShell.Commands.SetLocationCommand' });
        ctx.throw({ message: "Cannot find path '" + path + "' because it does not exist.", category: 'ObjectNotFound', target: path, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.SetLocationCommand' });
      }
      if (st.type !== 'dir') ctx.throw({ message: "Cannot find path '" + path + "' because it does not exist.", category: 'ObjectNotFound', target: path, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.SetLocationCommand' });
      ctx.session.registryLocation = null;
      ctx.session.cwd = path.length === 2 ? path + '\\' : path;
      if (p.PassThru) ctx.out(ctx.session.getVar('PWD'));
    } });
  cmdlet({ name: 'Push-Location', module: MGMT, params: { Path: { pos: 0 } },
    async process(ctx, p) { ctx.session.locStack.push({ cwd: ctx.session.cwd, registryLocation: ctx.session.registryLocation || null }); if (p.Path) await PS.findCmdlet('Set-Location').process(ctx, { Path: p.Path }); } });
  cmdlet({ name: 'Pop-Location', module: MGMT, process(ctx) { const l = ctx.session.locStack.pop(); if (l) { if (typeof l === 'string') { ctx.session.cwd = l; ctx.session.registryLocation = null; } else { ctx.session.cwd = l.cwd; ctx.session.registryLocation = l.registryLocation || null; } } } });

  cmdlet({ name: 'Get-ChildItem', module: MGMT, aliases: [], synopsis: 'Gets the items and child items in one or more specified locations.',
    params: { Path: { type: 'string[]', pos: 0, pipe: 'both', alias: ['FullName'] }, LiteralPath: { type: 'string[]', alias: ['PSPath'] }, Filter: { pos: 1 }, Include: { type: 'string[]' }, Exclude: { type: 'string[]' },
      Recurse: { type: 'switch', alias: ['s'] }, Depth: { type: 'int' }, Force: { type: 'switch' }, Name: { type: 'switch' }, Directory: { type: 'switch', alias: ['ad', 'd'] }, File: { type: 'switch', alias: ['af'] }, Hidden: { type: 'switch', alias: ['ah', 'h'] }, Credential: { type: 'object' } },
    async process(ctx, p) {
      const paths = p.Path ? p.Path.map(raw => ({ raw, literal: false })) : p.LiteralPath ? p.LiteralPath.map(raw => ({ raw, literal: true })) : [{ raw: '.', literal: false }];
      for (const { raw, literal } of paths) {
        // UNC and mapped-drive paths to another machine go through SMB.
        const mapped = /^([a-z]):\\?(.*)$/i.exec(raw);
        const drive = mapped ? WS.netuse.get(mapped[1]) : null;
        const uncText = drive ? drive.remote + (mapped[2] ? '\\' + mapped[2] : '')
          : /^\\\\/.test(raw) ? raw : null;
        const unc = uncText ? WS.netuse.uncParts(uncText) : null;
        if (unc && !WS.netuse.isLocalServer(unc.server)
          && !(WS.remote && WS.remote.isRemoteLab && WS.remote.isRemoteLab())) {
          const identity = (ctx.session && ctx.session.identity) || WS.session;
          const result = await WS.smbClient.listDir(unc.server, unc.share, unc.rest.join('\\'), { identity });
          if (!result.ok) {
            fsError(ctx, { code: result.code === 5 ? 'AccessDenied' : 'NotFound', message: result.error }, raw, { id: 'PathNotFound' });
            continue;
          }
          if (result.entries) {
            for (const entry of result.entries) {
              const st = {
                name: entry.name, type: entry.type, size: entry.size,
                path: uncText.replace(/\\$/, '') + '\\' + entry.name,
                modified: Date.now(), created: Date.now(), accessed: Date.now(),
                extension: entry.name.includes('.') ? entry.name.slice(entry.name.lastIndexOf('.')) : '',
                attrs: ''
              };
              if ((!p.Directory || st.type === 'dir') && (!p.File || st.type === 'file')) {
                ctx.out(p.Name ? st.name : itemObj(st));
              }
            }
          } else if (result.content != null) {
            const name = unc.rest[unc.rest.length - 1] || unc.share;
            const st = {
              name, type: 'file', size: result.content.length, path: uncText,
              modified: Date.now(), created: Date.now(), accessed: Date.now(),
              extension: name.includes('.') ? name.slice(name.lastIndexOf('.')) : '', attrs: ''
            };
            ctx.out(p.Name ? st.name : itemObj(st));
          }
          continue;
        }
        if (/^env:\\?\*?$/i.test(raw)) {
          const env = { ...ctx.session.environment() };
          Object.keys(env).filter(k => env[k] != null).sort((a, b) => a.localeCompare(b)).forEach(k => ctx.out(psobj('System.Collections.DictionaryEntry', { Name: k, Value: env[k], Key: k })));
          continue;
        }
        if (/^(hklm|hkcu|hku|hkcr|hkcc|cert|variable|alias|function|wsman):/i.test(raw)) {
          if (/^variable:/i.test(raw)) { for (let s = ctx.session.scope; s; s = s.parent) for (const v of s.vars.values()) ctx.out(psobj('System.Management.Automation.PSVariable', { Name: v.name, Value: v.value })); continue; }
          if (/^alias:/i.test(raw)) { for (const [k, v] of Object.entries(PS.aliases)) ctx.out(aliasObj(k, v)); continue; }
          const prov = (PS.providers || {})[raw.split(':')[0].toLowerCase()]; // other files add providers (cert: in ps-cmdlets-iis.js)
          if (prov) { prov.childItems(ctx, raw, p); continue; }
          ctx.error({ message: `The ${raw.split(':')[0].toUpperCase()} provider is not available in the lab simulator.`, category: 'NotImplemented', target: raw, exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.GetChildItemCommand' });
          continue;
        }
        const uncRemote = /^\\\\([^\\]+)\\([^\\]+)/.exec(raw);
        if (uncRemote && uncRemote[1].toLowerCase() !== WS.sys.name.toLowerCase()
          && uncRemote[1].toLowerCase() !== 'tsclient' && WS.remote) {
          let username = null, password = '';
          if (p.Credential && typeof p.Credential === 'object') {
            username = getProp(p.Credential, 'UserName');
            try { password = p.Credential.__methods.GetNetworkCredential().Password; } catch (e) { password = ''; }
          }
          const r = await WS.remote.client.request({ kind: 'smb-list',
            target: uncRemote[1], share: uncRemote[2], username, password });
          if (WS.remote) WS.remote.record('smb-list', raw, !!r.ok,
            ctx.session.identity || WS.session,
            { code: r.code || null, stage: r.stage || null, explicitCredential: !!username });
          if (!r.ok) { ctx.error({ message: r.message || 'Access is denied.',
            category: 'PermissionDenied', target: raw,
            exception: 'UnauthorizedAccessException',
            id: 'DirUnauthorizedAccessError,Microsoft.PowerShell.Commands.GetChildItemCommand' }); continue; }
          for (const name of r.entries || [])
            ctx.out(psobj('System.IO.FileInfo', { Name: name, Mode: '-a----',
              LastWriteTime: new Date(), Length: null,
              FullName: raw.replace(/\\$/, '') + '\\' + name,
              PSComputerName: uncRemote[1].toUpperCase() },
              { str: name, hidden: { __parent: raw } }));
          continue;
        }
        let targets = !literal && hasWild(raw) ? null : [resolve(ctx, raw)];
        let pattern = p.Filter || null;
        if (!targets) { const full = resolve(ctx, raw); targets = [full.replace(/\\[^\\]*$/, '') || full.slice(0, 3)]; pattern = full.replace(/^.*\\/, ''); }
        for (const t of targets) {
          const st = WS.fs.stat(t);
          if (!st) { fsError(ctx, { code: WS.storage.isCdrom(t[0]) ? 'NotReady' : 'NotFound', message: '' }, t, { id: 'PathNotFound' }); continue; }
          if (st.type === 'file') { emit(st); continue; }
          const walk = (dir, depth) => {
            let items;
            try { items = WS.fs.list(dir, null, { hidden: p.Force || p.Hidden }); } catch (e) { fsError(ctx, e, dir); return; }
            for (const it of items) {
              const nameOk = (!pattern || wild(pattern, it.name)) && (!p.Include || p.Include.some(i => wild(i, it.name))) && !(p.Exclude && p.Exclude.some(x => wild(x, it.name)));
              if (nameOk && (!p.Hidden || it.hidden)) emit(it);
              // recursion does not descend into a junction (it would leave the tree, or loop); naming the
              // junction itself as the path still lists its target
              if (p.Recurse && it.type === 'dir' && !(it.linkType === 'Junction' && !it.junction) && (p.Depth == null || depth < p.Depth)) walk(it.path, depth + 1);
            }
          };
          walk(st.path, 0);
        }
      }
      function emit(st) {
        if (p.Directory && st.type !== 'dir') return;
        if (p.File && st.type !== 'file') return;
        ctx.out(p.Name ? st.name : itemObj(st));
      }
    } });
  cmdlet({ name: 'Get-Item', module: MGMT, params: { ...PATH_PARAMS, Force: { type: 'switch' }, Stream: { type: 'string[]' } },
    process(ctx, p) {
      for (const { raw, literal } of pathArgs(p)) {
        if (/^wsman:/i.test(raw)) { const prov = (PS.providers || {}).wsman; const items = prov && prov.item ? prov.item(ctx, raw) : null; if (!items) ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand' }); else items.forEach(i => ctx.out(i)); continue; }
        if (/^env:/i.test(raw)) { const k = raw.slice(4).replace(/^\\/, ''); const v = ctx.session.getVar('env:' + k); if (v == null) ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand' }); else ctx.out(psobj('System.Collections.DictionaryEntry', { Name: k, Value: v })); continue; }
        const registryPath = /^(HKLM|HKCU|HKU|HKCR|HKCC):\\?(.*)$/i.exec(String(raw));
        if (registryPath && WS.registry) {
          const tail = (registryPath[2] || '').replace(/^\\+|\\+$/g, '');
          const full = registryPath[1].toUpperCase() + (tail ? '\\' + tail : '');
          if (!WS.registry.keyExists(full, { user: true })) { ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand' }); continue; }
          ctx.out(psobj('Microsoft.Win32.RegistryKey', {
            Name: full, PSChildName: tail ? tail.split('\\\\').pop() : registryPath[1].toUpperCase(),
            PSPath: 'Microsoft.PowerShell.Core\\\\Registry::' + full,
            PSProvider: 'Microsoft.PowerShell.Core\\\\Registry',
            SubKeyCount: WS.registry.listSubKeys(full, { user: true }).length, ValueCount: WS.registry.listValues(full, { user: true }).length
          }, { str: full, methods: {
            GetValueKind: name => {
              recordQuery(ctx, 'registry-getvaluekind', full + '|' + String(name == null ? '' : name));
              const v = WS.registry.getValue(full, String(name == null ? '' : name), { user: true });
              if (!v) throw new Error('The value does not exist.');
              return { REG_SZ: 'String', REG_EXPAND_SZ: 'ExpandString', REG_DWORD: 'DWord',
                REG_QWORD: 'QWord', REG_MULTI_SZ: 'MultiString', REG_BINARY: 'Binary' }[v.type] || 'Unknown';
            },
            GetValue: (name, fallback, options) => {
              recordQuery(ctx, 'registry-getvalue', full + '|' + String(name == null ? '' : name)
                + (/DoNotExpand/i.test(String(options || '')) ? '|raw' : '|expanded'));
              const v = WS.registry.getValue(full, String(name == null ? '' : name), { user: true });
              if (!v) return fallback == null ? null : fallback;
              if (v.type === 'REG_EXPAND_SZ' && !/DoNotExpand/i.test(String(options || '')))
                return WS.fs.expandEnv(v.data, ctx.session.environment());
              return v.data;
            },
            GetValueNames: () => WS.registry.listValues(full, { user: true }).map(v => v.name),
            GetSubKeyNames: () => WS.registry.listSubKeys(full, { user: true })
          } }));
          continue;
        }
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          const st = WS.fs.stat(path);
          if (!st) { fsError(ctx, { code: 'NotFound' }, path); continue; }
          if (WS.sam && WS.sam.note && /system32\\config\\(sam|security|system)$/i.test(path))
            WS.sam.note('hive-file-metadata', path, true);
          if (!p.Stream) { ctx.out(itemObj(st)); continue; }
          let streams;
          try { streams = WS.fs.listStreams(path); } catch (e) { fsError(ctx, e, path); continue; }
          for (const want of p.Stream) {
            const hits = streams.filter(s => wild(want, s.name) || wild(want, s.name.replace(/:\$DATA$/, '')));
            if (!hits.length) { fsError(ctx, { code: 'StreamNotFound', message: `Could not find stream '${want}' of file '${path}'.` }, path, { id: 'StreamNotFound' }); continue; }
            for (const s of hits) ctx.out(psobj('Microsoft.PowerShell.Commands.FileStream', {
              PSPath: 'Microsoft.PowerShell.Core\\FileSystem::' + path, Stream: s.name, Length: s.length, FileName: path
            }, { str: s.name }));
          }
        }
      }
    } });
  view('Microsoft.PowerShell.Commands.FileStream', { table: { columns: [{ label: 'PSPath', width: 60, value: 'PSPath' }, { label: 'Stream', width: 20, value: 'Stream' }, { label: 'Length', align: 'right', value: 'Length' }] } });
  cmdlet({ name: 'Test-Path', module: MGMT, synopsis: 'Determines whether all elements of a path exist.',
    params: { ...PATH_PARAMS, PathType: { type: 'enum', values: ['Any', 'Container', 'Leaf'], enumType: 'Microsoft.PowerShell.Commands.TestPathType' }, IsValid: { type: 'switch' } },
    process(ctx, p) {
      for (const { raw, literal } of pathArgs(p)) {
        recordQuery(ctx, 'test-path', raw);
        if (/^wsman:/i.test(raw)) { const prov = (PS.providers || {}).wsman; const items = prov && prov.item ? prov.item(ctx, raw) : null; if (!items) ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand' }); else items.forEach(i => ctx.out(i)); continue; }
        if (/^env:/i.test(raw)) { ctx.out(ctx.session.getVar('env:' + raw.slice(4).replace(/^\\/, '')) != null); continue; }
        const registryPath = /^(HKLM|HKCU|HKU|HKCR|HKCC):\\?(.*)$/i.exec(String(raw));
        if (registryPath && WS.registry && !p.IsValid) {
          const tail = (registryPath[2] || '').replace(/^\\+|\\+$/g, '');
          const full = registryPath[1].toUpperCase() + (tail ? '\\' + tail : '');
          const exists = WS.registry.keyExists(full, { user: true });
          ctx.out(exists && (!p.PathType || p.PathType === 'Any' || p.PathType === 'Container'));
          continue;
        }
        if (p.IsValid) { ctx.out(!/[<>"|?*]/.test(raw.replace(/^[A-Za-z]:/, ''))); continue; }
        const paths = expandPaths(ctx, raw, literal);
        const sts = paths.map(x => WS.fs.stat(x)).filter(Boolean);
        ctx.out(sts.length > 0 && sts.every(st => !p.PathType || p.PathType === 'Any' || (p.PathType === 'Container' ? st.type === 'dir' : st.type === 'file')));
      }
    } });
  cmdlet({ name: 'New-Item', module: MGMT, shouldProcess: true, synopsis: 'Creates a new item.',
    params: { Path: { type: 'string[]', pos: 0, pipe: 'name' }, LiteralPath: { type: 'string[]' }, Name: { pipe: 'name' }, ItemType: { alias: ['Type'] }, Value: { type: 'object', pipe: 'value', pos: 1 }, Target: {}, Force: { type: 'switch' } },
    async process(ctx, p) {
      const bases = p.Path || p.LiteralPath || ['.'];
      for (const b of bases) {
        const registryPath = /^(HKLM|HKCU|HKU|HKCR|HKCC):\\?(.*)$/i.exec(String(b));
        if (registryPath && WS.registry) {
          const full = registryPath[1].toUpperCase() + ((registryPath[2] || '').replace(/^\\+|\\+$/g, '') ? '\\' + (registryPath[2] || '').replace(/^\\+|\\+$/g, '') : '');
          const target = p.Name ? full + '\\' + p.Name : full;
          if (WS.registry.keyExists(target, { user: true }) && !p.Force) { ctx.error({ message: 'An item with the specified name already exists.', category: 'ResourceExists', target, exception: 'IOException', id: 'RegistryKeyExists,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
          if (await ctx.confirm('Create Registry Key', target)) { try { WS.registry.createKey(target, { user: true }); } catch (e) { ctx.error({ message: e.message, category: 'PermissionDenied', target, exception: 'UnauthorizedAccessException', id: 'RegistryAccessDenied,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; } ctx.out(psobj('Microsoft.Win32.RegistryKey', { Name: target, PSChildName: target.split('\\\\').pop(), PSProvider: 'Microsoft.PowerShell.Core\\\\Registry' }, { str: target })); }
          continue;
        }
        const path = p.Name ? resolve(ctx, b).replace(/\\$/, '') + '\\' + p.Name : resolve(ctx, b);
        const type = String(p.ItemType || 'File').toLowerCase();
        if (!['file', 'directory', 'folder', 'dir', 'd', 'f', 'hardlink', 'junction', 'symboliclink'].includes(type)) ctx.throw({ message: `The type is not a known type for the file system. Only "file","directory","Junction","HardLink" or "SymbolicLink" can be specified.`, category: 'InvalidArgument', target: '', exception: 'ArgumentException', id: 'Argument,Microsoft.PowerShell.Commands.NewItemCommand' });
        if (type === 'symboliclink') { ctx.error({ message: 'Symbolic links are not supported in the lab simulator. Use a Junction for a directory link or a HardLink for a file.', category: 'NotImplemented', target: path, exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
        if ((type === 'hardlink' || type === 'junction') && p.Target == null) ctx.throw({ message: 'Cannot process command because of one or more missing mandatory parameters: Target.', category: 'InvalidArgument', exception: 'ParameterBindingException', id: 'MissingMandatoryParameter,Microsoft.PowerShell.Commands.NewItemCommand' });
        if (!(await ctx.confirm(type.startsWith('d') || type === 'folder' || type === 'junction' ? 'Create Directory' : 'Create File', `Destination: ${path}`))) continue;
        try {
          if (type === 'hardlink' || type === 'junction') {
            if (WS.fs.exists(path)) { ctx.error({ message: `An item with the specified name ${path} already exists.`, category: 'ResourceExists', target: path, targetType: 'String', exception: 'IOException', id: 'DirectoryExist,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
            const target = resolve(ctx, p.Target);
            if (type === 'hardlink') WS.fs.createHardLink(path, target); else WS.fs.createJunction(path, target);
          } else if (type.startsWith('d') || type === 'folder') {
            if (WS.fs.exists(path) && !p.Force) { ctx.error({ message: `An item with the specified name ${path} already exists.`, category: 'ResourceExists', target: path, targetType: 'String', exception: 'IOException', id: 'DirectoryExist,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
            WS.fs.mkdir(path, null, { existOk: !!p.Force });
          } else {
            if (WS.fs.exists(path) && !p.Force) { ctx.error({ message: `The file '${path}' already exists.`, category: 'WriteError', target: path, targetType: 'String', exception: 'IOException', id: 'NewItemIOError,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
            if (p.Force) WS.fs.ensureDir(path.replace(/\\[^\\]+$/, ''));
            WS.fs.writeFile(path, p.Value == null ? '' : toStr(p.Value));
          }
          ctx.out(itemObj(WS.fs.stat(path)));
        } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path, { id: 'NewItemIOError' }); else throw e; }
      }
    } });
  cmdlet({ name: 'Remove-Item', module: MGMT, shouldProcess: true, synopsis: 'Deletes the specified items.',
    params: { ...PATH_PARAMS, Recurse: { type: 'switch' }, Force: { type: 'switch' }, Include: { type: 'string[]' }, Exclude: { type: 'string[]' }, Stream: { type: 'string[]' } },
    async process(ctx, p) {
      for (const { raw, literal } of pathArgs(p)) {
        if (/^wsman:/i.test(raw)) { const prov = (PS.providers || {}).wsman; const items = prov && prov.item ? prov.item(ctx, raw) : null; if (!items) ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand' }); else items.forEach(i => ctx.out(i)); continue; }
        if (/^env:/i.test(raw)) {
          const name = raw.slice(4).replace(/^\\/, '');
          if (ctx.session.getVar('env:' + name) == null && !p.Force) {
            ctx.error({ message: `Cannot find path '${raw}' because it does not exist.`, category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.RemoveItemCommand' });
          } else ctx.session.setEnv(name, null);
          continue;
        }
        const registryPath = /^(HKLM|HKCU|HKU|HKCR|HKCC):\\?(.*)$/i.exec(String(raw));
        if (registryPath && WS.registry) {
          const tail = (registryPath[2] || '').replace(/^\\+|\\+$/g, '');
          const full = registryPath[1].toUpperCase() + (tail ? '\\' + tail : '');
          if (!WS.registry.keyExists(full, { user: true })) { ctx.error({ message: "Cannot find path '" + raw + "' because it does not exist.", category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.RemoveItemCommand' }); continue; }
          if (await ctx.confirm('Remove Registry Key', raw)) {
            try { WS.registry.deleteKey(full, !!p.Recurse, { user: true }); }
            catch (e) { ctx.error({ message: e.message, category: 'InvalidOperation', target: raw, exception: 'InvalidOperationException', id: 'RegistryKeyHasSubkeys,Microsoft.PowerShell.Commands.RemoveItemCommand' }); }
          }
          continue;
        }
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          const st = WS.fs.stat(path);
          if (!st) { fsError(ctx, { code: 'NotFound' }, path); continue; }
          if (p.Stream) { // deleting a named stream leaves the file and its default stream in place
            for (const stream of p.Stream) {
              if (!(await ctx.confirm('Remove Stream', `${path}:${stream}`))) continue;
              try { WS.fs.removeStream(path, stream); } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path); else throw e; }
            }
            continue;
          }
          let recurse = p.Recurse;
          if (st.type === 'dir' && !st.linkType && !recurse && WS.fs.list(path, null, { hidden: true }).length) {
            if (!(await ctx.confirm('', '', { caption: 'Confirm', query: `The item at ${path} has children and the Recurse parameter was not specified. If you continue, all children will be removed with the item. Are you sure you want to continue?`, impact: 'High' }))) continue;
            recurse = true;
          } else if (!(await ctx.confirm(st.type === 'dir' ? 'Remove Directory' : 'Remove File', path))) continue;
          if ((st.hidden || st.system || st.readOnly) && !p.Force && !hasWild(raw)) { ctx.error({ message: `You do not have sufficient access rights to perform this operation or the item is hidden, system, or read only.`, category: 'PermissionDenied', target: path, exception: 'IOException', id: 'RemoveFileSystemItemUnAuthorizedAccess,Microsoft.PowerShell.Commands.RemoveItemCommand' }); continue; }
          try { WS.fs.remove(path, null, { recursive: recurse }); } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path); else throw e; }
        }
      }
    } });
  const copyMove = move => ({
    module: MGMT, shouldProcess: true,
    params: { ...PATH_PARAMS, Destination: { pos: 1 }, Recurse: { type: 'switch' }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const dest = resolve(ctx, p.Destination || '.');
      for (const { raw, literal } of pathArgs(p)) {
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          if (!(await ctx.confirm(move ? 'Move Item' : 'Copy File', `Item: ${path} Destination: ${dest}`))) continue;
          try {
            if (move) WS.fs.move(path, dest, null, { force: p.Force }); else WS.fs.copy(path, dest, null, { recursive: p.Recurse, force: p.Force });
            if (p.PassThru) { const t = WS.fs.isDir(dest) && !WS.fs.isDir(path) ? dest + '\\' + path.replace(/^.*\\/, '') : dest; const st = WS.fs.stat(t); if (st) ctx.out(itemObj(st)); }
          } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, e.code === 'NotFound' ? path : dest, { id: e.code === 'Exists' ? (move ? 'MoveDirectoryItemIOError' : 'CopyDirectoryInfoItemIOError') : undefined }); else throw e; }
        }
      }
    }
  });
  cmdlet({ name: 'Copy-Item', synopsis: 'Copies an item from one location to another.', ...copyMove(false) });
  cmdlet({ name: 'Move-Item', synopsis: 'Moves an item from one location to another.', ...copyMove(true) });
  cmdlet({ name: 'Rename-Item', module: MGMT, shouldProcess: true, synopsis: 'Renames an item in a PowerShell provider namespace.',
    params: { Path: { pos: 0, pipe: 'both', mandatory: true, set: 'Path', alias: ['FullName'] }, LiteralPath: { set: 'LiteralPath' }, NewName: { pos: 1, mandatory: true }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const path = resolve(ctx, p.Path != null ? p.Path : p.LiteralPath);
      if (/[\\/]/.test(p.NewName)) ctx.throw({ message: 'Cannot rename the specified target, because it represents a path or device name.', category: 'InvalidArgument', target: p.NewName, exception: 'PSArgumentException', id: 'Argument,Microsoft.PowerShell.Commands.RenameItemCommand' });
      if (!(await ctx.confirm('Rename Item', `Item: ${path} Destination: ${path.replace(/[^\\]+$/, '')}${p.NewName}`))) return;
      try { WS.fs.rename(path, p.NewName); if (p.PassThru) ctx.out(itemObj(WS.fs.stat(path.replace(/[^\\]+$/, '') + p.NewName))); }
      catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path, { id: e.code === 'Exists' ? 'RenameItemIOError' : undefined }); else throw e; }
    } });
  cmdlet({ name: 'Get-Acl', module: MGMT, synopsis: 'Gets the security descriptor for a resource, such as a file or registry key.',
    params: { Path: { type: 'string[]', pos: 0, pipe: 'both', alias: ['FullName', 'PSPath'], set: 'Path' }, LiteralPath: { type: 'string[]', set: 'LiteralPath' }, Audit: { type: 'switch' } },
    process(ctx, p) {
      const paths = p.LiteralPath && p.LiteralPath.length ? p.LiteralPath
        : p.Path && p.Path.length ? p.Path : ['.'];
      for (const raw of paths) {
        const regMatch = /^(HKLM|HKCU|HKU|HKCR|HKCC):\\?(.*)$/i.exec(String(raw));
        if (regMatch && WS.registry) {
          const tail = (regMatch[2] || '').replace(/^\\+|\\+$/g, '');
          const full = regMatch[1].toUpperCase() + (tail ? '\\' + tail : '');
          if (!WS.registry.keyExists(full, { user: true })) { ctx.error({ message: "Cannot find path '" + raw + "' because it does not exist.", category: 'ObjectNotFound', target: raw, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetAclCommand' }); continue; }
          let sec;
          try { sec = WS.registry.getSecurity(full, { user: true }); }
          catch (e) { ctx.error({ message: e.message, category: 'PermissionDenied', target: raw, exception: 'UnauthorizedAccessException', id: 'RegistryAccessDenied,Microsoft.PowerShell.Commands.GetAclCommand' }); continue; }
          if (WS.fs.recordDacl) WS.fs.recordDacl('get-acl-registry', full, true);
          if (WS.fs.recordSd) WS.fs.recordSd('get-acl-registry', full, true);
          recordQuery(ctx, 'get-acl', full);
          const access = sec.aces.map(ace => psobj('System.Security.AccessControl.RegistryAccessRule', {
            RegistryRights: ace.rights.join(', '),
            AccessControlType: ace.type === 'deny' ? 'Deny' : 'Allow',
            IdentityReference: WS.fs.sidName(ace.sid),
            IsInherited: !!ace.inherited,
            InheritanceFlags: 'ContainerInherit', PropagationFlags: 'None'
          }, { str: WS.fs.sidName(ace.sid) }));
          ctx.out(psobj('System.Security.AccessControl.RegistrySecurity', {
            Path: 'Microsoft.PowerShell.Core\\Registry::' + full,
            Owner: WS.fs.sidName(sec.owner), Group: 'BUILTIN\\Administrators',
            Access: access, AreAccessRulesProtected: !!sec.protected,
            Sddl: sec.sddl || ('O:' + sec.owner + 'G:S-1-5-32-544D:' + (sec.protected ? 'P' : '')
              + sec.aces.map(a => `(${a.type === 'deny' ? 'D' : 'A'};;0x${(a.rights || []).reduce((m, r) => m | ({ QueryValues: 1, SetValue: 2, CreateSubKey: 4, EnumerateSubKeys: 8, Notify: 0x10, CreateLink: 0x20, Delete: 0x10000, ReadControl: 0x20000, WriteDac: 0x40000, WriteOwner: 0x80000, FullControl: 0xf003f, ReadKey: 0x20019, WriteKey: 0x20006 })[r] || 0, 0).toString(16)};;;${a.sid})`).join(''))
          }, { str: full }));
          continue;
        }
        const path = resolve(ctx, raw);
        let security;
        try { security = WS.fs.getSecurity(path, null, { audit: !!p.Audit }); }
        catch (e) { if (e instanceof WS.fs.Error) { fsError(ctx, e, path); continue; } throw e; }
        recordQuery(ctx, 'get-acl', path);
        const rightsMask = rights => ({ F: 0x1f01ff, M: 0x1301bf, RX: 0x1200a9, R: 0x120089, W: 0x100116 }[rights]
          || rights.split(',').reduce((mask, code) => mask | ({ RD: 1, WD: 2, AD: 4, REA: 8, WEA: 0x10,
            X: 0x20, DC: 0x40, RA: 0x80, WA: 0x100, DE: 0x10000, RC: 0x20000, WDAC: 0x40000,
            WO: 0x80000 })[code] || 0, 0));
        const rightsName = rights => ({ F: 'FullControl', M: 'Modify, Synchronize', RX: 'ReadAndExecute, Synchronize', R: 'Read, Synchronize', W: 'Write, Synchronize' }[rights]
            || rights.split(',').map(code => ({ RD: 'ReadData', WD: 'WriteData', AD: 'AppendData',
              REA: 'ReadExtendedAttributes', WEA: 'WriteExtendedAttributes', X: 'ExecuteFile',
              DC: 'DeleteSubdirectoriesAndFiles', RA: 'ReadAttributes', WA: 'WriteAttributes',
              DE: 'Delete', RC: 'ReadPermissions', WDAC: 'ChangePermissions', WO: 'TakeOwnership' })[code] || code).join(', '));
        const access = security.aces.map(ace => psobj('System.Security.AccessControl.FileSystemAccessRule', {
          FileSystemRights: psobj('System.Security.AccessControl.FileSystemRights', {},
            { str: rightsName(ace.rights), hidden: { numericValue: rightsMask(ace.rights) } }),
          AccessControlType: ace.type === 'deny' ? 'Deny' : 'Allow',
          IdentityReference: WS.fs.sidName(ace.sid),
          IsInherited: !!ace.inherited,
          InheritanceFlags: [ace.ci ? 'ContainerInherit' : null, ace.oi ? 'ObjectInherit' : null].filter(Boolean).join(', ') || 'None',
          PropagationFlags: [ace.io ? 'InheritOnly' : null, ace.np ? 'NoPropagateInherit' : null].filter(Boolean).join(', ') || 'None'
        }, { str: WS.fs.sidName(ace.sid) }));
        const auditRules = p.Audit ? (security.sacl || []).map(ace =>
          psobj('System.Security.AccessControl.FileSystemAuditRule', {
            FileSystemRights: psobj('System.Security.AccessControl.FileSystemRights', {},
              { str: rightsName(ace.rights), hidden: { numericValue: rightsMask(ace.rights) } }),
            AuditFlags: ace.type === 'both' ? 'Success, Failure' : ace.type === 'failure' ? 'Failure' : 'Success',
            IdentityReference: WS.fs.sidName(ace.sid),
            IsInherited: !!ace.inherited,
            InheritanceFlags: 'None', PropagationFlags: 'None'
          }, { str: WS.fs.sidName(ace.sid) })) : [];
        const sidObj = sid => psobj('System.Security.Principal.SecurityIdentifier',
          { Value: sid }, { str: sid });
        ctx.out(psobj('System.Security.AccessControl.DirectorySecurity', {
          Path: 'Microsoft.PowerShell.Core\\FileSystem::' + security.path,
          Owner: WS.fs.sidName(security.owner),
          Group: WS.fs.sidName(security.group || 'S-1-5-32-544'),
          Access: access,
          Audit: auditRules,
          AccessToString: security.aces.map(ace =>
            `${WS.fs.sidName(ace.sid)} ${ace.type === 'deny' ? 'Deny' : 'Allow'}  ${rightsName(ace.rights)}`).join('\r\n'),
          AreAccessRulesProtected: !!security.protected,
          AreAuditRulesProtected: !!security.saclProtected,
          AreAccessRulesCanonical: WS.fs.isCanonical ? WS.fs.isCanonical(security.aces) : true,
          Sddl: WS.fs.sddl(path)
        }, { str: security.path, methods: {
          GetSecurityDescriptorSddlForm: () => WS.fs.sddl(path),
          GetOwner: () => sidObj(security.owner),
          GetGroup: () => sidObj(security.group || 'S-1-5-32-544')
        } }));
      }
    } });
  cmdlet({ name: 'Get-Content', module: MGMT, synopsis: 'Gets the content of the item at the specified location.',
    params: { Path: { type: 'string[]', pos: 0, pipe: 'both', mandatory: true, set: 'Path', alias: ['FullName', 'PSPath'] }, LiteralPath: { type: 'string[]', set: 'LiteralPath' }, TotalCount: { type: 'long', alias: ['First', 'Head'] }, Tail: { type: 'int', alias: ['Last'] }, Raw: { type: 'switch' }, Encoding: {}, Stream: {} },
    async process(ctx, p) {
      for (const { raw, literal } of pathArgs(p)) {
        const unc = remoteUncOf(raw);
        if (unc) {
          const identity = (ctx.session && ctx.session.identity) || WS.session;
          const result = await WS.smbClient.readFile(unc.server, unc.share, unc.rest.join('\\'), { identity });
          if (!result.ok) { fsError(ctx, { code: result.code === 5 ? 'AccessDenied' : 'NotFound', message: result.error }, raw); continue; }
          const text = result.content || '';
          if (p.Raw) { ctx.out(text); continue; }
          let lines = text.split(/\r?\n/);
          if (lines.length && lines[lines.length - 1] === '') lines.pop();
          if (p.TotalCount != null) lines = lines.slice(0, p.TotalCount);
          if (p.Tail != null) lines = lines.slice(-p.Tail);
          ctx.outMany(lines);
          continue;
        }
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          // Lab 22 loopback SMB: a UNC read uses the server-side
          // identity of the established connection (or the outbound
          // credential), not the caller's local token.
          let smbIdentity = null;
          if (/^\\\\/.test(path) && WS.sec && WS.sec.accessSmbFromIdentity
            && WS.context && WS.context.labId === 'windows-logon-types') {
            const r = await WS.sec.accessSmbFromIdentity(
              ctx.session.identity || WS.session, path);
            if (!r.ok) { fsError(ctx, { code: 'AccessDenied' }, path); continue; }
            smbIdentity = r.identity || null;
          }
          const read = fn => smbIdentity ? WS.fs.withIdentity(smbIdentity, fn) : fn();
          // Pass the path as typed plus the session cwd so the fs layer
          // records how it was addressed (relative vs absolute); the
          // resolved detail path is unchanged.
          const asTyped = path === resolve(ctx, raw) ? raw : path;
          const cwd = ctx.session && ctx.session.cwd;
          if (/^byte$/i.test(String(p.Encoding || ''))) {
            try { ctx.outMany([...await read(() => WS.fs.readBytes(asTyped, cwd, { stream: p.Stream }))]); } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path); else throw e; }
            continue;
          }
          let text;
          try { text = await read(() => WS.fs.readFile(asTyped, cwd, { stream: p.Stream })); } catch (e) { if (e instanceof WS.fs.Error) { fsError(ctx, e, path); continue; } throw e; }
          if (p.Raw) { ctx.out(text); continue; }
          let lines = text.split(/\r?\n/);
          if (lines.length && lines[lines.length - 1] === '') lines.pop();
          if (p.TotalCount != null) lines = lines.slice(0, p.TotalCount);
          if (p.Tail != null) lines = lines.slice(-p.Tail);
          ctx.outMany(lines);
        }
      }
    } });
  const setContent = append => ({
    module: MGMT, shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true, set: 'Path', alias: ['PSPath'] }, LiteralPath: { type: 'string[]', set: 'LiteralPath' }, Value: { type: 'object[]', pos: 1, pipe: 'value' }, Force: { type: 'switch' }, NoNewline: { type: 'switch' }, Encoding: {}, PassThru: { type: 'switch' }, Stream: {} },
    begin(ctx) { ctx.state.vals = []; },
    process(ctx, p) { if (p.Value) ctx.state.vals.push(...p.Value); ctx.state.p = p; },
    async end(ctx, p) {
      const vals = ctx.state.vals;
      const text = vals.map(toStr).join(p.NoNewline ? '' : '\r\n') + (p.NoNewline || !vals.length ? '' : '\r\n');
      for (const { raw, literal } of pathArgs(p)) {
       const unc = remoteUncOf(raw);
       if (unc) {
         if (!(await ctx.confirm(append ? 'Add Content' : 'Set Content', `Path: ${raw}`))) continue;
         const identity = (ctx.session && ctx.session.identity) || WS.session;
         let content = text;
         if (append) {
           const existing = await WS.smbClient.readFile(unc.server, unc.share, unc.rest.join('\\'), { identity });
           if (existing.ok) content = (existing.content || '') + text;
         }
         const result = await WS.smbClient.writeFile(unc.server, unc.share, unc.rest.join('\\'), content, { identity });
         if (!result.ok) fsError(ctx, { code: result.code === 5 ? 'AccessDenied' : 'NotFound', message: result.error }, raw);
         else if (p.PassThru) ctx.outMany(vals);
         continue;
       }
       for (const path of expandPaths(ctx, raw, literal)) {
        if (!(await ctx.confirm(append ? 'Add Content' : 'Set Content', `Path: ${path}`))) continue;
        try {
          if (p.Force) WS.fs.ensureDir(path.replace(/\\[^\\]+$/, ''));
          if (append && WS.fs.exists(path)) {
            let cur = '';
            try { cur = WS.fs.readFile(path, null, { stream: p.Stream }); } catch (e) { if (!p.Stream || e.code !== 'StreamNotFound') throw e; }
            WS.fs.writeFile(path, (cur && !/\n$/.test(cur) ? '\r\n' : '') + text, null, { append: true, stream: p.Stream });
          } else WS.fs.writeFile(path, text, null, { stream: p.Stream });
          if (p.PassThru) ctx.outMany(vals);
        } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path, { id: e.code === 'PathNotFound' ? 'GetContentWriterDirectoryNotFoundError' : undefined }); else throw e; }
       }
      }
    }
  });
  cmdlet({ name: 'Set-Content', synopsis: 'Writes new content or replaces existing content in a file.', ...setContent(false) });
  cmdlet({ name: 'Add-Content', synopsis: 'Adds content to the specified items, such as adding words to a file.', ...setContent(true) });
  cmdlet({ name: 'Clear-Content', module: MGMT, params: { ...PATH_PARAMS, Stream: {} }, process(ctx, p) { for (const { raw, literal } of pathArgs(p)) for (const path of expandPaths(ctx, raw, literal)) { try { WS.fs.readFile(path, null, { stream: p.Stream }); WS.fs.writeFile(path, '', null, { stream: p.Stream }); } catch (e) { fsError(ctx, e, path); } } } });
  cmdlet({ name: 'Out-File', module: UTIL, shouldProcess: true, synopsis: 'Sends output to a file.', acceptsInput: true,
    params: { FilePath: { pos: 0, mandatory: true, alias: ['Path'] }, Encoding: { pos: 1 }, Append: { type: 'switch' }, Force: { type: 'switch' }, NoClobber: { type: 'switch' }, Width: { type: 'int' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); else if (p.InputObject !== undefined) ctx.state.items.push(p.InputObject); },
    end(ctx, p) {
      const path = resolve(ctx, p.FilePath);
      if (p.NoClobber && WS.fs.exists(path)) ctx.throw({ message: `The file '${path}' already exists.`, category: 'ResourceExists', target: path, exception: 'IOException', id: 'NoClobber,Microsoft.PowerShell.Commands.OutFileCommand' });
      const lines = PS.formatOut(ctx.state.items, p.Width || 120);
      try { WS.fs.writeFile(path, lines.join('\r\n') + (lines.length ? '\r\n' : ''), null, { append: p.Append }); }
      catch (e) { fsError(ctx, e, path, { terminating: true, id: 'FileOpenFailure' }); }
    } });
  cmdlet({ name: 'Resolve-Path', module: MGMT, params: { Path: { type: 'string[]', pos: 0, mandatory: true } },
    process(ctx, p) { for (const raw of p.Path) { const ps = expandPaths(ctx, raw).filter(x => WS.fs.exists(x)); if (!ps.length) fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); ps.forEach(x => ctx.out(psobj('System.Management.Automation.PathInfo', { Path: WS.fs.full(x), ProviderPath: WS.fs.full(x) }, { str: WS.fs.full(x) }))); } } });
  cmdlet({ name: 'Get-PSDrive', module: MGMT, synopsis: 'Gets drives in the current session.',
    params: { Name: { type: 'string[]', pos: 0 }, PSProvider: { type: 'string[]' }, Scope: {} },
    process(ctx, p) {
      const drives = [];
      for (const l of WS.fs.drives()) {
        const v = WS.storage.volume(l);
        drives.push(psobj('System.Management.Automation.PSDriveInfo', { Name: l, 'Used (GB)': v ? +(v.used / WS.storage.GB).toFixed(2) : null, 'Free (GB)': v ? +(v.free / WS.storage.GB).toFixed(2) : null, Provider: 'FileSystem', Root: l + ':\\', CurrentLocation: ctx.session.cwd[0] === l ? ctx.session.cwd.slice(3) : '' }));
      }
      // mapped network drives show the share they point at (DisplayRoot)
      for (const d of WS.netuse ? WS.netuse.list({ all: true }) : []) {
        const r = WS.netuse.resolveUnc(d.remote), v = r.ok ? WS.storage.volume(r.path[0]) : null;
        drives.push(psobj('System.Management.Automation.PSDriveInfo', { Name: d.letter, 'Used (GB)': v ? +(v.used / WS.storage.GB).toFixed(2) : null, 'Free (GB)': v ? +(v.free / WS.storage.GB).toFixed(2) : null, Provider: 'FileSystem', Root: d.remote, DisplayRoot: d.remote, CurrentLocation: ctx.session.cwd[0] === d.letter ? ctx.session.cwd.slice(3) : '' }));
      }
      for (const [n, pr] of [['Alias', 'Alias'], ['Cert', 'Certificate'], ['Env', 'Environment'], ['Function', 'Function'], ['HKCU', 'Registry'], ['HKLM', 'Registry'], ['Variable', 'Variable'], ['WSMan', 'WSMan']]) drives.push(psobj('System.Management.Automation.PSDriveInfo', { Name: n, 'Used (GB)': null, 'Free (GB)': null, Provider: pr, Root: n === 'HKLM' ? 'HKEY_LOCAL_MACHINE' : n === 'HKCU' ? 'HKEY_CURRENT_USER' : n === 'Cert' ? '\\' : '', CurrentLocation: '' }));
      let out = drives;
      if (p.PSProvider) {
        const providers = [...new Set(drives.map(d => d.Provider))];
        for (const want of p.PSProvider) {
          const name = String(want).replace(/^.*\\/, '');
          if (!providers.some(pr => pr.toLowerCase() === name.toLowerCase())) ctx.error({ message: `Cannot find a provider with the name '${want}'.`, category: 'ObjectNotFound', target: want, exception: 'ProviderNotFoundException', id: 'ProviderNotFound,Microsoft.PowerShell.Commands.GetPSDriveCommand' });
        }
        out = out.filter(d => p.PSProvider.some(want => String(want).replace(/^.*\\/, '').toLowerCase() === d.Provider.toLowerCase()));
      }
      if (p.Name) {
        for (const want of p.Name) {
          const hits = out.filter(d => wild(want, d.Name));
          if (!hits.length) ctx.error({ message: `Cannot find drive. A drive with the name '${want}' does not exist.`, category: 'ObjectNotFound', target: want, exception: 'DriveNotFoundException', id: 'DriveNotFound,Microsoft.PowerShell.Commands.GetPSDriveCommand' });
          hits.forEach(d => ctx.out(d));
        }
        return;
      }
      out.forEach(d => ctx.out(d));
    } });
  /** New-PSDrive: a FileSystem drive on a UNC path (-Persist makes it a mapped network drive that net use and File Explorer see). */
  const driveErr = (ctx, message, id, category = 'InvalidArgument') => ctx.error({ message, category, target: null, exception: 'IOException', id: `${id},Microsoft.PowerShell.Commands.NewPSDriveCommand` });
  cmdlet({ name: 'New-PSDrive', module: MGMT, aliases: ['mount', 'ndr'], shouldProcess: true, synopsis: 'Creates temporary and persistent drives that are associated with a location in an item data store.',
    params: { Name: { pos: 0, mandatory: true }, PSProvider: { pos: 1, mandatory: true }, Root: { pos: 2, mandatory: true }, Description: {}, Scope: {}, Persist: { type: 'switch' }, Credential: {} },
    process(ctx, p) {
      if (!/^filesystem$/i.test(String(p.PSProvider).replace(/^.*\\/, ''))) return ctx.error({ message: `Cannot find a provider with the name '${p.PSProvider}'.`, category: 'ObjectNotFound', target: p.PSProvider, exception: 'ProviderNotFoundException', id: 'ProviderNotFound,Microsoft.PowerShell.Commands.NewPSDriveCommand' });
      const name = String(p.Name).replace(/:$/, '');
      const root = String(p.Root);
      if (!/^\\\\/.test(root)) {
        if (p.Persist) return driveErr(ctx, 'When you use the Persist parameter, the root must be a file system location on a remote computer.', 'DriveRootNotNetworkPath');
        return ctx.error({ message: 'Only drives on a network share (\\\\server\\share) can be created in the lab simulator.', category: 'NotImplemented', target: root, exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.NewPSDriveCommand' });
      }
      if (p.Persist && !/^[a-z]$/i.test(name)) return driveErr(ctx, 'The drive name for a persistent drive must be a single letter.', 'DriveNameNotSupportedForPersistence');
      if (!/^[a-z]$/i.test(name)) return ctx.error({ message: 'Drive names other than a single letter are not supported in the lab simulator.', category: 'NotImplemented', target: name, exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.NewPSDriveCommand' });
      if (WS.fs.hasDrive(name)) return ctx.error({ message: `A drive with the name '${name.toUpperCase()}' already exists.`, category: 'ResourceExists', target: name, exception: 'SessionStateException', id: 'DriveAlreadyExists,Microsoft.PowerShell.Commands.NewPSDriveCommand' });
      const r = WS.netuse.connect(name, root, { persistent: !!p.Persist, psOnly: !p.Persist });
      if (!r.ok) return driveErr(ctx, r.error, r.code === 'NetPath' ? 'CouldNotMapNetworkDrive' : 'CouldNotMapNetworkDrive', r.code === 'InUse' ? 'ResourceExists' : 'InvalidOperation');
      const res = WS.netuse.resolveUnc(r.drive.remote), v = res.ok ? WS.storage.volume(res.path[0]) : null;
      ctx.out(psobj('System.Management.Automation.PSDriveInfo', { Name: r.letter, 'Used (GB)': v ? +(v.used / WS.storage.GB).toFixed(2) : null, 'Free (GB)': v ? +(v.free / WS.storage.GB).toFixed(2) : null, Provider: 'FileSystem', Root: r.drive.remote, DisplayRoot: r.drive.remote, CurrentLocation: '' }));
    } });
  cmdlet({ name: 'Remove-PSDrive', module: MGMT, aliases: ['rdr'], shouldProcess: true, params: { Name: { type: 'string[]', pos: 0, mandatory: true, pipe: 'name' }, PSProvider: {}, Scope: {}, Force: { type: 'switch' } },
    process(ctx, p) {
      for (const raw of p.Name) {
        const n = String(raw).replace(/:$/, '');
        if (WS.netuse.get(n)) { WS.netuse.disconnect(n); continue; }
        if (WS.fs.drives().includes(n.toUpperCase()) || /^(alias|cert|env|function|hkcu|hklm|variable|wsman)$/i.test(n)) { ctx.error({ message: `Drive '${n}' cannot be removed because the provider 'Microsoft.PowerShell.Core\\${/^[a-z]$/i.test(n) ? 'FileSystem' : 'Registry'}' prevented it.`, category: 'InvalidOperation', target: n, exception: 'PSInvalidOperationException', id: 'DriveRemovalPreventedByProvider,Microsoft.PowerShell.Commands.RemovePSDriveCommand' }); continue; }
        ctx.error({ message: `Cannot find drive. A drive with the name '${n}' does not exist.`, category: 'ObjectNotFound', target: n, exception: 'DriveNotFoundException', id: 'DriveNotFound,Microsoft.PowerShell.Commands.RemovePSDriveCommand' });
      }
    } });
  view('System.Management.Automation.PSDriveInfo', { table: { columns: [{ label: 'Name', width: 8, value: 'Name' }, { label: 'Used (GB)', width: 9, align: 'right', value: o => (o['Used (GB)'] == null ? '' : o['Used (GB)'].toFixed(2)) }, { label: 'Free (GB)', width: 9, align: 'right', value: o => (o['Free (GB)'] == null ? '' : o['Free (GB)'].toFixed(2)) }, { label: 'Provider', width: 11, value: 'Provider' }, { label: 'Root', width: 26, value: 'Root' }, { label: 'CurrentLocation', align: 'right', value: 'CurrentLocation' }] } });

  /* ================================================================ Format-Hex / Get-FileHash
   * Both work on the real bytes of the default stream (WS.fs.readBytes). Hashes are computed synchronously
   * here so they behave the same in every host (no crypto.subtle secure-context dependency). */
  const hexOf = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  function sha256(bytes) {
    const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let [h0,h1,h2,h3,h4,h5,h6,h7] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const msg = [...bytes, 0x80];
    while (msg.length % 64 !== 56) msg.push(0);
    const bits = bytes.length * 8;
    for (let i = 7; i >= 0; i--) msg.push(Math.floor(bits / 2 ** (8 * i)) & 0xff);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const w = new Array(64);
    for (let off = 0; off < msg.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = (msg[off + 4*i] << 24) | (msg[off + 4*i+1] << 16) | (msg[off + 4*i+2] << 8) | msg[off + 4*i+3];
      for (let i = 16; i < 64; i++) { const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3), s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10); w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0; }
      let [a,b,c,d,e,f,g,h] = [h0,h1,h2,h3,h4,h5,h6,h7];
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25), ch = (e & f) ^ (~e & g), t1 = (h + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22), maj = (a & b) ^ (a & c) ^ (b & c), t2 = (S0 + maj) | 0;
        [h,g,f,e,d,c,b,a] = [g,f,e,(d + t1) | 0,c,b,a,(t1 + t2) | 0];
      }
      [h0,h1,h2,h3,h4,h5,h6,h7] = [(h0+a)|0,(h1+b)|0,(h2+c)|0,(h3+d)|0,(h4+e)|0,(h5+f)|0,(h6+g)|0,(h7+h)|0];
    }
    return hexOf([h0,h1,h2,h3,h4,h5,h6,h7].flatMap(x => [(x >>> 24) & 255, (x >>> 16) & 255, (x >>> 8) & 255, x & 255]));
  }
  function sha1(bytes) {
    let [h0,h1,h2,h3,h4] = [0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
    const msg = [...bytes, 0x80];
    while (msg.length % 64 !== 56) msg.push(0);
    const bits = bytes.length * 8;
    for (let i = 7; i >= 0; i--) msg.push(Math.floor(bits / 2 ** (8 * i)) & 0xff);
    const rotl = (x, n) => (x << n) | (x >>> (32 - n));
    const w = new Array(80);
    for (let off = 0; off < msg.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = (msg[off + 4*i] << 24) | (msg[off + 4*i+1] << 16) | (msg[off + 4*i+2] << 8) | msg[off + 4*i+3];
      for (let i = 16; i < 80; i++) w[i] = rotl(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
      let [a,b,c,d,e] = [h0,h1,h2,h3,h4];
      for (let i = 0; i < 80; i++) {
        const [f, k] = i < 20 ? [(b & c) | (~b & d), 0x5a827999] : i < 40 ? [b ^ c ^ d, 0x6ed9eba1] : i < 60 ? [(b & c) | (b & d) | (c & d), 0x8f1bbcdc] : [b ^ c ^ d, 0xca62c1d6];
        const t = (rotl(a,5) + f + e + k + w[i]) | 0;
        [e,d,c,b,a] = [d,c,rotl(b,30),a,t];
      }
      [h0,h1,h2,h3,h4] = [(h0+a)|0,(h1+b)|0,(h2+c)|0,(h3+d)|0,(h4+e)|0];
    }
    return hexOf([h0,h1,h2,h3,h4].flatMap(x => [(x >>> 24) & 255, (x >>> 16) & 255, (x >>> 8) & 255, x & 255]));
  }
  function md5(bytes) {
    const S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
    const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32));
    let [a0,b0,c0,d0] = [0x67452301,0xefcdab89,0x98badcfe,0x10325476];
    const msg = [...bytes, 0x80];
    while (msg.length % 64 !== 56) msg.push(0);
    const bits = bytes.length * 8;
    for (let i = 0; i < 8; i++) msg.push(Math.floor(bits / 2 ** (8 * i)) & 0xff);
    const rotl = (x, n) => (x << n) | (x >>> (32 - n));
    for (let off = 0; off < msg.length; off += 64) {
      const M = Array.from({ length: 16 }, (_, i) => msg[off + 4*i] | (msg[off + 4*i+1] << 8) | (msg[off + 4*i+2] << 16) | (msg[off + 4*i+3] << 24));
      let [a,b,c,d] = [a0,b0,c0,d0];
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5*i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3*i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7*i) % 16; }
        f = (f + a + K[i] + M[g]) | 0;
        [a,d,c,b] = [d,c,b,(b + rotl(f, S[i])) | 0];
      }
      [a0,b0,c0,d0] = [(a0+a)|0,(b0+b)|0,(c0+c)|0,(d0+d)|0];
    }
    return hexOf([a0,b0,c0,d0].flatMap(x => [x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255]));
  }
  function sha512(bytes, truncate) {
    const K = [0x428a2f98d728ae22n,0x7137449123ef65cdn,0xb5c0fbcfec4d3b2fn,0xe9b5dba58189dbbcn,0x3956c25bf348b538n,0x59f111f1b605d019n,0x923f82a4af194f9bn,0xab1c5ed5da6d8118n,0xd807aa98a3030242n,0x12835b0145706fben,0x243185be4ee4b28cn,0x550c7dc3d5ffb4e2n,0x72be5d74f27b896fn,0x80deb1fe3b1696b1n,0x9bdc06a725c71235n,0xc19bf174cf692694n,0xe49b69c19ef14ad2n,0xefbe4786384f25e3n,0x0fc19dc68b8cd5b5n,0x240ca1cc77ac9c65n,0x2de92c6f592b0275n,0x4a7484aa6ea6e483n,0x5cb0a9dcbd41fbd4n,0x76f988da831153b5n,0x983e5152ee66dfabn,0xa831c66d2db43210n,0xb00327c898fb213fn,0xbf597fc7beef0ee4n,0xc6e00bf33da88fc2n,0xd5a79147930aa725n,0x06ca6351e003826fn,0x142929670a0e6e70n,0x27b70a8546d22ffcn,0x2e1b21385c26c926n,0x4d2c6dfc5ac42aedn,0x53380d139d95b3dfn,0x650a73548baf63den,0x766a0abb3c77b2a8n,0x81c2c92e47edaee6n,0x92722c851482353bn,0xa2bfe8a14cf10364n,0xa81a664bbc423001n,0xc24b8b70d0f89791n,0xc76c51a30654be30n,0xd192e819d6ef5218n,0xd69906245565a910n,0xf40e35855771202an,0x106aa07032bbd1b8n,0x19a4c116b8d2d0c8n,0x1e376c085141ab53n,0x2748774cdf8eeb99n,0x34b0bcb5e19b48a8n,0x391c0cb3c5c95a63n,0x4ed8aa4ae3418acbn,0x5b9cca4f7763e373n,0x682e6ff3d6b2b8a3n,0x748f82ee5defb2fcn,0x78a5636f43172f60n,0x84c87814a1f0ab72n,0x8cc702081a6439ecn,0x90befffa23631e28n,0xa4506cebde82bde9n,0xbef9a3f7b2c67915n,0xc67178f2e372532bn,0xca273eceea26619cn,0xd186b8c721c0c207n,0xeada7dd6cde0eb1en,0xf57d4f7fee6ed178n,0x06f067aa72176fban,0x0a637dc5a2c898a6n,0x113f9804bef90daen,0x1b710b35131c471bn,0x28db77f523047d84n,0x32caab7b40c72493n,0x3c9ebe0a15c9bebcn,0x431d67c49c100d4cn,0x4cc5d4becb3e42b6n,0x597f299cfc657e2an,0x5fcb6fab3ad6faecn,0x6c44198c4a475817n];
    let H = truncate
      ? [0xcbbb9d5dc1059ed8n,0x629a292a367cd507n,0x9159015a3070dd17n,0x152fecd8f70e5939n,0x67332667ffc00b31n,0x8eb44a8768581511n,0xdb0c2e0d64f98fa7n,0x47b5481dbefa4fa4n]
      : [0x6a09e667f3bcc908n,0xbb67ae8584caa73bn,0x3c6ef372fe94f82bn,0xa54ff53a5f1d36f1n,0x510e527fade682d1n,0x9b05688c2b3e6c1fn,0x1f83d9abfb41bd6bn,0x5be0cd19137e2179n];
    const M = (1n << 64n) - 1n;
    const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M;
    const msg = [...bytes, 0x80];
    while (msg.length % 128 !== 112) msg.push(0);
    const bits = BigInt(bytes.length) * 8n;
    for (let i = 15; i >= 0; i--) msg.push(Number((bits >> BigInt(8 * i)) & 0xffn));
    const w = new Array(80);
    for (let off = 0; off < msg.length; off += 128) {
      for (let i = 0; i < 16; i++) { let v = 0n; for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(msg[off + 8*i + j]); w[i] = v; }
      for (let i = 16; i < 80; i++) { const s0 = rotr(w[i-15],1) ^ rotr(w[i-15],8) ^ (w[i-15] >> 7n), s1 = rotr(w[i-2],19) ^ rotr(w[i-2],61) ^ (w[i-2] >> 6n); w[i] = (w[i-16] + s0 + w[i-7] + s1) & M; }
      let [a,b,c,d,e,f,g,h] = H;
      for (let i = 0; i < 80; i++) {
        const S1 = rotr(e,14) ^ rotr(e,18) ^ rotr(e,41), ch = (e & f) ^ (~e & g), t1 = (h + S1 + ch + K[i] + w[i]) & M;
        const S0 = rotr(a,28) ^ rotr(a,34) ^ rotr(a,39), maj = (a & b) ^ (a & c) ^ (b & c), t2 = (S0 + maj) & M;
        [h,g,f,e,d,c,b,a] = [g,f,e,(d + t1) & M,c,b,a,(t1 + t2) & M];
      }
      H = H.map((x, i) => (x + [a,b,c,d,e,f,g,h][i]) & M);
    }
    return H.slice(0, truncate ? 6 : 8).map(x => x.toString(16).padStart(16, '0')).join('').toUpperCase();
  }
  const HASHES = { SHA256: sha256, SHA1: sha1, MD5: md5, SHA384: b => sha512(b, true), SHA512: b => sha512(b, false) };
  cmdlet({ name: 'Get-FileHash', module: UTIL, synopsis: 'Computes the hash value for a file by using a specified hash algorithm.',
    params: { ...PATH_PARAMS, Algorithm: { type: 'enum', values: ['SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5'] }, InputStream: { type: 'object', pipe: 'value' } },
    process(ctx, p) {
      const algorithm = String(p.Algorithm || 'SHA256').toUpperCase();
      for (const { raw, literal } of pathArgs(p)) {
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          let bytes;
          try { bytes = WS.fs.readBytes(path); } catch (e) { if (e instanceof WS.fs.Error) { fsError(ctx, e, path); continue; } throw e; }
          ctx.out(psobj('Microsoft.PowerShell.Commands.FileHashInfo', { Algorithm: algorithm, Hash: HASHES[algorithm](bytes), Path: path }, { str: path }));
        }
      }
    } });
  view('Microsoft.PowerShell.Commands.FileHashInfo', { table: { columns: [{ label: 'Algorithm', width: 9, value: 'Algorithm' }, { label: 'Hash', value: 'Hash' }, { label: 'Path', value: 'Path' }] } });
  const emitHex = (ctx, bytes, path) => {
    for (let off = 0; off < bytes.length || (off === 0 && !bytes.length); off += 16) {
      const slice = [...bytes.slice(off, off + 16)];
      ctx.out(psobj('Microsoft.PowerShell.Commands.FormatHex', {
        Offset: off, Bytes: slice, HexBytes: slice.map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(' '),
        Ascii: slice.map(b => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''), Path: path || ''
      }, { str: path || '' }));
      if (!bytes.length) break;
    }
  };
  cmdlet({ name: 'Format-Hex', module: UTIL, synopsis: 'Displays a file or other input as hexadecimal.',
    params: { Path: { type: 'string[]', pos: 0, set: 'Path', alias: ['FullName'] }, LiteralPath: { type: 'string[]', set: 'LiteralPath' }, Encoding: {}, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.bytes = []; },
    process(ctx, p, item) {
      if (item !== undefined) { ctx.state.bytes.push(...toArray(item).map(v => typeof v === 'number' ? v & 0xff : toStr(v).charCodeAt(0) & 0xff)); return; }
      if (p.InputObject !== undefined) { ctx.state.bytes.push(...toArray(p.InputObject).map(v => typeof v === 'number' ? v & 0xff : toStr(v).charCodeAt(0) & 0xff)); return; }
      if (!p.Path && !p.LiteralPath) ctx.throw({ message: 'Cannot process command because of one or more missing mandatory parameters: Path.', category: 'InvalidArgument', exception: 'ParameterBindingException', id: 'MissingMandatoryParameter,Microsoft.PowerShell.Commands.FormatHexCommand' });
      for (const { raw, literal } of pathArgs(p)) {
        const paths = expandPaths(ctx, raw, literal);
        if (!paths.length) { fsError(ctx, { code: 'NotFound' }, resolve(ctx, raw)); continue; }
        for (const path of paths) {
          try { emitHex(ctx, WS.fs.readBytes(path), path); } catch (e) { if (e instanceof WS.fs.Error) fsError(ctx, e, path); else throw e; }
        }
      }
    },
    end(ctx) { if (ctx.state.bytes.length) emitHex(ctx, Uint8Array.from(ctx.state.bytes), ''); } });
  view('Microsoft.PowerShell.Commands.FormatHex', { custom: items => {
    const lines = [];
    let path = null;
    for (const o of items) {
      if (o.Path !== path) {
        path = o.Path;
        if (path) lines.push('', `           Path: ${path}`, '');
        lines.push('           00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F', '');
      }
      lines.push(`${o.Offset.toString(16).toUpperCase().padStart(8, '0')}   ${o.HexBytes.padEnd(47)}   ${o.Ascii}`);
    }
    return [...lines, '', ''];
  } });

  /* ================================================================ objects in the pipeline */
  const OPS = ['EQ', 'NE', 'GT', 'GE', 'LT', 'LE', 'Like', 'NotLike', 'Match', 'NotMatch', 'Contains', 'NotContains', 'In', 'NotIn', 'CEQ', 'CNE', 'CLike', 'CMatch', 'Is', 'IsNot'];
  const opParams = Object.fromEntries(OPS.map(o => [o, { type: 'switch' }]));
  cmdlet({ name: 'Where-Object', module: CORE, acceptsInput: true, synopsis: 'Selects objects from a collection based on their property values.',
    params: { FilterScript: { type: 'object', pos: 0 }, Value: { type: 'object', pos: 1 }, InputObject: { type: 'object', pipe: 'value' }, ...opParams },
    async process(ctx, p, item) {
      if (item === undefined) item = p.InputObject;
      if (item === undefined) return;
      const f = p.FilterScript;
      if (f instanceof ScriptBlock) { if (toBool(unwrap(await ctx.invokeBlock(f, { under: item })))) ctx.out(item); return; }
      const prop = getProp(item, toStr(f));
      const op = OPS.find(o => p[o]);
      if (!op) { if (toBool(prop)) ctx.out(item); return; }
      const cs = op.startsWith('C') && op !== 'Contains';
      const map = { EQ: 'eq', NE: 'ne', GT: 'gt', GE: 'ge', LT: 'lt', LE: 'le', Like: 'like', NotLike: 'notlike', Match: 'match', NotMatch: 'notmatch', Contains: 'contains', NotContains: 'notcontains', In: 'in', NotIn: 'notin', CEQ: 'eq', CNE: 'ne', CLike: 'like', CMatch: 'match', Is: 'is', IsNot: 'isnot' };
      if (toBool(PS.binary(map[op], prop, p.Value, cs, ctx.session))) ctx.out(item);
    } });
  cmdlet({ name: 'ForEach-Object', module: CORE, acceptsInput: true, synopsis: 'Performs an operation against each item in a collection of input objects.',
    params: { Process: { type: 'object[]', pos: 0, alias: ['MemberName'] }, Begin: { type: 'scriptblock' }, End: { type: 'scriptblock' }, InputObject: { type: 'object', pipe: 'value' }, ArgumentList: { type: 'object[]', alias: ['Args'] } },
    async begin(ctx, p) { if (p.Begin) ctx.outMany(await ctx.invokeBlock(p.Begin)); },
    async process(ctx, p, item) {
      if (item === undefined) item = p.InputObject;
      for (const pr of p.Process || []) {
        if (pr instanceof ScriptBlock) ctx.outMany(await ctx.invokeBlock(pr, { under: item }));
        else {
          const name = toStr(pr);
          const v = getProp(item, name);
          if (v != null) { ctx.outMany(toArray(v)); continue; }
          try { const r = PS.callMethod(item, name, p.ArgumentList || [], ctx.session); if (r !== undefined) ctx.out(r); } catch (e) { /* PowerShell is silent when the member doesn't exist */ }
        }
      }
    },
    async end(ctx, p) { if (p.End) ctx.outMany(await ctx.invokeBlock(p.End)); } });

  /** Resolve -Property entries (names, wildcards, calculated hashtables) for an object. */
  async function selectProps(ctx, obj, props) {
    const out = [];
    for (const pr of props) {
      if (pr instanceof PSHashtable) {
        const label = toStr(pr.get('Name') || pr.get('n') || pr.get('Label') || pr.get('l'));
        const ex = pr.get('Expression') || pr.get('e');
        const value = ex instanceof ScriptBlock ? unwrap(await ctx.invokeBlock(ex, { under: obj })) : getProp(obj, toStr(ex));
        out.push([label || toStr(ex), value, pr]);
        continue;
      }
      if (pr instanceof ScriptBlock) { out.push([pr.toString().trim(), unwrap(await ctx.invokeBlock(pr, { under: obj }))]); continue; }
      const name = toStr(pr);
      if (hasWild(name)) { for (const k of PS.visibleProps(obj)) if (wild(name, k)) out.push([k, obj[k]]); continue; }
      const real = PS.isObj(obj) ? Object.keys(obj).find(k => k.toLowerCase() === name.toLowerCase()) : null;
      out.push([real || name, getProp(obj, name)]);
    }
    return out;
  }
  cmdlet({ name: 'Select-Object', module: UTIL, acceptsInput: true, synopsis: 'Selects objects or object properties.',
    params: { Property: { type: 'object[]', pos: 0 }, ExpandProperty: {}, First: { type: 'int' }, Last: { type: 'int' }, Skip: { type: 'int' }, Unique: { type: 'switch' }, Index: { type: 'int[]' }, ExcludeProperty: { type: 'string[]' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined) ctx.state.items.push(item); },
    async end(ctx, p) {
      let items = ctx.state.items;
      if (p.Skip) items = items.slice(p.Skip);
      if (p.Index) items = p.Index.map(i => items[i]).filter(x => x !== undefined);
      if (p.First != null || p.Last != null) items = [...(p.First != null ? items.slice(0, p.First) : []), ...(p.Last != null ? items.slice(-p.Last || items.length) : [])];
      for (const obj of items) {
        if (p.ExpandProperty) {
          const v = getProp(obj, p.ExpandProperty);
          if (v == null && !(PS.isObj(obj) && Object.keys(obj).some(k => k.toLowerCase() === p.ExpandProperty.toLowerCase()))) { ctx.error({ message: `Property "${p.ExpandProperty}" cannot be found.`, category: 'InvalidArgument', target: toStr(obj), targetType: PS.shortType(obj), exception: 'PSArgumentException', id: 'ExpandPropertyNotFound,Microsoft.PowerShell.Commands.SelectObjectCommand' }); continue; }
          ctx.outMany(toArray(v));
          continue;
        }
        if (!p.Property || typeof obj !== 'object' || obj === null) { ctx.out(obj); continue; }
        const pairs = await selectProps(ctx, obj, p.Property);
        const props = {};
        for (const [k, v] of pairs) if (!(p.ExcludeProperty || []).some(x => wild(x, k))) props[k] = v;
        ctx.out(psobj('Selected.' + PS.typeName(obj), props));
      }
      if (p.Unique) { const seen = new Set(); ctx.outputs = ctx.outputs.filter(o => { const k = typeof o === 'object' && o ? JSON.stringify(o) : String(o).toLowerCase(); if (seen.has(k)) return false; seen.add(k); return true; }); }
    } });
  cmdlet({ name: 'Sort-Object', module: UTIL, acceptsInput: true, synopsis: 'Sorts objects by property values.',
    params: { Property: { type: 'object[]', pos: 0 }, Descending: { type: 'switch' }, Unique: { type: 'switch' }, CaseSensitive: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined) ctx.state.items.push(item); },
    async end(ctx, p) {
      const keys = [];
      for (const obj of ctx.state.items) {
        const k = [];
        for (const pr of p.Property || [null]) {
          if (pr == null) k.push([obj, false]);
          else if (pr instanceof ScriptBlock) k.push([unwrap(await ctx.invokeBlock(pr, { under: obj })), false]);
          else if (pr instanceof PSHashtable) { const ex = pr.get('Expression') || pr.get('e'); k.push([ex instanceof ScriptBlock ? unwrap(await ctx.invokeBlock(ex, { under: obj })) : getProp(obj, toStr(ex)), toBool(pr.get('Descending'))]); }
          else k.push([getProp(obj, toStr(pr)), false]);
        }
        keys.push({ obj, k });
      }
      const dir = p.Descending ? -1 : 1;
      keys.sort((a, b) => {
        for (let i = 0; i < a.k.length; i++) {
          const x = a.k[i][0], y = b.k[i][0];
          let c = x == null && y == null ? 0 : x == null ? -1 : y == null ? 1 : typeof x === 'number' && typeof y === 'number' ? x - y : x instanceof Date ? x - y : (p.CaseSensitive ? (toStr(x) < toStr(y) ? -1 : toStr(x) > toStr(y) ? 1 : 0) : toStr(x).localeCompare(toStr(y), undefined, { sensitivity: 'base', numeric: true }));
          if (a.k[i][1]) c = -c;
          if (c) return c * dir;
        }
        return 0;
      });
      let out = keys.map(x => x.obj);
      if (p.Unique) { const seen = new Set(); out = out.filter(o => { const s = toStr(o).toLowerCase(); if (seen.has(s)) return false; seen.add(s); return true; }); }
      ctx.outMany(out);
    } });
  view('Microsoft.PowerShell.Commands.GenericMeasureInfo', { list: ['Count', 'Average', 'Sum', 'Maximum', 'Minimum', 'Property'] });
  view('Microsoft.PowerShell.Commands.TextMeasureInfo', { table: { columns: [{ label: 'Lines', value: 'Lines', align: 'right' }, { label: 'Words', value: 'Words', align: 'right' }, { label: 'Characters', value: 'Characters', align: 'right' }, { label: 'Property', value: 'Property' }] } });
  cmdlet({ name: 'Measure-Object', module: UTIL, acceptsInput: true, synopsis: 'Calculates the numeric properties of objects, and the characters, words, and lines in string objects, such as files of text.',
    params: { Property: { type: 'string[]', pos: 0 }, Sum: { type: 'switch' }, Average: { type: 'switch' }, Maximum: { type: 'switch' }, Minimum: { type: 'switch' }, Line: { type: 'switch' }, Word: { type: 'switch' }, Character: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined) ctx.state.items.push(item); },
    end(ctx, p) {
      const items = ctx.state.items;
      if (p.Line || p.Word || p.Character) {
        const text = items.map(toStr);
        ctx.out(psobj('Microsoft.PowerShell.Commands.TextMeasureInfo', { Lines: p.Line ? text.length : null, Words: p.Word ? text.join(' ').split(/\s+/).filter(Boolean).length : null, Characters: p.Character ? text.join('').length : null, Property: null }));
        return;
      }
      for (const prop of p.Property || [null]) {
        const vals = prop ? items.map(o => getProp(o, prop)).filter(v => v != null) : items;
        const nums = vals.map(v => Number(v)).filter(n => !isNaN(n));
        ctx.out(psobj('Microsoft.PowerShell.Commands.GenericMeasureInfo', {
          Count: vals.length, Average: p.Average ? nums.reduce((a, b) => a + b, 0) / (nums.length || 1) : null, Sum: p.Sum ? nums.reduce((a, b) => a + b, 0) : null,
          Maximum: p.Maximum ? Math.max(...nums) : null, Minimum: p.Minimum ? Math.min(...nums) : null, Property: prop
        }));
      }
    } });
  view('Microsoft.PowerShell.Commands.GroupInfo', { table: { columns: [{ label: 'Count', width: 5, align: 'right', value: 'Count' }, { label: 'Name', width: 25, value: 'Name' }, { label: 'Group', value: o => o.Group }] } });
  view('Microsoft.PowerShell.Commands.GroupInfoNoElement', { table: { columns: [{ label: 'Count', width: 5, align: 'right', value: 'Count' }, { label: 'Name', value: 'Name' }] } });
  cmdlet({ name: 'Group-Object', module: UTIL, acceptsInput: true, synopsis: 'Groups objects that contain the same value for specified properties.',
    params: { Property: { type: 'object[]', pos: 0 }, NoElement: { type: 'switch' }, AsHashTable: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined) ctx.state.items.push(item); },
    async end(ctx, p) {
      const groups = new Map();
      for (const obj of ctx.state.items) {
        const vals = [];
        for (const pr of p.Property || [null]) vals.push(pr == null ? obj : pr instanceof ScriptBlock ? unwrap(await ctx.invokeBlock(pr, { under: obj })) : getProp(obj, toStr(pr)));
        const key = vals.map(toStr).join(', ');
        if (!groups.has(key.toLowerCase())) groups.set(key.toLowerCase(), { name: key, items: [] });
        groups.get(key.toLowerCase()).items.push(obj);
      }
      if (p.AsHashTable) { ctx.out(new PSHashtable([...groups.values()].map(g => [g.name, g.items]))); return; }
      for (const g of groups.values()) ctx.out(psobj(p.NoElement ? 'Microsoft.PowerShell.Commands.GroupInfoNoElement' : 'Microsoft.PowerShell.Commands.GroupInfo', p.NoElement ? { Count: g.items.length, Name: g.name } : { Count: g.items.length, Name: g.name, Group: g.items, Values: [g.name] }));
    } });
  cmdlet({ name: 'Get-Unique', module: UTIL, acceptsInput: true, params: { InputObject: { type: 'object', pipe: 'value' } },
    process(ctx, p, item) { if (item === undefined) return; const k = toStr(item); if (ctx.state.last !== k) ctx.out(item); ctx.state.last = k; } });
  cmdlet({ name: 'Get-Random', module: UTIL, acceptsInput: true, params: { Maximum: { type: 'object', pos: 0 }, Minimum: { type: 'object' }, Count: { type: 'int' }, InputObject: { type: 'object[]', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); else if (p.InputObject) ctx.state.items.push(...p.InputObject); },
    end(ctx, p) {
      const items = ctx.state.items;
      if (items.length) { const pool = items.slice(); const n = Math.min(p.Count || 1, pool.length); for (let i = 0; i < n; i++) ctx.out(pool.splice(U.randInt(0, pool.length - 1), 1)[0]); return; }
      const min = p.Minimum != null ? PS.toNum(p.Minimum) : 0, max = p.Maximum != null ? PS.toNum(p.Maximum) : 2147483647;
      ctx.out(U.randInt(min, max - 1));
    } });
  view('Microsoft.PowerShell.Commands.MemberDefinition', { table: { groupBy: { label: 'TypeName', value: o => o.TypeName, indent: 3 }, columns: [{ label: 'Name', width: 25, value: 'Name' }, { label: 'MemberType', width: 13, value: 'MemberType' }, { label: 'Definition', value: 'Definition' }] } });
  const METHODS = {
    'System.String': ['Clone', 'CompareTo', 'Contains', 'CopyTo', 'EndsWith', 'Equals', 'GetEnumerator', 'GetHashCode', 'GetType', 'IndexOf', 'IndexOfAny', 'Insert', 'IsNormalized', 'LastIndexOf', 'Normalize', 'PadLeft', 'PadRight', 'Remove', 'Replace', 'Split', 'StartsWith', 'Substring', 'ToCharArray', 'ToLower', 'ToLowerInvariant', 'ToString', 'ToUpper', 'ToUpperInvariant', 'Trim', 'TrimEnd', 'TrimStart'],
    'System.ServiceProcess.ServiceController': ['Close', 'Continue', 'CreateObjRef', 'Dispose', 'Equals', 'ExecuteCommand', 'GetHashCode', 'GetLifetimeService', 'GetType', 'InitializeLifetimeService', 'Pause', 'Refresh', 'Start', 'Stop', 'WaitForStatus', 'ToString'],
    'System.IO.FileInfo': ['AppendText', 'CopyTo', 'Create', 'CreateText', 'Delete', 'Equals', 'GetHashCode', 'GetType', 'MoveTo', 'Open', 'OpenRead', 'OpenText', 'OpenWrite', 'Refresh', 'Replace', 'ToString'],
    'System.IO.DirectoryInfo': ['Create', 'CreateSubdirectory', 'Delete', 'EnumerateDirectories', 'EnumerateFiles', 'Equals', 'GetDirectories', 'GetFiles', 'GetHashCode', 'GetType', 'MoveTo', 'Refresh', 'ToString'],
    'System.DateTime': ['Add', 'AddDays', 'AddHours', 'AddMinutes', 'AddMonths', 'AddSeconds', 'AddYears', 'CompareTo', 'Equals', 'GetHashCode', 'GetType', 'ToLongDateString', 'ToLongTimeString', 'ToShortDateString', 'ToShortTimeString', 'ToString', 'ToUniversalTime']
  };
  const jsType = v => (v == null ? 'System.Object' : typeof v === 'boolean' ? 'bool' : typeof v === 'number' ? (Number.isInteger(v) ? 'int' : 'double') : typeof v === 'string' ? 'string' : v instanceof Date ? 'datetime' : Array.isArray(v) ? 'System.Object[]' : PS.typeName(v));
  cmdlet({ name: 'Get-Member', module: UTIL, acceptsInput: true, synopsis: 'Gets the properties and methods of objects.',
    params: { Name: { type: 'string[]', pos: 0 }, MemberType: { alias: ['Type'] }, InputObject: { type: 'object', pipe: 'value' }, Static: { type: 'switch' }, Force: { type: 'switch' } },
    begin(ctx) { ctx.state.types = new Map(); recordQuery(ctx, 'get-member', ''); },
    process(ctx, p, item) {
      if (item === undefined) item = p.InputObject;
      if (item === undefined || item === null) return;
      const t = PS.typeName(item);
      if (!ctx.state.types.has(t)) ctx.state.types.set(t, item);
    },
    end(ctx, p) {
      if (!ctx.state.types.size) ctx.throw({ message: 'You must specify an object for the Get-Member cmdlet.', category: 'CloseError', exception: 'InvalidOperationException', id: 'NoObjectInGetMember,Microsoft.PowerShell.Commands.GetMemberCommand' });
      for (const [t, obj] of ctx.state.types) {
        const members = [];
        for (const m of METHODS[t] || ['Equals', 'GetHashCode', 'GetType', 'ToString']) members.push({ Name: m, MemberType: 'Method', Definition: `${m === 'ToString' ? 'string' : m === 'Equals' ? 'bool' : m === 'GetHashCode' ? 'int' : m === 'GetType' ? 'type' : 'void'} ${m}()` });
        if (typeof obj === 'string') members.push({ Name: 'Length', MemberType: 'Property', Definition: 'int Length {get;}' });
        else if (obj instanceof PSHashtable) members.push({ Name: 'Count', MemberType: 'Property', Definition: 'int Count {get;}' }, { Name: 'Keys', MemberType: 'Property', Definition: 'System.Collections.ICollection Keys {get;}' }, { Name: 'Values', MemberType: 'Property', Definition: 'System.Collections.ICollection Values {get;}' });
        else if (PS.isObj(obj)) for (const k of Object.keys(obj)) members.push({ Name: k, MemberType: t.startsWith('Selected.') || t === 'System.Management.Automation.PSCustomObject' ? 'NoteProperty' : 'Property', Definition: `${jsType(obj[k])} ${k} {get;${/^(Name|Status|DisplayName)$/.test(k) || t.startsWith('Selected.') ? 'set;' : ''}}` });
        members.sort((a, b) => a.Name.localeCompare(b.Name));
        for (const m of members) {
          if (p.Name && !p.Name.some(n => wild(n, m.Name))) continue;
          if (p.MemberType && !wild(p.MemberType, m.MemberType) && !(p.MemberType.toLowerCase() === 'properties' && /Property/.test(m.MemberType))) continue;
          ctx.out(psobj('Microsoft.PowerShell.Commands.MemberDefinition', { TypeName: t, Name: m.Name, MemberType: m.MemberType, Definition: m.Definition }));
        }
      }
    } });
  cmdlet({ name: 'Compare-Object', module: UTIL, params: { ReferenceObject: { type: 'object[]', pos: 0, mandatory: true }, DifferenceObject: { type: 'object[]', pos: 1, mandatory: true, pipe: 'value' }, Property: { type: 'object[]' }, IncludeEqual: { type: 'switch' }, ExcludeDifferent: { type: 'switch' } },
    process(ctx, p) {
      const key = o => (p.Property ? p.Property.map(pr => toStr(getProp(o, toStr(pr)))).join('|') : toStr(o)).toLowerCase();
      const ref = p.ReferenceObject.map(key), dif = p.DifferenceObject.map(key);
      const outObj = (o, side) => psobj('System.Management.Automation.PSCustomObject', { ...(p.Property ? Object.fromEntries(p.Property.map(pr => [toStr(pr), getProp(o, toStr(pr))])) : { InputObject: o }), SideIndicator: side });
      if (!p.ExcludeDifferent) { p.DifferenceObject.forEach((o, i) => { if (!ref.includes(dif[i])) ctx.out(outObj(o, '=>')); }); p.ReferenceObject.forEach((o, i) => { if (!dif.includes(ref[i])) ctx.out(outObj(o, '<=')); }); }
      if (p.IncludeEqual || p.ExcludeDifferent) p.ReferenceObject.forEach((o, i) => { if (dif.includes(ref[i])) ctx.out(outObj(o, '==')); });
    } });
  cmdlet({ name: 'Tee-Object', module: UTIL, acceptsInput: true, params: { FilePath: { pos: 0 }, Variable: {}, Append: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) { ctx.state.items.push(item); ctx.out(item); } },
    end(ctx, p) {
      if (p.Variable) ctx.session.setVar(p.Variable, unwrap(ctx.state.items.slice()));
      if (p.FilePath) { const lines = PS.formatOut(ctx.state.items, 120); WS.fs.writeFile(resolve(ctx, p.FilePath), lines.join('\r\n') + '\r\n', null, { append: p.Append }); }
    } });
  view('Microsoft.PowerShell.Commands.MatchInfo', { custom: items => ['', ...items.map(m => (m.__hidden && m.__hidden.__line) || m.Line), ''] });
  cmdlet({ name: 'Select-String', module: UTIL, acceptsInput: true, synopsis: 'Finds text in strings and files.',
    params: { Pattern: { type: 'string[]', pos: 0, mandatory: true }, Path: { type: 'string[]', pos: 1 }, InputObject: { type: 'object', pipe: 'value' }, SimpleMatch: { type: 'switch' }, CaseSensitive: { type: 'switch' }, NotMatch: { type: 'switch' }, Quiet: { type: 'switch' } },
    process(ctx, p, item) {
      const test = line => p.Pattern.some(pat => (p.SimpleMatch ? (p.CaseSensitive ? line.includes(pat) : line.toLowerCase().includes(pat.toLowerCase())) : new RegExp(pat, p.CaseSensitive ? '' : 'i').test(line)));
      const emit = (line, n, path) => {
        const hit = test(line);
        if (p.NotMatch ? hit : !hit) return;
        if (p.Quiet) { ctx.state.any = true; return; }
        const shown = path ? `${path}:${n}:${line}` : line;
        ctx.out(psobj('Microsoft.PowerShell.Commands.MatchInfo', { IgnoreCase: !p.CaseSensitive, LineNumber: n, Line: line, Filename: path ? path.replace(/^.*\\/, '') : 'InputStream', Path: path || 'InputStream', Pattern: p.Pattern[0] }, { str: shown, hidden: { __line: shown } }));
      };
      if (item !== undefined) { toStr(item).split(/\r?\n/).forEach((l, i) => emit(l, i + 1, null)); return; }
      for (const raw of p.Path || []) {
        for (const path of expandPaths(ctx, raw)) {
          let text; try { text = WS.fs.readFile(path); } catch (e) { fsError(ctx, e, path); continue; }
          let hits = 0;
          text.split(/\r?\n/).forEach((l, i) => { if (test(l)) hits++; emit(l, i + 1, path); });
          if (WS.sec && WS.sec.recordPrivilegeQuery)
            WS.sec.recordPrivilegeQuery('select-string',
              path + '|' + p.Pattern.join(','), ctx.session.identity || WS.session, hits > 0);
        }
      }
    },
    end(ctx, p) { if (p.Quiet) ctx.out(!!ctx.state.any); } });

  /* ================================================================ formatting cmdlets */
  async function fmtColumns(ctx, objs, props) {
    const first = objs[0];
    const v = first != null ? PS.views[PS.typeName(first)] : null;
    if (!props) {
      if (v && v.table) return { columns: v.table.columns, rows: objs, groupBy: v.table.groupBy };
      const names = v && (v.listProps || v.list) ? (v.listProps || v.list).map(x => (typeof x === 'string' ? x : x.label)) : first && typeof first === 'object' ? PS.visibleProps(first) : null;
      if (!names) return { columns: [{ label: 'Value', value: o => o }], rows: objs, scalar: true };
      return { columns: names.map(n => ({ label: n, value: n })), rows: objs };
    }
    const rows = [];
    let labels = null;
    for (const o of objs) {
      const pairs = await selectProps(ctx, o, props);
      if (!labels) labels = pairs.map(([k, , h]) => ({ label: k, width: h ? (h.get('Width') ? PS.toNum(h.get('Width')) : undefined) : undefined, align: h && h.get('Alignment') ? toStr(h.get('Alignment')).toLowerCase() : undefined }));
      rows.push(Object.fromEntries(pairs.map(([k, val]) => [k, val])));
    }
    return { columns: (labels || []).map(l => ({ ...l, value: l.label })), rows };
  }
  cmdlet({ name: 'Format-Table', module: UTIL, acceptsInput: true, aliases: [], synopsis: 'Formats the output as a table.',
    params: { Property: { type: 'object[]', pos: 0 }, AutoSize: { type: 'switch' }, HideTableHeaders: { type: 'switch' }, Wrap: { type: 'switch' }, GroupBy: { type: 'object' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined && item !== null) ctx.state.items.push(item); },
    async end(ctx, p) {
      const items = ctx.state.items;
      if (!items.length) return;
      const width = ctx.session.console ? ctx.session.console.cols() : 120;
      const props = p.Property ? (p.Property.length === 1 && toStr(p.Property[0]) === '*' && PS.isObj(items[0]) ? PS.visibleProps(items[0]) : p.Property) : null;
      const { columns, rows, groupBy } = await fmtColumns(ctx, items, props);
      const lines = [''];
      if (groupBy && !props) {
        let cur = null, batch = [];
        const flush = () => { if (batch.length) { lines.push('', `${' '.repeat(groupBy.indent == null ? 4 : groupBy.indent)}${groupBy.label}: ${cur}`, '', ...PS.renderTable(batch, columns, width, { autosize: p.AutoSize, hideHeaders: p.HideTableHeaders }), ''); batch = []; } };
        for (const r of rows) { const g = groupBy.value(r); if (g !== cur) { flush(); cur = g; } batch.push(r); }
        flush();
      } else lines.push(...PS.renderTable(rows, columns, width, { autosize: p.AutoSize, hideHeaders: p.HideTableHeaders }));
      lines.push('', '');
      ctx.out(PS.fmtBlock(lines));
    } });
  cmdlet({ name: 'Format-List', module: UTIL, acceptsInput: true, synopsis: 'Formats the output as a list of properties in which each property appears on a new line.',
    params: { Property: { type: 'object[]', pos: 0 }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item === undefined) item = p.InputObject; if (item !== undefined && item !== null) ctx.state.items.push(item); },
    async end(ctx, p) {
      const lines = [];
      for (const o of ctx.state.items) {
        if (typeof o !== 'object' || o instanceof Date) { lines.push('', toStr(o)); continue; }
        if (o instanceof PSHashtable) { for (const [k, v] of o.entries()) lines.push('', `Name  : ${k}`, `Value : ${PS.cell(v)}`); continue; }
        let pairs;
        if (!p.Property) {
          const v = PS.views[PS.typeName(o)];
          const names = v && (v.listProps || v.list) ? (v.listProps || v.list) : PS.visibleProps(o);
          pairs = names.map(n => (typeof n === 'string' ? [n, getProp(o, n)] : [n.label, (n.get || (x => (typeof n.value === 'function' ? n.value(x) : getProp(x, n.value || n.label))))(o)]));
        } else if (p.Property.length === 1 && toStr(p.Property[0]) === '*') pairs = PS.visibleProps(o).map(k => [k, o[k]]);
        else pairs = (await selectProps(ctx, o, p.Property)).map(([k, v]) => [k, v]);
        const w = Math.max(0, ...pairs.map(x => x[0].length));
        lines.push('');
        for (const [k, v] of pairs) {
          const t = PS.cell(v).split('\n');
          lines.push(`${k.padEnd(w)} : ${t[0]}`.replace(/\s+$/, ''));
          for (const l of t.slice(1)) lines.push(' '.repeat(w + 3) + l);
        }
      }
      if (lines.length) lines.push('', '');
      ctx.out(PS.fmtBlock(lines));
    } });
  cmdlet({ name: 'Format-Wide', module: UTIL, acceptsInput: true, params: { Property: { pos: 0 }, Column: { type: 'int' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); },
    end(ctx, p) {
      const cols = p.Column || 2;
      const width = ctx.session.console ? ctx.session.console.cols() : 120;
      const cw = Math.floor(width / cols);
      const names = ctx.state.items.map(o => toStr(p.Property ? getProp(o, p.Property) : (PS.isObj(o) ? (o.Name || toStr(o)) : o)));
      const lines = [''];
      for (let i = 0; i < names.length; i += cols) lines.push(names.slice(i, i + cols).map(n => n.slice(0, cw - 1).padEnd(cw)).join('').replace(/\s+$/, ''));
      lines.push('', '');
      ctx.out(PS.fmtBlock(lines));
    } });
  cmdlet({ name: 'Out-String', module: UTIL, acceptsInput: true, params: { Stream: { type: 'switch' }, Width: { type: 'int' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); },
    end(ctx, p) { const lines = PS.formatOut(ctx.state.items, p.Width || 120); if (p.Stream) ctx.outMany(lines); else ctx.out(lines.join('\r\n') + '\r\n'); } });
  cmdlet({ name: 'Out-Null', module: CORE, acceptsInput: true, params: { InputObject: { type: 'object', pipe: 'value' } }, process() {} });
  cmdlet({ name: 'Out-Host', module: CORE, acceptsInput: true, params: { Paging: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); },
    end(ctx) { ctx.session.display(ctx.state.items); } });
  cmdlet({ name: 'Out-Default', module: CORE, acceptsInput: true, params: { InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); },
    end(ctx) { ctx.session.display(ctx.state.items); } });
  cmdlet({ name: 'Out-GridView', module: UTIL, acceptsInput: true, params: { Title: {}, PassThru: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    process(ctx) { if (!ctx.state.warned) { ctx.state.warned = true; ctx.error({ message: 'Out-GridView is not available in the lab simulator. Use Format-Table or Out-String instead.', category: 'NotImplemented', exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.OutGridViewCommand' }); } } });

  /* ================================================================ CSV / JSON */
  const csvCell = v => { const s = toStr(v); return '"' + s.replace(/"/g, '""') + '"'; };
  function toCsvLines(items, noType) {
    if (!items.length) return [];
    const first = items[0];
    const props = PS.isObj(first) ? PS.visibleProps(first) : ['Length'];
    const lines = [];
    if (!noType) lines.push('#TYPE ' + PS.typeName(first));
    lines.push(props.map(csvCell).join(','));
    for (const o of items) lines.push(props.map(k => csvCell(PS.isObj(o) ? getProp(o, k) : toStr(o).length)).join(','));
    return lines;
  }
  function parseCsv(text) {
    const rows = [];
    let row = [], cur = '', q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; continue; }
      if (c === '"') q = true; else if (c === ',') { row.push(cur); cur = ''; } else if (c === '\n') { row.push(cur.replace(/\r$/, '')); rows.push(row); row = []; cur = ''; } else cur += c;
    }
    if (cur || row.length) { row.push(cur.replace(/\r$/, '')); rows.push(row); }
    const data = rows.filter(r => r.length && !(r.length === 1 && r[0] === '') && !/^#TYPE/.test(r[0]));
    if (!data.length) return [];
    const header = data[0];
    return data.slice(1).map(r => psobj('System.Management.Automation.PSCustomObject', Object.fromEntries(header.map((h, i) => [h, r[i] == null ? null : r[i]]))));
  }
  cmdlet({ name: 'Export-Csv', module: UTIL, shouldProcess: true, acceptsInput: true, params: { Path: { pos: 0, mandatory: true }, NoTypeInformation: { type: 'switch', alias: ['NTI'] }, Append: { type: 'switch' }, Encoding: {}, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; },
    process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); },
    end(ctx, p) { const path = resolve(ctx, p.Path); try { WS.fs.writeFile(path, toCsvLines(ctx.state.items, p.NoTypeInformation || p.Append).join('\r\n') + '\r\n', null, { append: p.Append }); if (WS.sys.recordQuery) WS.sys.recordQuery('export-csv', path, ctx.session.identity || WS.session); } catch (e) { fsError(ctx, e, path, { terminating: true }); } } });
  cmdlet({ name: 'Import-Csv', module: UTIL, params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Delimiter: { pos: 1 } },
    process(ctx, p) { for (const raw of p.Path) { const path = resolve(ctx, raw); try { ctx.outMany(parseCsv(WS.fs.readFile(path))); } catch (e) { fsError(ctx, e, path); } } } });
  cmdlet({ name: 'ConvertTo-Csv', module: UTIL, acceptsInput: true, params: { NoTypeInformation: { type: 'switch' }, InputObject: { type: 'object', pipe: 'value' } },
    begin(ctx) { ctx.state.items = []; }, process(ctx, p, item) { if (item !== undefined) ctx.state.items.push(item); }, end(ctx, p) { ctx.outMany(toCsvLines(ctx.state.items, p.NoTypeInformation)); } });
  cmdlet({ name: 'ConvertFrom-Csv', module: UTIL, acceptsInput: true, params: { InputObject: { type: 'object', pipe: 'value', pos: 0 } },
    begin(ctx) { ctx.state.lines = []; }, process(ctx, p, item) { ctx.state.lines.push(...toArray(item !== undefined ? item : p.InputObject).map(toStr)); }, end(ctx) { ctx.outMany(parseCsv(ctx.state.lines.join('\n'))); } });
  function toJson(v, depth, ind) {
    const pad = '    '.repeat(ind);
    if (v == null) return 'null';
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    if (typeof v === 'string') return JSON.stringify(v);
    if (v instanceof Date) return JSON.stringify(`\\/Date(${v.getTime()})\\/`).replace(/\\\\/g, '\\');
    if (depth < 0) return JSON.stringify(toStr(v));
    if (Array.isArray(v)) return v.length ? '[\r\n' + v.map(x => pad + '    ' + toJson(x, depth - 1, ind + 1)).join(',\r\n') + '\r\n' + pad + ']' : '[\r\n\r\n' + pad + ']';
    const entries = v instanceof PSHashtable ? v.entries() : PS.isObj(v) ? Object.entries(v) : [];
    return '{\r\n' + entries.map(([k, x]) => `${pad}    ${JSON.stringify(String(k))}:  ${toJson(x, depth - 1, ind + 1)}`).join(',\r\n') + '\r\n' + pad + '}';
  }
  cmdlet({ name: 'ConvertTo-Json', module: UTIL, acceptsInput: true, params: { InputObject: { type: 'object', pipe: 'value', pos: 0 }, Depth: { type: 'int' }, Compress: { type: 'switch' } },
    begin(ctx) { ctx.state.items = []; }, process(ctx, p, item) { ctx.state.items.push(item !== undefined ? item : p.InputObject); },
    end(ctx, p) { const v = ctx.state.items.length === 1 ? ctx.state.items[0] : ctx.state.items; let s = toJson(v, p.Depth || 2, 0); if (p.Compress) s = JSON.stringify(JSON.parse(s)); ctx.out(s); } });
  cmdlet({ name: 'ConvertFrom-Json', module: UTIL, acceptsInput: true, params: { InputObject: { pipe: 'value', pos: 0, mandatory: true } },
    process(ctx, p, item) {
      const text = toStr(item !== undefined ? item : p.InputObject);
      let v;
      try { v = JSON.parse(text); } catch (e) { ctx.throw({ message: `Invalid JSON primitive: ${text.slice(0, 20)}.`, category: 'NotSpecified', exception: 'ArgumentException', id: 'System.ArgumentException,Microsoft.PowerShell.Commands.ConvertFromJsonCommand' }); }
      const conv = x => (Array.isArray(x) ? x.map(conv) : x && typeof x === 'object' ? psobj('System.Management.Automation.PSCustomObject', Object.fromEntries(Object.entries(x).map(([k, y]) => [k, conv(y)]))) : x);
      ctx.out(conv(v));
    } });

  /* ================================================================ host I/O and utilities */
  cmdlet({ name: 'Write-Host', module: UTIL, acceptsInput: true, synopsis: 'Writes customized output to a host.',
    params: { Object: { type: 'object[]', pos: 0, pipe: 'value' }, NoNewline: { type: 'switch' }, Separator: { type: 'object' }, ForegroundColor: { type: 'enum', values: Object.keys(WS.term.COLORS), enumType: 'System.ConsoleColor' }, BackgroundColor: { type: 'enum', values: Object.keys(WS.term.COLORS), enumType: 'System.ConsoleColor' } },
    process(ctx, p) {
      const text = (p.Object || []).map(toStr).join(p.Separator == null ? ' ' : toStr(p.Separator));
      ctx.host(text + (p.NoNewline ? '' : '\n'), p.ForegroundColor || p.BackgroundColor ? { fg: p.ForegroundColor, bg: p.BackgroundColor } : null);
    } });
  cmdlet({ name: 'Write-Output', module: UTIL, acceptsInput: true, params: { InputObject: { type: 'object[]', pos: 0, pipe: 'value', mandatory: true }, NoEnumerate: { type: 'switch' } },
    process(ctx, p, item) { if (item !== undefined) ctx.out(item); else ctx.outMany(p.InputObject); } });
  cmdlet({ name: 'Write-Warning', module: UTIL, params: { Message: { pos: 0, mandatory: true, pipe: 'value' } }, process(ctx, p) { ctx.warn(p.Message); } });
  cmdlet({ name: 'Write-Verbose', module: UTIL, params: { Message: { pos: 0, mandatory: true, pipe: 'value' } }, process(ctx, p) { if (toStr(ctx.session.getVar('VerbosePreference')) === 'Continue' || ctx.params.Verbose) ctx.host('VERBOSE: ' + p.Message + '\n', { fg: 'Yellow', bg: 'Black' }); } });
  cmdlet({ name: 'Write-Debug', module: UTIL, params: { Message: { pos: 0, mandatory: true } }, process() {} });
  cmdlet({ name: 'Write-Information', module: UTIL, params: { MessageData: { type: 'object', pos: 0, mandatory: true } }, process(ctx, p) { ctx.host(toStr(p.MessageData) + '\n'); } });
  cmdlet({ name: 'Write-Error', module: UTIL, params: { Message: { pos: 0, mandatory: true, pipe: 'value' }, Category: {}, ErrorId: {}, TargetObject: { type: 'object' } },
    process(ctx, p) { ctx.error({ message: p.Message, category: p.Category || 'NotSpecified', target: p.TargetObject == null ? '' : toStr(p.TargetObject), exception: 'WriteErrorException', id: p.ErrorId || 'Microsoft.PowerShell.Commands.WriteErrorException' }); } });
  cmdlet({ name: 'Read-Host', module: UTIL, params: { Prompt: { type: 'object', pos: 0 }, AsSecureString: { type: 'switch' } },
    async process(ctx, p) { const v = await ctx.prompt(p.Prompt == null ? '' : toStr(p.Prompt) + ': ', { secure: p.AsSecureString }); ctx.out(p.AsSecureString ? new SecureString(v) : v); } });
  cmdlet({ name: 'Clear-Host', module: CORE, process(ctx) { if (ctx.session.console && ctx.session.console.clear) ctx.session.console.clear(); } });
  cmdlet({ name: 'Start-Sleep', module: UTIL, params: { Seconds: { type: 'double', pos: 0, alias: ['s'] }, Milliseconds: { type: 'int', alias: ['ms'] } },
    async process(ctx, p) { await ctx.sleep(Math.min(60000, (p.Seconds || 0) * 1000 + (p.Milliseconds || 0))); } });
  cmdlet({ name: 'Get-Date', module: UTIL, synopsis: 'Gets the current date and time.',
    params: { Date: { type: 'datetime', pos: 0, pipe: 'value' }, Format: {}, UFormat: {}, Year: { type: 'int' }, Month: { type: 'int' }, Day: { type: 'int' } },
    process(ctx, p) {
      const d = p.Date ? new Date(p.Date) : new Date();
      if (p.Year) d.setFullYear(p.Year); if (p.Month) d.setMonth(p.Month - 1); if (p.Day) d.setDate(p.Day);
      if (p.Format) ctx.out(PS.callMethod(d, 'ToString', [p.Format === 'd' ? 'M/d/yyyy' : p.Format === 't' ? 'h:mm tt' : p.Format === 'D' ? 'dddd, MMMM d, yyyy' : p.Format], ctx.session));
      else if (p.UFormat) ctx.out(p.UFormat.replace(/%([a-zA-Z])/g, (m, c) => ({ Y: d.getFullYear(), m: U.pad(d.getMonth() + 1), d: U.pad(d.getDate()), H: U.pad(d.getHours()), M: U.pad(d.getMinutes()), S: U.pad(d.getSeconds()), A: U.DAYS[d.getDay()], B: U.MONTHS[d.getMonth()] }[c] ?? m)));
      else ctx.out(d);
    } });
  const varObj = v => psobj('System.Management.Automation.PSVariable', { Name: v.name, Value: v.value });
  view('System.Management.Automation.PSVariable', { table: { columns: [{ label: 'Name', width: 30, value: 'Name' }, { label: 'Value', value: 'Value' }] } });
  cmdlet({ name: 'Get-Variable', module: UTIL, params: { Name: { type: 'string[]', pos: 0 }, ValueOnly: { type: 'switch' } },
    process(ctx, p) {
      const all = new Map();
      for (let s = ctx.session.scope; s; s = s.parent) for (const [k, v] of s.vars) if (!all.has(k)) all.set(k, v);
      for (const n of p.Name || ['*']) {
        const hits = [...all.values()].filter(v => wild(n, v.name)).sort((a, b) => a.name.localeCompare(b.name));
        if (!hits.length && !hasWild(n)) { const val = ctx.session.getVar(n); if (val != null) hits.push({ name: n, value: val }); else { ctx.error({ message: `Cannot find a variable with the name '${n}'.`, category: 'ObjectNotFound', target: n, exception: 'ItemNotFoundException', id: 'VariableNotFound,Microsoft.PowerShell.Commands.GetVariableCommand' }); continue; } }
        for (const v of hits) ctx.out(p.ValueOnly ? v.value : varObj(v));
      }
    } });
  cmdlet({ name: 'Set-Variable', module: UTIL, params: { Name: { pos: 0, mandatory: true }, Value: { type: 'object', pos: 1, pipe: 'value' }, Scope: {} },
    process(ctx, p) { ctx.session.setVar((p.Scope && /global/i.test(p.Scope) ? 'global:' : '') + p.Name, p.Value, ctx.scope); } });
  cmdlet({ name: 'New-Variable', module: UTIL, params: { Name: { pos: 0, mandatory: true }, Value: { type: 'object', pos: 1 } }, process(ctx, p) { ctx.session.setVar(p.Name, p.Value === undefined ? null : p.Value, ctx.scope); } });
  cmdlet({ name: 'Remove-Variable', module: UTIL, params: { Name: { type: 'string[]', pos: 0, mandatory: true } },
    process(ctx, p) { for (const n of p.Name) { let hit = false; for (let s = ctx.session.scope; s; s = s.parent) if (s.vars.delete(n.toLowerCase())) hit = true; if (!hit) ctx.error({ message: `Cannot find a variable with the name '${n}'.`, category: 'ObjectNotFound', target: n, exception: 'ItemNotFoundException', id: 'VariableNotFound,Microsoft.PowerShell.Commands.RemoveVariableCommand' }); } } });
  cmdlet({ name: 'Clear-Variable', module: UTIL, params: { Name: { type: 'string[]', pos: 0, mandatory: true } }, process(ctx, p) { for (const n of p.Name) ctx.session.setVar(n, null, ctx.scope); } });
  cmdlet({ name: 'Invoke-Expression', module: UTIL, params: { Command: { pos: 0, mandatory: true, pipe: 'value' } },
    async process(ctx, p) {
      let ast;
      try { ast = PS.parse(p.Command); } catch (e) { ctx.throw({ message: e.message, category: 'ParserError', exception: 'ParseException', id: e.id + ',Microsoft.PowerShell.Commands.InvokeExpressionCommand' }); }
      ctx.outMany(await ctx.session.evalStatements(ast.statements, ctx.scope));
    } });
  view('Microsoft.PowerShell.Commands.HistoryInfo', { table: { columns: [{ label: 'Id', width: 4, align: 'right', value: 'Id' }, { label: 'CommandLine', value: 'CommandLine' }] } });
  cmdlet({ name: 'Get-History', module: CORE, params: { Id: { type: 'int[]', pos: 0 }, Count: { type: 'int', pos: 1 } },
    process(ctx, p) {
      let h = ctx.session.history.slice(0, -1);
      if (p.Id) h = h.filter(x => p.Id.includes(x.Id));
      if (p.Count) h = h.slice(-p.Count);
      h.forEach(x => ctx.out(psobj('Microsoft.PowerShell.Commands.HistoryInfo', { Id: x.Id, CommandLine: x.CommandLine, ExecutionStatus: x.ExecutionStatus, StartExecutionTime: x.StartExecutionTime, EndExecutionTime: x.EndExecutionTime }, { str: x.CommandLine })));
    } });
  cmdlet({ name: 'Clear-History', module: CORE, process(ctx) { ctx.session.history.length = 0; } });
  cmdlet({ name: 'Invoke-History', module: CORE, params: { Id: { pos: 0 } },
    async process(ctx, p) {
      const h = ctx.session.history.slice(0, -1);
      const e = p.Id == null ? h[h.length - 1] : h.find(x => String(x.Id) === toStr(p.Id) || x.CommandLine.toLowerCase().startsWith(toStr(p.Id).toLowerCase()));
      if (!e) ctx.throw({ message: `Cannot locate the history for command line ${p.Id}.`, category: 'ObjectNotFound', exception: 'ArgumentException', id: 'InvokeHistoryNoHistoryForCommandline,Microsoft.PowerShell.Commands.InvokeHistoryCommand' });
      ctx.session.writeLine(e.CommandLine);
      const out = [];
      await ctx.session.execute(e.CommandLine, { capture: out, noHistory: true });
      ctx.outMany(out);
    } });

  /* ================================================================ discovery: commands, aliases, help, modules */
  const MODULES = {
    'Microsoft.PowerShell.Management': '3.1.0.0', 'Microsoft.PowerShell.Utility': '3.1.0.0', 'Microsoft.PowerShell.Core': '', 'Microsoft.PowerShell.Security': '3.0.0.0',
    ServerManager: '2.0.0.0', NetTCPIP: '1.0.0.0', NetAdapter: '2.0.0.0', DnsClient: '1.0.0.0', NetSecurity: '2.0.0.0', NetConnection: '1.0.0.0', SmbShare: '2.0.0.0', Storage: '2.0.0.0',
    'Microsoft.PowerShell.LocalAccounts': '1.0.0.0', ActiveDirectory: '1.0.1.0', ADDSDeployment: '1.0.0.0', DnsServer: '2.0.0.0', DhcpServer: '2.0.0.0', CimCmdlets: '1.0.0.0', International: '1.0.0.0',
    PKI: '1.0.0.0', IISAdministration: '1.1.0.0', WebAdministration: '1.0.0.0', 'Hyper-V': '2.0.0.0'
  };
  const MODULE_FEATURE = { ActiveDirectory: 'RSAT-AD-PowerShell', ADDSDeployment: 'AD-Domain-Services', DnsServer: 'RSAT-DNS-Server', DhcpServer: 'RSAT-DHCP', IISAdministration: 'Web-Scripting-Tools', WebAdministration: 'Web-Scripting-Tools', 'Hyper-V': 'Hyper-V-PowerShell' };
  view('System.Management.Automation.CommandInfo', { table: { columns: [{ label: 'CommandType', width: 15, value: 'CommandType' }, { label: 'Name', width: 50, value: o => o.DisplayName || o.Name }, { label: 'Version', width: 10, value: 'Version' }, { label: 'Source', value: 'Source' }] } });
  const cmdInfo = def => psobj('System.Management.Automation.CommandInfo', { CommandType: 'Cmdlet', Name: def.name, Version: def.version || MODULES[def.module] || '', Source: def.module === CORE ? '' : def.module, ModuleName: def.module, Verb: def.verb, Noun: def.noun }, { str: def.name });
  const aliasObj = (a, target) => psobj('System.Management.Automation.CommandInfo', { CommandType: 'Alias', Name: a, DisplayName: `${a} -> ${target}`, Version: '', Source: '', Definition: target, ReferencedCommand: target, ResolvedCommandName: target }, { str: a });
  cmdlet({ name: 'Get-Command', module: CORE, synopsis: 'Gets all commands.',
    params: { Name: { type: 'string[]', pos: 0 }, Module: { type: 'string[]' }, Verb: { type: 'string[]' }, Noun: { type: 'string[]' }, CommandType: {}, All: { type: 'switch' } },
    process(ctx, p) {
      const names = p.Name;
      recordQuery(ctx, 'get-command', (names || []).join(',') + (p.All ? '|all' : ''));
      const out = [];
      const defs = Object.values(PS.cmdlets).filter(PS.available);
      for (const d of defs) {
        if (names && !names.some(n => wild(n, d.name))) continue;
        if (p.Module && !p.Module.some(m => wild(m, d.module))) continue;
        if (p.Verb && !p.Verb.some(v => wild(v, d.verb))) continue;
        if (p.Noun && !p.Noun.some(v => wild(v, d.noun))) continue;
        out.push(cmdInfo(d));
      }
      if (names && !p.Module && !p.Verb && !p.Noun) {
        for (const n of names) {
          for (const [a, t] of Object.entries(PS.aliases)) if (wild(n, a) && (hasWild(n) || a.toLowerCase() === n.toLowerCase())) out.push(aliasObj(a, t));
          for (const nat of WS.term.nativeNames()) if (wild(n, nat) || wild(n, nat + '.exe')) out.push(psobj('System.Management.Automation.CommandInfo', { CommandType: 'Application', Name: nat + '.exe', Version: '10.0.26100.1', Source: `C:\\Windows\\system32\\${nat}.exe`, Definition: `C:\\Windows\\system32\\${nat}.exe` }, { str: nat + '.exe' }));
          // Applications found through this session's PATH (batch/exe files)
          if (WS.term.searchPath && !hasWild(n)) {
            const hits = WS.term.searchPath(n, { session: ctx.session, cwd: ctx.session.cwd, kind: 'ps' }, false);
            for (const hit of hits) {
              if (out.some(o => o.CommandType === 'Application' && (o.Source || '').toLowerCase() === hit.toLowerCase())) continue;
              out.push(psobj('System.Management.Automation.CommandInfo', { CommandType: 'Application', Name: hit.replace(/^.*\\/, ''), Version: '', Source: hit, Definition: hit }, { str: hit }));
            }
          }
          for (const fn of ctx.session.functions.values()) if (wild(n, fn.name)) out.push(psobj('System.Management.Automation.CommandInfo', { CommandType: 'Function', Name: fn.name, Version: '', Source: '' }, { str: fn.name }));
        }
      }
      if (!out.length && names) {
        for (const n of names.filter(x => !hasWild(x))) {
          ctx.error({ message: `The term '${n}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.`, category: 'ObjectNotFound', target: n, exception: 'CommandNotFoundException', id: 'CommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand' });
        }
      }
      out.sort((a, b) => (a.CommandType === b.CommandType ? 0 : a.CommandType === 'Alias' ? -1 : b.CommandType === 'Alias' ? 1 : 0) || a.Name.localeCompare(b.Name));
      if (names && !p.All) {
        const seen = new Set();
        ctx.outMany(out.filter(o => { const k = o.Name.toLowerCase().replace(/\.exe$/, ''); if (seen.has(k)) return false; seen.add(k); return true; }));
      } else ctx.outMany(out);
    } });
  cmdlet({ name: 'Get-Alias', module: UTIL, params: { Name: { type: 'string[]', pos: 0 }, Definition: { type: 'string[]' } },
    process(ctx, p) {
      const all = Object.entries(PS.aliases).sort((a, b) => a[0].localeCompare(b[0]));
      for (const [a, t] of all) {
        if (p.Name && !p.Name.some(n => wild(n, a))) continue;
        if (p.Definition && !p.Definition.some(n => wild(n, t))) continue;
        ctx.out(aliasObj(a, t));
      }
      if (p.Name) for (const n of p.Name) if (!hasWild(n) && !all.some(([a]) => a.toLowerCase() === n.toLowerCase())) ctx.error({ message: `This command cannot find a matching alias because an alias with the name '${n}' does not exist.`, category: 'ObjectNotFound', target: n, exception: 'ItemNotFoundException', id: 'ItemNotFoundException,Microsoft.PowerShell.Commands.GetAliasCommand' });
    } });
  function syntaxOf(def) {
    const parts = [def.name];
    const pos = def.specs.filter(s => s.pos != null).sort((a, b) => a.pos - b.pos);
    const named = def.specs.filter(s => s.pos == null);
    const tn = s => s.type === 'switch' ? '' : ` <${PS.specTypeName(s).replace(/^System\.(Management\.Automation\.)?/, '').replace(/^Security\./, '')}>`;
    for (const s of pos) parts.push(s.mandatory ? `[-${s.name}]${tn(s)}` : `[[-${s.name}]${tn(s)}]`);
    for (const s of named) parts.push(s.mandatory ? `-${s.name}${tn(s)}` : `[-${s.name}${tn(s)}]`);
    if (def.shouldProcess) parts.push('[-WhatIf]', '[-Confirm]');
    parts.push('[<CommonParameters>]');
    return parts.join(' ');
  }
  cmdlet({ name: 'Get-Help', module: CORE, synopsis: 'Displays information about PowerShell commands and concepts.',
    params: { Name: { pos: 0 }, Examples: { type: 'switch' }, Detailed: { type: 'switch' }, Full: { type: 'switch' }, Online: { type: 'switch' }, Parameter: {} },
    process(ctx, p) {
      if (!p.Name) {
        ctx.out(['', 'TOPIC', '    Windows PowerShell Help System', '', 'SHORT DESCRIPTION', '    Displays help about Windows PowerShell cmdlets and concepts.', '', 'LONG DESCRIPTION', '    Windows PowerShell Help describes Windows PowerShell cmdlets,', '    functions, scripts, and modules, and explains concepts, including', '    the elements of the Windows PowerShell language.', '', '  EXAMPLES:', '      Get-Help Get-Process     : Displays help about the Get-Process cmdlet.', '      Get-Help Get-*           : Displays a list of commands that begin with "Get-".', '      Get-Command              : Displays all commands available in this session.', ''].join('\n'));
        return;
      }
      let name = p.Name;
      if (PS.aliases[name.toLowerCase()]) name = PS.aliases[name.toLowerCase()];
      if (hasWild(name)) {
        const hits = Object.values(PS.cmdlets).filter(PS.available).filter(d => wild(name, d.name)).sort((a, b) => a.name.localeCompare(b.name));
        ctx.outMany(hits.map(d => psobj('HelpInfoShort', { Name: d.name, Category: 'Cmdlet', Module: d.module, Synopsis: d.synopsis || d.name })));
        return;
      }
      const def = PS.findCmdlet(name);
      if (!def) ctx.throw({ message: `Get-Help could not find ${p.Name} in a help file in this session. To download updated help topics type: "Update-Help". To get help online, search for the help topic in the TechNet library at https:/go.microsoft.com/fwlink/?LinkID=107116.`, category: 'ResourceUnavailable', target: '', exception: 'HelpNotFoundException', id: 'HelpNotFound,Microsoft.PowerShell.Commands.GetHelpCommand' });
      if (p.Online) { WS.ui.msgbox({ title: 'Get-Help', message: 'Online help is not available in the lab simulator.' }); return; }
      const aliases = Object.entries(PS.aliases).filter(([, t]) => t.toLowerCase() === def.name.toLowerCase()).map(([a]) => a);
      const lines = ['', 'NAME', '    ' + def.name, ''];
      if (def.synopsis) lines.push('SYNOPSIS', '    ' + def.synopsis, '');
      lines.push('', 'SYNTAX', '    ' + syntaxOf(def), '', '');
      if (p.Full || p.Detailed || p.Parameter) {
        lines.push('PARAMETERS');
        for (const s of def.specs.filter(x => !p.Parameter || wild(p.Parameter, x.name))) {
          lines.push(`    -${s.name}${s.type === 'switch' ? '' : ' <' + PS.specTypeName(s).replace(/^System\./, '') + '>'}`, '');
          if (p.Full || p.Parameter) lines.push(`        Required?                    ${s.mandatory ? 'true' : 'false'}`, `        Position?                    ${s.pos != null ? s.pos : 'named'}`, `        Accept pipeline input?       ${s.pipe ? 'true (' + (s.pipe === 'value' ? 'ByValue' : s.pipe === 'name' ? 'ByPropertyName' : 'ByValue, ByPropertyName') + ')' : 'false'}`, `        Accept wildcard characters?  false`, '');
        }
        lines.push('    <CommonParameters>', '        This cmdlet supports the common parameters: Verbose, Debug,', '        ErrorAction, ErrorVariable, WarningAction, WarningVariable,', '        OutBuffer, PipelineVariable, and OutVariable. For more information, see', '        about_CommonParameters (https:/go.microsoft.com/fwlink/?LinkID=113216).', '');
      }
      if (aliases.length) lines.push('ALIASES', ...aliases.map(a => '    ' + a), '', '');
      lines.push('REMARKS', '    Get-Help cannot find the Help files for this cmdlet on this computer. It is displaying only partial help.', '        -- To download and install Help files for the module that includes this cmdlet, use Update-Help.', `        -- To view the Help topic for this cmdlet online, type: "Get-Help ${def.name} -Online" or`, '           go to https://go.microsoft.com/fwlink/?LinkID=113332.', '', '');
      ctx.out(lines.join('\n'));
    } });
  view('HelpInfoShort', { table: { columns: [{ label: 'Name', width: 33, value: 'Name' }, { label: 'Category', width: 9, value: 'Category' }, { label: 'Module', width: 33, value: 'Module' }, { label: 'Synopsis', value: 'Synopsis' }] } });
  cmdlet({ name: 'Update-Help', module: CORE, params: { Module: { type: 'string[]', pos: 0 }, Force: { type: 'switch' } },
    async process(ctx) { for (let i = 0; i <= 100; i += 20) { ctx.progress({ activity: 'Updating Help for module Microsoft.PowerShell.Management', status: 'Locating Help Content...', percent: i }); await ctx.sleep(150); } } });
  view('System.Management.Automation.PSModuleInfo', { table: { columns: [{ label: 'ModuleType', width: 10, value: 'ModuleType' }, { label: 'Version', width: 10, value: 'Version' }, { label: 'Name', width: 35, value: 'Name' }, { label: 'ExportedCommands', value: 'ExportedCommands' }] } });
  const moduleAvailable = m => !MODULE_FEATURE[m] || WS.features.isInstalled(MODULE_FEATURE[m]);
  const modObj = m => psobj('System.Management.Automation.PSModuleInfo', { ModuleType: /^Microsoft\.PowerShell\./.test(m) ? 'Manifest' : 'Script', Version: MODULES[m], Name: m, ExportedCommands: Object.values(PS.cmdlets).filter(d => d.module === m).map(d => d.name).sort().slice(0, 6) }, { str: m });
  cmdlet({ name: 'Get-Module', module: CORE, params: { Name: { type: 'string[]', pos: 0 }, ListAvailable: { type: 'switch' } },
    process(ctx, p) {
      const loaded = ctx.session.loadedModules || (ctx.session.loadedModules = new Set(['Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'PSReadline']));
      const names = Object.keys(MODULES).filter(m => m !== CORE && moduleAvailable(m) && (p.ListAvailable || loaded.has(m)));
      for (const m of names.sort()) if (!p.Name || p.Name.some(n => wild(n, m))) ctx.out(modObj(m));
    } });
  cmdlet({ name: 'Import-Module', module: CORE, params: { Name: { type: 'string[]', pos: 0, mandatory: true }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    process(ctx, p) {
      for (const n of p.Name) {
        const m = Object.keys(MODULES).find(x => x.toLowerCase() === n.toLowerCase());
        if (!m || !moduleAvailable(m)) { ctx.error({ message: `The specified module '${n}' was not loaded because no valid module file was found in any module directory.`, category: 'ResourceUnavailable', target: n, exception: 'FileNotFoundException', id: 'Modules_ModuleNotFound,Microsoft.PowerShell.Commands.ImportModuleCommand' }); continue; }
        (ctx.session.loadedModules || (ctx.session.loadedModules = new Set())).add(m);
        if (p.PassThru) ctx.out(modObj(m));
      }
    } });
  cmdlet({ name: 'Remove-Module', module: CORE, params: { Name: { type: 'string[]', pos: 0, mandatory: true } }, process(ctx, p) { for (const n of p.Name) if (ctx.session.loadedModules) ctx.session.loadedModules.delete(n); } });
  cmdlet({ name: 'Get-ExecutionPolicy', module: SEC, params: { List: { type: 'switch' }, Scope: {} },
    process(ctx, p) {
      const pol = WS.sys.view().executionPolicy || 'RemoteSigned';
      const mp = gpExecPolicy('computer'), up = gpExecPolicy('user');
      if (!p.List) { ctx.out(p.Scope ? { machinepolicy: mp, userpolicy: up, localmachine: pol }[String(p.Scope).toLowerCase()] || 'Undefined' : mp !== 'Undefined' ? mp : up !== 'Undefined' ? up : pol); return; }
      for (const [s, v] of [['MachinePolicy', mp], ['UserPolicy', up], ['Process', 'Undefined'], ['CurrentUser', 'Undefined'], ['LocalMachine', pol]]) ctx.out(psobj('System.Management.Automation.PSCustomObject', { Scope: s, ExecutionPolicy: v }));
    } });
  /** "Turn on Script Execution" (Group Policy) gives the MachinePolicy / UserPolicy scopes. */
  function gpExecPolicy(side) { const v = WS.gpo && WS.gpo.effective(side, 'EnableScripts'); return !v ? 'Undefined' : v.state === 'Enabled' ? v.options.ExecutionPolicy : 'Restricted'; }
  cmdlet({ name: 'Set-ExecutionPolicy', module: SEC, shouldProcess: true, params: { ExecutionPolicy: { type: 'enum', pos: 0, mandatory: true, values: ['Unrestricted', 'RemoteSigned', 'AllSigned', 'Restricted', 'Default', 'Bypass', 'Undefined'], enumType: 'Microsoft.PowerShell.ExecutionPolicy' }, Scope: {}, Force: { type: 'switch' } },
    async process(ctx, p) {
      if (!p.Force) {
        const a = await ctx.ask('\nExecution Policy Change', 'The execution policy helps protect you from scripts that you do not trust. Changing the execution policy might expose\nyou to the security risks described in the about_Execution_Policies help topic at\nhttps:/go.microsoft.com/fwlink/?LinkID=135170. Do you want to change the execution policy?', [['Y', 'Yes'], ['A', 'Yes to All'], ['N', 'No'], ['L', 'No to All'], ['S', 'Suspend']], 'N');
        if (!['Y', 'A'].includes(a)) return;
      }
      WS.sys.update({ executionPolicy: p.ExecutionPolicy === 'Default' ? 'RemoteSigned' : p.ExecutionPolicy });
      WS.store.changed('system');
      const mp = gpExecPolicy('computer'), up = gpExecPolicy('user');
      const eff = mp !== 'Undefined' ? mp : up;
      if (eff !== 'Undefined' && eff !== WS.sys.view().executionPolicy) ctx.error({ message: `Windows PowerShell updated your execution policy successfully, but the setting is overridden by a policy defined at a more specific scope.  Due to the override, your shell will retain its current effective execution policy of ${eff}. Type "Get-ExecutionPolicy -List" to view your execution policy settings. For more information please see "Get-Help Set-ExecutionPolicy".`, category: 'PermissionDenied', target: '', exception: 'SecurityException', id: 'ExecutionPolicyOverride,Microsoft.PowerShell.Commands.SetExecutionPolicyCommand' });
    } });
  cmdlet({ name: 'ConvertTo-SecureString', module: SEC, synopsis: 'Converts plain text or encrypted strings to secure strings.',
    params: { String: { pos: 0, mandatory: true, pipe: 'value' }, AsPlainText: { type: 'switch' }, Force: { type: 'switch' }, Key: { type: 'object' } },
    process(ctx, p) {
      if (p.AsPlainText && !p.Force) ctx.throw({ message: 'The system cannot protect plain text input. To suppress this warning and convert the plain text to a SecureString, reissue the command specifying the Force parameter. For more information ,type: get-help ConvertTo-SecureString.', category: 'InvalidArgument', exception: 'ArgumentException', id: 'ImportSecureString_InvalidArgument,Microsoft.PowerShell.Commands.ConvertToSecureStringCommand' });
      if (!p.AsPlainText) {
        const m = /^01000000d08c9ddf(.*)$/i.exec(p.String);
        if (!m) ctx.throw({ message: 'Input string was not in a correct format.', category: 'InvalidArgument', exception: 'FormatException', id: 'ImportSecureString_InvalidArgument,Microsoft.PowerShell.Commands.ConvertToSecureStringCommand' });
        ctx.out(new SecureString(decodeURIComponent(m[1].replace(/(..)/g, '%$1'))));
        return;
      }
      ctx.out(new SecureString(p.String));
    } });
  cmdlet({ name: 'ConvertFrom-SecureString', module: SEC, params: { SecureString: { type: 'securestring', pos: 0, mandatory: true, pipe: 'value' } },
    process(ctx, p) { ctx.out('01000000d08c9ddf' + [...unescape(encodeURIComponent(p.SecureString.value))].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')); } });
  view('System.Management.Automation.PSCredential', { table: { columns: [{ label: 'UserName', width: 30, value: 'UserName' }, { label: 'Password', value: () => 'System.Security.SecureString' }] } });
  cmdlet({ name: 'Get-Credential', module: SEC, params: { UserName: { pos: 0, alias: ['Credential'] }, Message: {} },
    async process(ctx, p) {
      const user = WS.ui.f.text({ value: p.UserName || '' });
      const pw = WS.ui.f.text({ password: true });
      const r = await WS.ui.dialog({ title: 'Windows PowerShell credential request.', width: 380, className: 'w32-dlg',
        content: WS.h('div.w32', WS.h('div', { style: 'margin-bottom:8px' }, p.Message || 'Enter your credentials.'), WS.ui.f.row('User name:', user, { labelWidth: 80 }), WS.ui.f.row('Password:', pw, { labelWidth: 80 })),
        buttons: [{ label: 'OK', primary: true, value: 'ok' }, { label: 'Cancel', cancel: true, value: null }] });
      if (r !== 'ok') ctx.throw({ message: 'Cannot process command because of one or more missing mandatory parameters: Credential.', category: 'InvalidArgument', exception: 'ParameterBindingException', id: 'CouldNotAutoImportMissingMandatoryParameter,Microsoft.PowerShell.Commands.GetCredentialCommand' });
      ctx.out(psobj('System.Management.Automation.PSCredential', { UserName: user.value, Password: new SecureString(pw.value) }, { methods: { GetNetworkCredential() { return psobj('System.Net.NetworkCredential', { UserName: user.value, Password: pw.value, Domain: '' }); } } }));
    } });

  /* ================================================================ services */
  const startTypeOf = s => s.startType;
  function svcObj(s) {
    return psobj('System.ServiceProcess.ServiceController', {
      Name: s.name, RequiredServices: s.dependsOn, CanPauseAndContinue: false, CanShutdown: s.status === 'Running' && s.canStop, CanStop: s.canStop, DisplayName: s.display,
      DependentServices: s.dependents, MachineName: '.', ServiceName: s.name, ServicesDependedOn: s.dependsOn, ServiceHandle: null, Status: s.status,
      ServiceType: WS.services && /svchost/i.test(WS.services.pathOf(s.name)) ? 'Win32ShareProcess' : 'Win32OwnProcess', StartType: startTypeOf(s), Site: null, Container: null,
      // Same service-object descriptor sc.exe sdshow prints; null
      // when the caller has no READ_CONTROL on the service object.
      SecurityDescriptor: (() => { const r = WS.svc.sdshow(s.name); return r && r.ok ? r.sddl : null; })()
    }, { str: 'System.ServiceProcess.ServiceController', methods: {
      async Start() { const r = await WS.svc.start(s.name); if (!r.ok) throw PS.rtError(`Exception calling "Start" with "0" argument(s): "Cannot start service ${s.name} on computer '.'."`, { category: 'NotSpecified', exception: 'MethodInvocationException', id: 'InvalidOperationException' }); },
      async Stop() { const r = await WS.svc.stop(s.name); if (!r.ok) throw PS.rtError(`Exception calling "Stop" with "0" argument(s): "Cannot stop ${s.name} service on computer '.'."`, { category: 'NotSpecified', exception: 'MethodInvocationException', id: 'InvalidOperationException' }); },
      Refresh() {}, WaitForStatus() {}
    } });
  }
  view('System.ServiceProcess.ServiceController', {
    table: { columns: [{ label: 'Status', width: 8, value: 'Status' }, { label: 'Name', width: 18, value: 'Name' }, { label: 'DisplayName', value: 'DisplayName' }] },
    listProps: ['Name', 'DisplayName', 'Status', 'DependentServices', 'ServicesDependedOn', 'CanPauseAndContinue', 'CanShutdown', 'CanStop', 'ServiceType']
  });
  function findServices(ctx, p, verbCls) {
    const out = [];
    if (p.InputObject) return toArray(p.InputObject).map(o => WS.svc.get(getProp(o, 'Name') || toStr(o))).filter(Boolean);
    const list = WS.svc.list();
    for (const n of p.Name || (p.DisplayName ? [] : ['*'])) {
      const hits = list.filter(s => wild(n, s.name) || (!hasWild(n) && s.display.toLowerCase() === n.toLowerCase()));
      if (!hits.length && !hasWild(n)) ctx.error({ message: `Cannot find any service with service name '${n}'.`, category: 'ObjectNotFound', target: n, targetType: 'String', exception: 'ServiceCommandException', id: `NoServiceFoundForGivenName,Microsoft.PowerShell.Commands.${verbCls}Command` });
      out.push(...hits);
    }
    for (const n of p.DisplayName || []) {
      const hits = list.filter(s => wild(n, s.display));
      if (!hits.length && !hasWild(n)) ctx.error({ message: `Cannot find any service with display name '${n}'.`, category: 'ObjectNotFound', target: n, targetType: 'String', exception: 'ServiceCommandException', id: `NoServiceFoundForGivenDisplayName,Microsoft.PowerShell.Commands.${verbCls}Command` });
      out.push(...hits);
    }
    const seen = new Set();
    return out.filter(s => !seen.has(s.name) && seen.add(s.name));
  }
  const svcParams = { Name: { type: 'string[]', pos: 0, pipe: 'both', alias: ['ServiceName'] }, DisplayName: { type: 'string[]' }, InputObject: { type: 'object[]', pipe: 'value', accepts: v => PS.typeName(v) === 'System.ServiceProcess.ServiceController' }, Include: { type: 'string[]' }, Exclude: { type: 'string[]' }, PassThru: { type: 'switch' }, Force: { type: 'switch' } };
  cmdlet({ name: 'Get-Service', module: MGMT, synopsis: 'Gets the services on a local or remote computer.',
    params: { Name: svcParams.Name, DisplayName: svcParams.DisplayName, InputObject: svcParams.InputObject, ComputerName: { type: 'string[]', alias: ['Cn'] }, DependentServices: { type: 'switch', alias: ['DS'] }, RequiredServices: { type: 'switch', alias: ['SDO', 'ServicesDependedOn'] }, Include: svcParams.Include, Exclude: svcParams.Exclude },
    process(ctx, p) {
      if (p.ComputerName && p.ComputerName.length
        && !p.ComputerName.every(c => c.toLowerCase() === WS.sys.name.toLowerCase() || c === '.')) {
        // Remote service query goes through the svcctl RPC interface.
        const target = p.ComputerName[0];
        const identity = ctx.session.identity || WS.session;
        const r = WS.rpcLab ? WS.rpcLab.call({ target,
          uuid: '367abb81-9844-35f1-ad32-98f038001003', version: '2.0',
          protocol: 'ncacn_np', operation: 'EnumServicesStatus', identity })
          : { ok: false, code: 1722, message: 'The RPC server is unavailable.' };
        if (WS.rpcLab) WS.rpcLab.record('get-service-remote', target, r.ok, identity,
          { callId: r.trace && r.trace.id, code: r.ok ? 0 : r.code });
        if (!r.ok) ctx.throw({ message: `Cannot open Service Control Manager on computer '${target}'. This operation might require other privileges. ${r.message}`,
          category: 'PermissionDenied', exception: 'InvalidOperationException',
          id: 'GetServiceError,Microsoft.PowerShell.Commands.GetServiceCommand' });
      }
      const explicitService = [...(p.Name || []), ...(p.DisplayName || [])]
        .some(n => !hasWild(n)) || Boolean(p.InputObject);
      for (const s of findServices(ctx, p, 'GetService')) {
        // Named lookup opens the service object with
        // SERVICE_QUERY_STATUS; enumeration skips services the
        // caller may not query.
        const q = WS.svc.queryStatus(s.name);
        if (!q.ok) {
          if (explicitService) ctx.error({ message: `Cannot open service '${s.name}' on computer '.'. Access is denied.`,
            category: 'PermissionDenied', target: s.name, targetType: 'String',
            exception: 'ServiceCommandException',
            id: 'GetServiceError,Microsoft.PowerShell.Commands.GetServiceCommand' });
          continue;
        }
        if (WS.rpcLab) WS.rpcLab.record('get-service', s.name + '|' + s.status, true,
          ctx.session.identity || WS.session);
        recordQuery(ctx, 'get-service', s.name
          + (p.DependentServices ? '|DependentServices' : '')
          + (p.RequiredServices ? '|RequiredServices' : ''));
        if (WS.remote) WS.remote.record('get-service', s.name + '|' + s.status, true,
          ctx.session.identity || WS.session, {});
        if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('get-service',
          s.name + '|' + s.status, true, ctx.session.identity || WS.session);
        if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('get-service',
          s.name + '|' + s.status, true, ctx.session.identity || WS.session, {});
        if (p.Exclude && p.Exclude.some(x => wild(x, s.name))) continue;
        if (p.DependentServices) { WS.svc.dependents(s.name).forEach(d => ctx.out(svcObj(d))); continue; }
        if (p.RequiredServices) { s.dependsOn.map(n => WS.svc.get(n)).filter(Boolean).forEach(d => ctx.out(svcObj(d))); continue; }
        ctx.out(svcObj(s));
      }
    } });
  const svcFail = (ctx, s, r, verb, cls) => ctx.error({
    message: r.code === 'ServiceHasDependentServices' ? r.error : `Service '${s.display} (${s.name})' cannot be ${verb === 'start' ? 'started' : 'stopped'} due to the following error: ${verb === 'start' ? `Cannot start service ${s.name}` : `Cannot stop ${s.name} service`} on computer '.'.${r.error ? ' ' + r.error : ''}`,
    category: r.code === 'ServiceHasDependentServices' ? 'InvalidOperation' : verb === 'start' ? 'OpenError' : 'CloseError', target: 'System.ServiceProcess.ServiceController', targetType: 'ServiceController', exception: 'ServiceCommandException',
    id: `${r.code === 'ServiceHasDependentServices' ? 'ServiceHasDependentServices' : verb === 'start' ? 'CouldNotStartService' : 'CouldNotStopService'},Microsoft.PowerShell.Commands.${cls}Command` });
  cmdlet({ name: 'Start-Service', module: MGMT, shouldProcess: true, synopsis: 'Starts one or more stopped services.', params: svcParams,
    async process(ctx, p) {
      for (const s of findServices(ctx, p, 'StartService')) {
        if (!(await ctx.confirm('Start-Service', `${s.display} (${s.name})`))) continue;
        const r = await WS.svc.start(s.name);
        if (!r.ok) { svcFail(ctx, s, r, 'start', 'StartService'); continue; }
        if (p.PassThru) ctx.out(svcObj(WS.svc.get(s.name)));
      }
    } });
  cmdlet({ name: 'Stop-Service', module: MGMT, shouldProcess: true, synopsis: 'Stops one or more running services.', params: { ...svcParams, NoWait: { type: 'switch' } },
    async process(ctx, p) {
      for (const s of findServices(ctx, p, 'StopService')) {
        if (!(await ctx.confirm('Stop-Service', `${s.display} (${s.name})`))) continue;
        const r = await WS.svc.stop(s.name, { force: p.Force });
        if (!r.ok) { svcFail(ctx, s, r, 'stop', 'StopService'); continue; }
        if (p.PassThru) ctx.out(svcObj(WS.svc.get(s.name)));
      }
    } });
  cmdlet({ name: 'Restart-Service', module: MGMT, shouldProcess: true, synopsis: 'Stops and then starts one or more services.', params: svcParams,
    async process(ctx, p) {
      for (const s of findServices(ctx, p, 'RestartService')) {
        if (!(await ctx.confirm('Restart-Service', `${s.display} (${s.name})`))) continue;
        if (s.status === 'Running') { const r = await WS.svc.stop(s.name, { force: p.Force }); if (!r.ok) { svcFail(ctx, s, r, 'stop', 'RestartService'); continue; } }
        ctx.warn(`Waiting for service '${s.display} (${s.name})' to start...`);
        const r = await WS.svc.start(s.name);
        if (!r.ok) { svcFail(ctx, s, r, 'start', 'RestartService'); continue; }
        if (p.PassThru) ctx.out(svcObj(WS.svc.get(s.name)));
      }
    } });
  cmdlet({ name: 'Set-Service', module: MGMT, shouldProcess: true, synopsis: 'Starts, stops, and suspends a service, and changes its properties.',
    params: { Name: { pos: 0, pipe: 'both', alias: ['ServiceName', 'SN'] }, InputObject: svcParams.InputObject, DisplayName: {}, Description: {}, StartupType: { type: 'enum', values: ['Automatic', 'AutomaticDelayedStart', 'Manual', 'Disabled', 'Boot', 'System'], enumType: 'System.ServiceProcess.ServiceStartMode', alias: ['StartMode', 'SM', 'ST'] },
      Status: { type: 'enum', values: ['Running', 'Stopped', 'Paused'], enumType: 'System.String' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const name = p.InputObject ? getProp(toArray(p.InputObject)[0], 'Name') : p.Name;
      const s = WS.svc.get(name || '');
      if (!s) { ctx.error({ message: `Service ${name} was not found on computer '.'.`, category: 'ObjectNotFound', target: '.', exception: 'InvalidOperationException', id: 'InvalidOperationException,Microsoft.PowerShell.Commands.SetServiceCommand' }); return; }
      if (!(await ctx.confirm('Set-Service', `${s.display} (${s.name})`))) return;
      if (p.StartupType) { if (['Boot', 'System'].includes(p.StartupType)) ctx.throw({ message: 'The parameter is incorrect.', category: 'InvalidArgument', exception: 'Win32Exception', id: 'CouldNotSetService,Microsoft.PowerShell.Commands.SetServiceCommand' }); const r = WS.svc.setStartup(s.name, p.StartupType); if (!r.ok) ctx.error({ message: `Service '${s.display} (${s.name})' cannot be configured due to the following error: Access is denied`, category: 'PermissionDenied', target: 'System.ServiceProcess.ServiceController', targetType: 'ServiceController', exception: 'ServiceCommandException', id: 'CouldNotSetService,Microsoft.PowerShell.Commands.SetServiceCommand' }); }
      if (p.Status === 'Running') { const r = await WS.svc.start(s.name); if (!r.ok) svcFail(ctx, s, r, 'start', 'SetService'); }
      if (p.Status === 'Stopped') { const r = await WS.svc.stop(s.name); if (!r.ok) ctx.error({ message: `Service '${s.display} (${s.name})' cannot be configured due to the following error: ${r.code === 'ServiceHasDependentServices' ? 'it has dependent services' : 'Access is denied'}`, category: 'PermissionDenied', target: 'System.ServiceProcess.ServiceController', targetType: 'ServiceController', exception: 'ServiceCommandException', id: 'CouldNotStopService,Microsoft.PowerShell.Commands.SetServiceCommand' }); }
      if (p.PassThru) ctx.out(svcObj(WS.svc.get(s.name)));
    } });
  cmdlet({ name: 'New-Service', module: MGMT, params: { Name: { pos: 0, mandatory: true }, BinaryPathName: { pos: 1, mandatory: true } },
    process(ctx) { ctx.error({ message: 'Creating new services is not available in the lab simulator.', category: 'NotImplemented', exception: 'NotSupportedException', id: 'NotSupported,Microsoft.PowerShell.Commands.NewServiceCommand' }); } });

  /* ================================================================ roles and features */
  const FEAT_TYPE = n => n.type;
  function featObj(n) {
    const depth = n.depth + 1;
    const path = []; for (let x = n; x; x = x.parent && WS.catalog.features.get(x.parent)) path.unshift(x.name);
    return psobj('Microsoft.Windows.ServerManager.Commands.Feature', {
      DisplayName: n.name, Name: n.id, Installed: WS.features.isInstalled(n.id), InstallState: WS.features.installState(n.id), FeatureType: FEAT_TYPE(n), Path: path.join('\\'), Depth: depth,
      DependsOn: [], Parent: n.parent, ServerComponentDescriptor: 'ServerComponent_' + n.id.replace(/-/g, '_'), SubFeatures: n.children.map(c => c.id), SystemService: n.services, Notification: [],
      BestPracticesModelId: null, EventQuery: null, PostConfigurationNeeded: !!n.postConfig, AdditionalInfo: { MajorVersion: 10, MinorVersion: 0, NumericId: U.hashStr(n.id) % 1000, InstallName: n.id }, Description: n.desc
    }, { str: n.id });
  }
  view('Microsoft.Windows.ServerManager.Commands.Feature', {
    custom: items => {
      const lines = ['', 'Display Name'.padEnd(55) + ' ' + 'Name'.padEnd(26) + ' ' + 'Install State'.padStart(13), '------------'.padEnd(55) + ' ' + '----'.padEnd(26) + ' ' + '-------------'.padStart(13)];
      for (const f of items) {
        const mark = f.InstallState === 'Installed' ? '[X]' : f.InstallState === 'InstallPending' ? '[X]' : '[ ]';
        const left = ('    '.repeat(f.Depth - 1) + mark + ' ' + f.DisplayName);
        lines.push(`${(left.length > 55 ? left.slice(0, 52) + '...' : left).padEnd(55)} ${f.Name.padEnd(26)} ${f.InstallState.padStart(13)}`.replace(/\s+$/, ''));
      }
      return [...lines, '', ''];
    },
    listProps: ['Name', 'DisplayName', 'Description', 'Installed', 'InstallState', 'FeatureType', 'Path', 'Depth', 'DependsOn', 'Parent', 'ServerComponentDescriptor', 'SubFeatures', 'SystemService', 'Notification', 'BestPracticesModelId', 'EventQuery', 'PostConfigurationNeeded', 'AdditionalInfo']
  });
  view('Microsoft.Windows.ServerManager.Commands.FeatureOperationResult', { table: { columns: [{ label: 'Success', width: 7, value: 'Success' }, { label: 'Restart Needed', width: 14, value: 'RestartNeeded' }, { label: 'Exit Code', width: 14, value: 'ExitCode' }, { label: 'Feature Result', value: o => o.FeatureResult } ] } });
  cmdlet({ name: 'Get-WindowsFeature', module: 'ServerManager', version: '2.0.0.0', cls: 'Microsoft.Windows.ServerManager.Commands.GetWindowsFeatureCommand', synopsis: 'Gets information about Windows Server roles, role services, and features that are available for installation and installed on a specified server.',
    params: { Name: { type: 'string[]', pos: 0, pipe: 'both' }, ComputerName: { alias: ['Cn'] }, Vhd: {}, LogPath: {} },
    process(ctx, p) {
      const all = WS.catalog.features.all();
      const names = p.Name || ['*'];
      for (const n of all) if (names.some(x => wild(x, n.id) || (!hasWild(x) && n.name.toLowerCase() === x.toLowerCase()))) ctx.out(featObj(n));
    } });
  const featResult = n => psobj('Microsoft.Windows.ServerManager.Commands.FeatureResult', { DisplayName: n.name, Name: n.id, Id: U.hashStr(n.id) % 1000, Message: '', RestartNeeded: n.reboot, SkipReason: 'NotSkipped', Success: true }, { str: n.name });
  async function featureOp(ctx, p, install, item) {
    const names = item !== undefined ? [getProp(item, 'Name') || toStr(item)] : p.Name;
    const r0 = install ? WS.features.plan(names, { includeManagementTools: p.IncludeManagementTools, includeAllSubFeature: p.IncludeAllSubFeature }) : null;
    if (r0 && r0.missing.length) ctx.throw({ message: `ArgumentNotValid: The role, role service, or feature name is not valid: '${r0.missing.join("', '")}'. The name was not found.`, category: 'InvalidArgument', target: r0.missing[0], targetType: 'String', exception: 'Exception', id: `NameDoesNotExist,Microsoft.Windows.ServerManager.Commands.${install ? 'Add' : 'Remove'}WindowsFeatureCommand` });
    if (!(await ctx.confirm(install ? 'Install' : 'Uninstall', names.join(', ')))) return;
    const steps = [0, 12, 27, 44, 61, 78, 93];
    for (const pct of steps) { ctx.progress({ activity: install ? 'Start Installation...' : 'Start Removal...', status: `${pct}%`, percent: pct }); await ctx.sleep(220); }
    const r = install ? await WS.features.install(names, { includeManagementTools: p.IncludeManagementTools, includeAllSubFeature: p.IncludeAllSubFeature, restart: p.Restart }) : await WS.features.uninstall(names, { includeManagementTools: p.IncludeManagementTools, restart: p.Restart });
    if (!r.ok) ctx.throw({ message: r.error, category: 'InvalidOperation', target: '', exception: 'Exception', id: `RemoveWindowsFeature,Microsoft.Windows.ServerManager.Commands.${install ? 'Add' : 'Remove'}WindowsFeatureCommand` });
    if (r.restartNeeded === 'Yes') ctx.warn(`You must restart this server to finish the ${install ? 'installation' : 'removal'} process.`);
    ctx.out(psobj('Microsoft.Windows.ServerManager.Commands.FeatureOperationResult', { Success: r.success, RestartNeeded: r.restartNeeded, FeatureResult: (r.featureResult || []).map(featResult), ExitCode: r.exitCode }));
  }
  const featOpParams = { Name: { type: 'string[]', pos: 0, mandatory: true, pipe: 'name' }, InputObject: { type: 'object', pipe: 'value', accepts: v => PS.typeName(v) === 'Microsoft.Windows.ServerManager.Commands.Feature' }, IncludeManagementTools: { type: 'switch' }, Restart: { type: 'switch' }, ComputerName: { alias: ['Cn'] }, LogPath: {}, Source: { type: 'string[]' }, Vhd: {}, Credential: { type: 'object' }, ConfigurationFilePath: {} };
  cmdlet({ name: 'Install-WindowsFeature', module: 'ServerManager', version: '2.0.0.0', cls: 'Microsoft.Windows.ServerManager.Commands.AddWindowsFeatureCommand', shouldProcess: true, synopsis: 'Installs one or more roles, role services, or features on either the local or a specified remote server that is running Windows Server.',
    params: { ...featOpParams, IncludeAllSubFeature: { type: 'switch' } },
    async process(ctx, p, item) { await featureOp(ctx, p, true, item && PS.typeName(item) === 'Microsoft.Windows.ServerManager.Commands.Feature' ? item : undefined); } });
  cmdlet({ name: 'Uninstall-WindowsFeature', module: 'ServerManager', version: '2.0.0.0', cls: 'Microsoft.Windows.ServerManager.Commands.RemoveWindowsFeatureCommand', shouldProcess: true, synopsis: 'Uninstalls specified Windows Server roles, role services, and features from a computer that is running Windows Server.',
    params: { ...featOpParams, Remove: { type: 'switch' } },
    async process(ctx, p, item) { await featureOp(ctx, p, false, item && PS.typeName(item) === 'Microsoft.Windows.ServerManager.Commands.Feature' ? item : undefined); } });

  /* ================================================================ scheduled tasks */
  const TASKMOD = 'ScheduledTasks';
  function taskObj(t) {
    return psobj('MSFT_ScheduledTask', {
      TaskName: t.name, TaskPath: t.path, State: t.state, Author: t.author,
      Description: t.description, Date: new Date(t.registration.date),
      URI: t.path + t.name, Source: WS.sys.name,
      Principal: psobj('MSFT_TaskPrincipal', {
        UserId: t.principal.userId, GroupId: '', LogonType: t.principal.logonType,
        RunLevel: t.principal.runLevel, DisplayName: '', Id: 'Author'
      }),
      Actions: t.actions.map(a => psobj('MSFT_TaskExecAction', {
        Execute: a.execute, Arguments: a.arguments, WorkingDirectory: a.workingDirectory, Id: ''
      })),
      Triggers: t.triggers.map(tr => psobj('MSFT_TaskDailyTrigger', {
        Enabled: tr.enabled, StartBoundary: tr.at, DaysInterval: 1, Id: ''
      })),
      Settings: psobj('MSFT_TaskSettings', {
        Enabled: t.settings.enabled, AllowDemandStart: t.settings.allowDemandStart,
        MultipleInstances: t.settings.multipleInstances, StartWhenAvailable: false,
        ExecutionTimeLimit: 'PT72H', Priority: 7
      })
    }, { str: t.path + t.name });
  }
  view('MSFT_ScheduledTask', {
    table: { columns: [
      { label: 'TaskPath', width: 20, value: 'TaskPath' },
      { label: 'TaskName', width: 24, value: 'TaskName' },
      { label: 'State', value: 'State' }
    ] },
    listProps: ['TaskName', 'TaskPath', 'State', 'Author', 'Description', 'Principal', 'Actions', 'Triggers', 'Settings']
  });
  function findTasks(ctx, p, cls) {
    const path = p.TaskPath ? WS.tasks.normalizePath(p.TaskPath) : null;
    if (p.TaskName) {
      const out = [];
      for (const n of p.TaskName) {
        const hits = WS.tasks.list(path).filter(t => wild(n, t.name));
        if (!hits.length && !hasWild(n)) ctx.error({
          message: `No MSFT_ScheduledTask objects found with property 'TaskName' equal to '${n}'.  Verify the value of the property and retry.`,
          category: 'ObjectNotFound', target: n, exception: 'CimJobException',
          id: `CmdletizationQuery_NotFound_TaskName,Microsoft.PowerShell.Commands.${cls}Command` });
        out.push(...hits);
      }
      return out;
    }
    return WS.tasks.list(path);
  }
  const taskParams = {
    TaskName: { type: 'string[]', pos: 0, pipe: 'name' },
    TaskPath: { type: 'string' },
    InputObject: { type: 'object[]', pipe: 'value', accepts: v => PS.typeName(v) === 'MSFT_ScheduledTask' }
  };
  const taskTargets = (ctx, p, cls) => p.InputObject
    ? toArray(p.InputObject).map(o => WS.tasks.get(getProp(o, 'TaskPath'), getProp(o, 'TaskName'))).filter(Boolean)
    : findTasks(ctx, p, cls);
  const taskFail = (ctx, r, cls) => ctx.error({
    message: r.code === 'AccessDenied' ? 'Access is denied.'
      : r.code === 'Disabled' ? 'The task is disabled.'
      : r.code === 'NotSupported' ? r.error : r.error,
    category: r.code === 'AccessDenied' ? 'PermissionDenied' : 'InvalidOperation',
    target: '', exception: 'CimJobException',
    id: `${r.code},Microsoft.PowerShell.Commands.${cls}Command` });
  cmdlet({ name: 'Get-ScheduledTask', module: TASKMOD, synopsis: 'Gets the task definition object of a scheduled task that is registered on a local computer.',
    params: taskParams,
    process(ctx, p) { for (const t of taskTargets(ctx, p, 'GetScheduledTask')) {
      recordQuery(ctx, 'get-scheduledtask', t.path + t.name);
      if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('get-scheduledtask',
        t.path + t.name, true, ctx.session.identity || WS.session, {});
      ctx.out(taskObj(t)); } } });
  cmdlet({ name: 'Get-ScheduledTaskInfo', module: TASKMOD, synopsis: 'Gets the run-time information for a scheduled task.',
    params: taskParams,
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'GetScheduledTaskInfo')) {
        recordQuery(ctx, 'get-scheduledtaskinfo', t.path + t.name);
        if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('get-scheduledtaskinfo',
          t.path + t.name, true, ctx.session.identity || WS.session, {});
        ctx.out(psobj('MSFT_TaskInfo', {
        LastRunTime: t.lastRunTime ? new Date(t.lastRunTime) : new Date(1999, 10, 30),
        LastTaskResult: t.lastTaskResult,
        NextRunTime: t.nextRunTime ? new Date(t.nextRunTime) : null,
        NumberOfMissedRuns: t.numberOfMissedRuns,
        TaskName: t.name, TaskPath: t.path
      })); }
    } });
  view('MSFT_TaskInfo', { listProps: ['LastRunTime', 'LastTaskResult', 'NextRunTime', 'NumberOfMissedRuns', 'TaskName', 'TaskPath'] });
  cmdlet({ name: 'Start-ScheduledTask', module: TASKMOD, synopsis: 'Starts one or more instances of a scheduled task.',
    params: taskParams,
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'StartScheduledTask')) {
        const r = WS.tasks.run(t.path, t.name, { source: 'powershell' });
        if (!r.ok) taskFail(ctx, r, 'StartScheduledTask');
      }
    } });
  cmdlet({ name: 'Stop-ScheduledTask', module: TASKMOD, synopsis: 'Stops all running instances of a scheduled task.',
    params: taskParams,
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'StopScheduledTask')) {
        const r = WS.tasks.stop(t.path, t.name);
        if (!r.ok && r.code !== 'NotRunning') taskFail(ctx, r, 'StopScheduledTask');
      }
    } });
  cmdlet({ name: 'Enable-ScheduledTask', module: TASKMOD, synopsis: 'Enables a scheduled task.',
    params: taskParams,
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'EnableScheduledTask')) {
        const r = WS.tasks.setEnabled(t.path, t.name, true);
        if (!r.ok) taskFail(ctx, r, 'EnableScheduledTask'); else ctx.out(taskObj(r.task));
      }
    } });
  cmdlet({ name: 'Disable-ScheduledTask', module: TASKMOD, synopsis: 'Disables a scheduled task.',
    params: taskParams,
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'DisableScheduledTask')) {
        const r = WS.tasks.setEnabled(t.path, t.name, false);
        if (!r.ok) taskFail(ctx, r, 'DisableScheduledTask'); else ctx.out(taskObj(r.task));
      }
    } });
  cmdlet({ name: 'Unregister-ScheduledTask', module: TASKMOD, shouldProcess: true, synopsis: 'Unregisters a scheduled task.',
    params: taskParams,
    async process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'UnregisterScheduledTask')) {
        if (!(await ctx.confirm('Unregister-ScheduledTask', t.path + t.name))) continue;
        const r = WS.tasks.remove(t.path, t.name);
        if (!r.ok) taskFail(ctx, r, 'UnregisterScheduledTask');
      }
    } });
  cmdlet({ name: 'New-ScheduledTaskAction', module: TASKMOD, synopsis: 'Creates a scheduled task action.',
    params: { Execute: { pos: 0, mandatory: true }, Argument: {}, WorkingDirectory: {} },
    process(ctx, p) {
      ctx.out(psobj('MSFT_TaskExecAction', {
        Execute: p.Execute, Arguments: p.Argument || '', WorkingDirectory: p.WorkingDirectory || '', Id: ''
      }));
    } });
  cmdlet({ name: 'New-ScheduledTaskTrigger', module: TASKMOD, synopsis: 'Creates a scheduled task trigger object.',
    params: { Daily: { type: 'switch' }, At: {}, Once: { type: 'switch' }, DaysInterval: { type: 'int' } },
    process(ctx, p) {
      const at = p.At instanceof Date
        ? String(p.At.getHours()).padStart(2, '0') + ':' + String(p.At.getMinutes()).padStart(2, '0')
        : String(p.At || '09:00').replace(/^(\d{1,2})(?::(\d{2}))?\s*(am|pm)?$/i,
          (m, h, min, ap) => String((+h % 12) + (/pm/i.test(ap || '') ? 12 : 0)).padStart(2, '0') + ':' + (min || '00'));
      ctx.out(psobj('MSFT_TaskDailyTrigger', { Enabled: true, StartBoundary: at, DaysInterval: p.DaysInterval || 1, Id: '' }));
    } });
  cmdlet({ name: 'New-ScheduledTaskPrincipal', module: TASKMOD, synopsis: 'Creates an object that contains a scheduled task principal.',
    params: { UserId: { pos: 0 }, GroupId: {}, LogonType: { type: 'enum', values: ['None', 'Password', 'S4U', 'Interactive', 'Group', 'ServiceAccount', 'InteractiveOrPassword'] },
      RunLevel: { type: 'enum', values: ['Limited', 'Highest'] } },
    process(ctx, p) {
      ctx.out(psobj('MSFT_TaskPrincipal', {
        UserId: p.UserId || '', GroupId: p.GroupId || '',
        LogonType: p.LogonType || 'Interactive', RunLevel: p.RunLevel || 'Limited',
        DisplayName: '', Id: 'Author'
      }));
    } });
  const actionOf = o => ({
    execute: getProp(o, 'Execute') || '', arguments: getProp(o, 'Arguments') || '',
    workingDirectory: getProp(o, 'WorkingDirectory') || ''
  });
  const triggerOf = o => ({
    type: 'Daily', at: String(getProp(o, 'StartBoundary') || '09:00').slice(0, 5),
    enabled: getProp(o, 'Enabled') !== false
  });
  const principalOf = o => ({
    userId: getProp(o, 'UserId') || '', logonType: getProp(o, 'LogonType') || 'Interactive',
    runLevel: getProp(o, 'RunLevel') || 'Limited'
  });
  cmdlet({ name: 'Register-ScheduledTask', module: TASKMOD, synopsis: 'Registers a scheduled task definition on a local computer.',
    params: { TaskName: { pos: 0, mandatory: true }, TaskPath: { type: 'string' },
      Action: { type: 'object[]' }, Trigger: { type: 'object[]' }, Principal: { type: 'object' },
      Description: {}, Force: { type: 'switch' } },
    process(ctx, p) {
      const r = WS.tasks.register({
        name: p.TaskName, path: p.TaskPath || '\\',
        principal: p.Principal ? principalOf(p.Principal)
          : { userId: WS.sys.name + '\\' + (WS.session ? WS.session.user : ''), logonType: 'Interactive', runLevel: 'Limited' },
        triggers: toArray(p.Trigger || []).map(triggerOf),
        actions: toArray(p.Action || []).map(actionOf),
        description: p.Description || '',
        settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' }
      }, { force: !!p.Force });
      if (!r.ok) { taskFail(ctx, r, 'RegisterScheduledTask'); return; }
      ctx.out(taskObj(r.task));
    } });
  cmdlet({ name: 'Set-ScheduledTask', module: TASKMOD, synopsis: 'Modifies a scheduled task.',
    params: { ...taskParams, Action: { type: 'object[]' }, Trigger: { type: 'object[]' },
      Principal: { type: 'object' }, Description: {} },
    process(ctx, p) {
      for (const t of taskTargets(ctx, p, 'SetScheduledTask')) {
        const patch = {};
        if (p.Action) patch.actions = toArray(p.Action).map(actionOf);
        if (p.Trigger) patch.triggers = toArray(p.Trigger).map(triggerOf);
        if (p.Principal) patch.principal = principalOf(p.Principal);
        if (p.Description != null) patch.description = p.Description;
        const r = WS.tasks.update(t.path, t.name, patch);
        if (!r.ok) taskFail(ctx, r, 'SetScheduledTask'); else ctx.out(taskObj(r.task));
      }
    } });
  cmdlet({ name: 'New-Object', module: UTIL, synopsis: 'Creates an instance of a Microsoft .NET Framework or COM object.',
    params: { TypeName: { pos: 0 }, ComObject: {}, ArgumentList: { type: 'object[]', pos: 1 } },
    process(ctx, p) {
      if (/^byte\[\]$/i.test(String(p.TypeName || ''))) {
        const n = Number((p.ArgumentList || [])[0] || 0);
        ctx.out(Array.from({ length: n }, () => 0));
        return;
      }
      if (/RawSecurityDescriptor$/i.test(String(p.TypeName || ''))) {
        try { ctx.out(WS.fs && ctx.session
          ? (() => { throw new Error('use [System.Security.AccessControl.RawSecurityDescriptor]::new(sddl)'); })()
          : null); } catch (e) { ctx.error({ message: e.message, category: 'NotSpecified',
            exception: 'InvalidOperationException', id: 'NewObject,Microsoft.PowerShell.Commands.NewObjectCommand' }); }
        return;
      }
      if (p.ComObject && /^Schedule\.Service$/i.test(p.ComObject)) {
        const folderObj = path => psobj('System.__ComObject', { Path: path }, {
          str: 'System.__ComObject',
          methods: {
            GetTask(...args) {
              const t = WS.tasks.get(path, toStr(args[0]));
              if (!t) throw new Error('The system cannot find the file specified. (Exception from HRESULT: 0x80070002)');
              return psobj('System.__ComObject', { Name: t.name, Path: t.path + t.name, Enabled: t.settings.enabled, State: t.state }, {
                str: 'System.__ComObject',
                methods: {
                  GetSecurityDescriptor(...args) {
                    if (Number(args[0]) !== 4) throw new Error('Only DACL_SECURITY_INFORMATION (4) is supported.');
                    recordQuery(ctx, 'task-getsecuritydescriptor', t.path + t.name);
                    return WS.tasks.sddl(t.path, t.name);
                  },
                  Run() { const r = WS.tasks.run(t.path, t.name, { source: 'com' }); if (!r.ok) throw new Error(r.error); }
                }
              });
            },
            GetTasks() { return WS.tasks.list(path).map(t => t.name); }
          }
        });
        ctx.out(psobj('System.__ComObject', {}, {
          str: 'System.__ComObject',
          methods: {
            Connect() {},
            GetFolder(...args) { return folderObj(WS.tasks.normalizePath(toStr(args[0] || '\\'))); }
          }
        }));
        return;
      }
      ctx.error({
        message: p.ComObject
          ? `Retrieving the COM class factory for component with CLSID {00000000-0000-0000-0000-000000000000} failed due to the following error: 80040154 Class not registered.`
          : `Cannot find type [${p.TypeName}]: verify that the assembly containing this type is loaded.`,
        category: 'NotSpecified', target: '', exception: 'COMException',
        id: 'NewObjectCOMException,Microsoft.PowerShell.Commands.NewObjectCommand' });
    } });

  /* ================================================================ event logs */
  const LOGNAME = l => WS.evt.logNames().find(x => x.toLowerCase() === String(l).toLowerCase());
  function eventObj(e, log) {
    return psobj('System.Diagnostics.EventLogEntry', { Index: e.record, Time: new Date(e.time), TimeGenerated: new Date(e.time), TimeWritten: new Date(e.time), EntryType: e.level === 'Audit Success' ? 'SuccessAudit' : e.level === 'Audit Failure' ? 'FailureAudit' : e.level, Source: e.source, InstanceID: e.id, EventID: e.id, Message: e.message, Category: e.task, MachineName: e.computer, UserName: e.user === 'N/A' ? null : e.user, Log: log }, { str: 'System.Diagnostics.EventLogEntry' });
  }
  view('System.Diagnostics.EventLogEntry', { table: { columns: [
    { label: 'Index', width: 8, align: 'right', value: 'Index' },
    { label: 'Time', width: 12, value: o => `${U.MONTHS[o.Time.getMonth()].slice(0, 3)} ${U.pad(o.Time.getDate())} ${U.pad(o.Time.getHours())}:${U.pad(o.Time.getMinutes())}` },
    { label: 'EntryType', width: 11, value: 'EntryType' }, { label: 'Source', width: 20, value: 'Source' }, { label: 'InstanceID', width: 12, align: 'right', value: 'InstanceID' },
    { label: 'Message', value: o => String(o.Message).split('\n')[0] }
  ] }, listProps: ['Index', 'EntryType', 'InstanceID', 'Message', 'Category', 'CategoryNumber', 'ReplacementStrings', 'Source', 'TimeGenerated', 'TimeWritten', 'UserName'] });
  view('System.Diagnostics.EventLog', { table: { columns: [{ label: '  Max(K)', width: 8, align: 'right', value: o => o.MaximumKilobytes.toLocaleString('en-US') }, { label: 'Retain', width: 6, align: 'right', value: 'MinimumRetentionDays' }, { label: 'OverflowAction', width: 18, value: 'OverflowAction' }, { label: 'Entries', width: 10, align: 'right', value: o => o.Entries.toLocaleString('en-US') }, { label: 'Log', value: 'Log' }] } });
  /** Classic (Get-EventLog) logs, alphabetically, with the sizes and retention set in Event Viewer or Limit-EventLog. */
  const classicLogs = () => WS.evt.logNames().map(WS.evt.logProps).filter(l => l && l.classic).sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const CLASSIC = l => classicLogs().find(x => x.name.toLowerCase() === String(l).toLowerCase());
  const eventLogObj = l => psobj('System.Diagnostics.EventLog', { Entries: l.entries, Log: l.name, LogDisplayName: l.display, MachineName: '.', MaximumKilobytes: l.maxKB, MinimumRetentionDays: l.minimumRetentionDays, OverflowAction: l.overflowAction, EnableRaisingEvents: false, Source: '' }, { str: l.name });
  cmdlet({ name: 'Get-EventLog', module: MGMT, synopsis: 'Gets the events in an event log, or a list of the event logs, on the local computer or remote computers.',
    params: { LogName: { pos: 0, alias: ['LN'] }, InstanceId: { type: 'long', pos: 1 }, Newest: { type: 'int' }, EntryType: { type: 'enum[]', values: ['Error', 'Information', 'FailureAudit', 'SuccessAudit', 'Warning'], enumType: 'System.String' }, Source: { type: 'string[]' }, Message: {}, After: { type: 'datetime' }, Before: { type: 'datetime' }, List: { type: 'switch' }, ComputerName: { alias: ['Cn'] } },
    process(ctx, p) {
      if (p.List || !p.LogName) {
        for (const l of classicLogs()) ctx.out(eventLogObj(l));
        return;
      }
      const log = LOGNAME(p.LogName);
      if (!log) ctx.throw({ message: `The event log '${p.LogName}' on computer '.' does not exist.`, category: 'NotSpecified', target: '', exception: 'InvalidOperationException', id: 'System.InvalidOperationException,Microsoft.PowerShell.Commands.GetEventLogCommand' });
      let list = WS.evt.list(log);
      if (p.InstanceId != null) list = list.filter(e => e.id === p.InstanceId);
      if (p.EntryType) list = list.filter(e => p.EntryType.includes(e.level === 'Audit Success' ? 'SuccessAudit' : e.level === 'Audit Failure' ? 'FailureAudit' : e.level));
      if (p.Source) list = list.filter(e => p.Source.some(s => wild(s, e.source)));
      if (p.Message) list = list.filter(e => wild(p.Message, e.message));
      if (p.After) list = list.filter(e => new Date(e.time) > p.After);
      if (p.Before) list = list.filter(e => new Date(e.time) < p.Before);
      if (p.Newest) list = list.slice(0, p.Newest);
      if (!list.length && (p.InstanceId != null || p.EntryType || p.Source)) ctx.error({ message: 'No matches found', category: 'ObjectNotFound', target: '', exception: 'ArgumentException', id: 'GetEventLogNoEntriesFound,Microsoft.PowerShell.Commands.GetEventLogCommand' });
      list.forEach(e => ctx.out(eventObj(e, log)));
    } });
  const LEVEL_NUM = { Critical: 1, Error: 2, Warning: 3, Information: 4, Verbose: 5, 'Audit Success': 0, 'Audit Failure': 0 };
  function winEventObj(e, log) {
    const esc = v => String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return psobj('System.Diagnostics.Eventing.Reader.EventLogRecord', { Message: e.message, Id: e.id, Version: 0, Qualifiers: null, Level: LEVEL_NUM[e.level], Task: 0, Opcode: 0, Keywords: e.level.startsWith('Audit') ? -9214364837600034816 : -9223372036854775808, RecordId: e.record, ProviderName: e.source, ProviderId: null, LogName: log, ProcessId: 4, ThreadId: 0, MachineName: e.computer, UserId: null, TimeCreated: new Date(e.time), LevelDisplayName: e.level.startsWith('Audit') ? 'Information' : e.level, OpcodeDisplayName: 'Info', TaskDisplayName: e.task, KeywordsDisplayNames: e.level.startsWith('Audit') ? [e.level] : ['Classic'] }, { str: 'System.Diagnostics.Eventing.Reader.EventLogRecord', methods: {
      // EventLogRecord.ToXml(): System + EventData with the structured
      // fields the audit engine recorded (SubjectUserSid, ObjectName,
      // AccessMask, OldSd/NewSd, ...), as Event Viewer XML view shows.
      ToXml: () => {
        const data = e.data || {};
        const rows = Object.entries(data)
          .map(([k, v]) => `<Data Name='${esc(k)}'>${esc(v)}</Data>`).join('');
        return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>`
          + `<System><Provider Name='${esc(e.source)}' /><EventID>${e.id}</EventID>`
          + `<Level>0</Level><Task>0</Task><Keywords>${e.level === 'Audit Failure' ? '0x8010000000000000' : '0x8020000000000000'}</Keywords>`
          + `<TimeCreated SystemTime='${esc(e.time)}' /><EventRecordID>${e.record}</EventRecordID>`
          + `<Channel>${esc(log)}</Channel><Computer>${esc(e.computer)}</Computer></System>`
          + `<EventData>${rows}</EventData></Event>`;
      }
    } });
  }
  view('System.Diagnostics.Eventing.Reader.EventLogRecord', { table: { groupBy: { label: 'ProviderName', value: o => o.ProviderName }, columns: [{ label: 'TimeCreated', width: 22, value: 'TimeCreated' }, { label: 'Id', width: 10, align: 'right', value: 'Id' }, { label: 'LevelDisplayName', width: 16, value: 'LevelDisplayName' }, { label: 'Message', value: o => String(o.Message).split('\n')[0] }] },
    listProps: ['TimeCreated', 'ProviderName', 'Id', 'Message'] });
  cmdlet({ name: 'Get-WinEvent', module: 'Microsoft.PowerShell.Diagnostics', version: '3.0.0.0', synopsis: 'Gets events from event logs and event tracing log files on local and remote computers.',
    params: { LogName: { type: 'string[]', pos: 0 }, MaxEvents: { type: 'long' }, FilterHashtable: { type: 'hashtable' }, ListLog: { type: 'string[]' }, Oldest: { type: 'switch' }, ProviderName: { type: 'string[]' } },
    process(ctx, p) {
      if (p.ListLog) {
        if (WS.remote) WS.remote.record('get-winevent', p.ListLog.join(','),
          true, ctx.session.identity || WS.session, { listLog: true });
        for (const pat of p.ListLog) {
          const hits = WS.evt.logNames().filter(l => wild(pat, l)).map(WS.evt.logProps);
          if (!hits.length && !hasWild(pat)) ctx.error({ message: `There is not an event log on the localhost computer that matches "${pat}".`, category: 'ObjectNotFound', target: pat, exception: 'Exception', id: 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
          for (const l of hits) ctx.out(psobj('System.Diagnostics.Eventing.Reader.EventLogConfiguration', { FileSize: l.sizeBytes, IsLogFull: false, LastAccessTime: new Date(l.modified), LastWriteTime: new Date(l.modified), OldestRecordNumber: l.entries ? WS.evt.list(l.name).slice(-1)[0].record : 0, RecordCount: l.entries, LogName: l.name, LogType: l.type, LogIsolation: l.name === 'Security' ? 'Custom' : 'Application', IsEnabled: l.enabled, IsClassicLog: l.classic, SecurityDescriptor: 'O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)(A;;0x3;;;IU)(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)', LogFilePath: l.path, MaximumSizeInBytes: l.maxKB * 1024, LogMode: l.logMode, OwningProviderName: '', ProviderNames: [] }, { str: l.name }));
        }
        return;
      }
      let logs = p.LogName || [];
      let ids = null, level = null, start = null, provider = p.ProviderName || null;
      if (p.FilterHashtable) {
        const f = p.FilterHashtable;
        if (f.has('LogName')) logs = toArray(f.get('LogName')).map(toStr);
        if (f.has('Id')) ids = toArray(f.get('Id')).map(Number);
        if (f.has('Level')) level = toArray(f.get('Level')).map(Number);
        if (f.has('StartTime')) start = new Date(f.get('StartTime'));
        if (f.has('ProviderName')) provider = toArray(f.get('ProviderName')).map(toStr);
      }
      if (!logs.length) logs = WS.evt.logNames();
      const out = [];
      for (const l of logs) {
        const log = LOGNAME(l);
        if (!log) { ctx.error({ message: `There is not an event log on the localhost computer that matches "${l}".`, category: 'ObjectNotFound', target: l, exception: 'Exception', id: 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' }); continue; }
        for (const e of WS.evt.list(log)) {
          if (ids && !ids.includes(e.id)) continue;
          if (level && !level.includes(LEVEL_NUM[e.level])) continue;
          if (start && new Date(e.time) < start) continue;
          if (provider && !provider.some(x => wild(x, e.source))) continue;
          out.push(winEventObj(e, log));
        }
      }
      if (WS.remote) WS.remote.record('get-winevent', logs.join(','),
        out.length > 0, ctx.session.identity || WS.session,
        { eventIds: ids || [], count: out.length });
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-winevent',
        (logs.join(',') || '') + '|' + (provider ? provider.join(',') : '') + '|' + (ids ? ids.join(',') : ''),
        ctx.session.identity || WS.session, out.length > 0);
      for (const rec of ['recordSd', 'recordSacl', 'recordInherit'])
        if (WS.fs && WS.fs[rec]) WS.fs[rec]('get-winevent',
          (ids ? ids.join(',') : 'all'), out.length > 0, {}, ctx.session.identity || WS.session);
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('get-winevent',
        (ids ? ids.join(',') : 'all'), out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.sec && WS.sec.recordImpersonation) WS.sec.recordImpersonation('get-winevent',
        (ids ? ids.join(',') : 'all'), out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('get-winevent',
        (ids ? ids.join(',') : 'all'), out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('get-winevent',
        (ids ? ids.join(',') : 'all'), out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId),
          eventData: WS.evt.list('Security').filter(e => (e.id === 4624 || e.id === 4625) && out.some(o => o.RecordId === e.record)).map(e => e.data || {}) });
      if (WS.smbLab) WS.smbLab.record('get-winevent', (ids ? ids.join(',') : 'all'),
        out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.rpcLab) WS.rpcLab.record('get-winevent', (ids ? ids.join(',') : 'all'),
        out.length > 0, ctx.session.identity || WS.session,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      out.sort((a, b) => b.TimeCreated - a.TimeCreated || b.RecordId - a.RecordId);
      if (p.Oldest) out.reverse();
      const sliced = p.MaxEvents ? out.slice(0, p.MaxEvents) : out;
      if (!sliced.length) ctx.error({ message: 'No events were found that match the specified selection criteria.', category: 'ObjectNotFound', target: '', exception: 'Exception', id: 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
      ctx.outMany(sliced);
    } });
  cmdlet({ name: 'Clear-EventLog', module: MGMT, shouldProcess: true, params: { LogName: { type: 'string[]', pos: 0, mandatory: true } },
    async process(ctx, p) { for (const l of p.LogName) { const log = LOGNAME(l); if (!log) { ctx.error({ message: `The Log name "${l}" does not exist in the computer "localhost".`, category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'Microsoft.PowerShell.Commands.ClearEventLogCommand' }); continue; } if (await ctx.confirm('Clear-EventLog', log)) WS.evt.clear(log); } } });
  cmdlet({ name: 'Write-EventLog', module: MGMT, params: { LogName: { pos: 0, mandatory: true }, Source: { pos: 1, mandatory: true }, EventId: { type: 'int', pos: 3, mandatory: true }, EntryType: { values: ['Error', 'Warning', 'Information'], type: 'enum' }, Message: { pos: 4, mandatory: true }, Category: { type: 'int' } },
    process(ctx, p) { const log = LOGNAME(p.LogName); if (!log) ctx.throw({ message: `The Log name "${p.LogName}" does not exist in the computer "localhost".`, category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'Microsoft.PowerShell.Commands.WriteEventLogCommand' }); WS.evt.write(log, { id: p.EventId, source: p.Source, level: p.EntryType || 'Information', message: p.Message, task: p.Category ? `(${p.Category})` : 'None' }); } });
  view('System.Diagnostics.Eventing.Reader.EventLogConfiguration', { table: { columns: [{ label: 'LogMode', width: 9, value: 'LogMode' }, { label: 'MaximumSizeInBytes', width: 18, align: 'right', value: 'MaximumSizeInBytes' }, { label: 'RecordCount', width: 11, align: 'right', value: 'RecordCount' }, { label: 'LogName', value: 'LogName' }] },
    listProps: ['LogName', 'LogType', 'LogMode', 'IsEnabled', 'IsClassicLog', 'LogFilePath', 'MaximumSizeInBytes', 'FileSize', 'RecordCount', 'LastWriteTime'] });
  cmdlet({ name: 'Limit-EventLog', module: MGMT, shouldProcess: true, synopsis: 'Sets the event log properties that limit the size of the event log and the age of its entries.',
    params: { LogName: { type: 'string[]', pos: 0, mandatory: true, alias: ['LN'] }, MaximumSize: { type: 'long' }, OverflowAction: { type: 'enum', values: ['OverwriteAsNeeded', 'OverwriteOlder', 'DoNotOverwrite'], enumType: 'System.Diagnostics.OverflowAction' }, RetentionDays: { type: 'int', alias: ['MRD'] }, ComputerName: { type: 'string[]', alias: ['CN'] } },
    async process(ctx, p) {
      const range = (name, v, min, max) => { if (v != null && (v < min || v > max)) ctx.throw({ message: `Cannot validate argument on parameter '${name}'. The ${v} argument is ${v < min ? 'less than the minimum' : 'greater than the maximum'} allowed range of ${v < min ? min : max}. Supply an argument that is ${v < min ? 'greater than or equal to ' + min : 'less than or equal to ' + max} and then try the command again.`, category: 'InvalidData', target: '', exception: 'ParameterBindingValidationException', id: 'ParameterArgumentValidationError,Microsoft.PowerShell.Commands.LimitEventLogCommand' }); };
      range('MaximumSize', p.MaximumSize, 65536, 4294901760); range('RetentionDays', p.RetentionDays, 1, 365);
      for (const name of p.LogName) {
        const l = CLASSIC(name);
        if (!l) { ctx.error({ message: `The event log '${name}' on computer '.' does not exist.`, category: 'InvalidOperation', target: '', exception: 'InvalidOperationException', id: 'Microsoft.PowerShell.Commands.LimitEventLogCommand' }); continue; }
        if (!(await ctx.confirm('Limit-EventLog', l.name))) continue;
        const o = {};
        if (p.MaximumSize != null) o.maxKB = Math.ceil(p.MaximumSize / 65536) * 64;
        if (p.OverflowAction === 'OverwriteAsNeeded') Object.assign(o, { retention: 'overwrite', retainDays: 0 });
        else if (p.OverflowAction === 'DoNotOverwrite') Object.assign(o, { retention: 'manual', retainDays: 0 });
        else if (p.OverflowAction === 'OverwriteOlder' || p.RetentionDays != null) Object.assign(o, { retention: 'manual', retainDays: p.RetentionDays || l.retainDays || 7 });
        const r = WS.evt.setLogProps(l.name, o);
        if (!r.ok) ctx.error({ message: r.error, category: 'InvalidOperation', target: l.name, exception: 'InvalidOperationException', id: 'Microsoft.PowerShell.Commands.LimitEventLogCommand' });
      }
    } });

  /* ================================================================ computer / system */
  cmdlet({ name: 'Restart-Computer', module: MGMT, shouldProcess: true, synopsis: 'Restarts the operating system on local and remote computers.', params: { ComputerName: { type: 'string[]', pos: 0 }, Force: { type: 'switch' }, Wait: { type: 'switch' } },
    async process(ctx) { if (await ctx.confirm('Restart-Computer', WS.sys.name)) setTimeout(() => WS.shell.restart(), 300); } });
  cmdlet({ name: 'Stop-Computer', module: MGMT, shouldProcess: true, synopsis: 'Stops (shuts down) local and remote computers.', params: { ComputerName: { type: 'string[]', pos: 0 }, Force: { type: 'switch' } },
    async process(ctx) { if (await ctx.confirm('Stop-Computer', WS.sys.name)) setTimeout(() => WS.shell.shutdown(), 300); } });
  cmdlet({ name: 'Rename-Computer', module: MGMT, shouldProcess: true, synopsis: 'Renames a computer.', params: { NewName: { pos: 0, mandatory: true }, Restart: { type: 'switch' }, Force: { type: 'switch' }, PassThru: { type: 'switch' }, DomainCredential: { type: 'object' }, LocalCredential: { type: 'object' } },
    async process(ctx, p) {
      if (!(await ctx.confirm('Rename-Computer', `Name: ${WS.sys.name}`))) return;
      if (p.NewName.toUpperCase() === WS.sys.name.toUpperCase()) ctx.throw({ message: `Skip computer '${WS.sys.name}' with new name '${p.NewName}' because the new name is the same as the current name.`, category: 'InvalidArgument', target: p.NewName, exception: 'InvalidOperationException', id: 'NewNameIsOldName,Microsoft.PowerShell.Commands.RenameComputerCommand' });
      const r = WS.sys.rename(p.NewName);
      if (!r.ok) ctx.throw({ message: `Skip computer '${WS.sys.name}' with new name '${p.NewName}' because the new name is not valid. The new computer name entered is not properly formatted. Standard names may contain letters (a-z, A-Z), numbers (0-9), and hyphens (-), but no spaces or periods (.). The name may not consist entirely of digits, and may not be longer than 63 characters.`, category: 'InvalidArgument', target: p.NewName, exception: 'InvalidOperationException', id: 'InvalidNewName,Microsoft.PowerShell.Commands.RenameComputerCommand' });
      if (p.PassThru) ctx.out(psobj('Microsoft.PowerShell.Commands.RenameComputerChangeInfo', { HasSucceeded: true, OldComputerName: WS.sys.name, NewComputerName: p.NewName.toUpperCase() }));
      if (p.Restart) setTimeout(() => WS.shell.restart(), 300);
      else ctx.warn(`The changes will take effect after you restart the computer ${WS.sys.name}.`);
    } });
  cmdlet({ name: 'Add-Computer', module: MGMT, shouldProcess: true, params: { DomainName: { pos: 0, mandatory: true, alias: ['DN', 'Domain'] }, Credential: { type: 'object' }, Restart: { type: 'switch' }, Force: { type: 'switch' }, OUPath: {} },
    async process(ctx, p) {
      if (WS.sys.isDC()) ctx.throw({ message: `Cannot add computer '${WS.sys.name}' to domain '${p.DomainName}' because it is already a domain controller.`, category: 'InvalidOperation', target: WS.sys.name, exception: 'InvalidOperationException', id: 'AddComputerToSameDomain,Microsoft.PowerShell.Commands.AddComputerCommand' });
      if (p.OUPath) ctx.throw({ message: 'The Domain Join workflow currently places new Computer accounts in the default Computers container; -OUPath is not implemented.', category: 'NotImplemented', target: p.OUPath, exception: 'NotSupportedException', id: 'AddComputerOUPathNotSupported,Microsoft.PowerShell.Commands.AddComputerCommand' });
      if (WS.sys.view().domain && WS.sys.view().domain.toLowerCase() === String(p.DomainName).toLowerCase()) {
        ctx.throw({ message: `The computer '${WS.sys.name}' is already joined to domain '${p.DomainName}'.`, category: 'InvalidOperation', target: WS.sys.name, exception: 'InvalidOperationException', id: 'AddComputerToSameDomain,Microsoft.PowerShell.Commands.AddComputerCommand' });
      }
      if ((!WS.directory.available())) ctx.throw({ message: 'Domain Join requires an active Directory connection.', category: 'ResourceUnavailable', exception: 'InvalidOperationException', id: 'DirectoryRuntimeUnavailable,Microsoft.PowerShell.Commands.AddComputerCommand' });
      const credential = p.Credential;
      const username = credential && credential.UserName;
      const password = credential && credential.Password && credential.Password.value;
      if (typeof username !== 'string' || !username.trim() || typeof password !== 'string' || !password) {
        ctx.throw({ message: 'A domain administrator PSCredential is required. Use Get-Credential and specify -Credential.', category: 'InvalidArgument', exception: 'ParameterBindingException', id: 'MissingDomainCredential,Microsoft.PowerShell.Commands.AddComputerCommand' });
      }
      try {
        const joined = await WS.domain.joinDomain({ domainName: p.DomainName, username, password });
        ctx.out(psobj('Microsoft.PowerShell.Commands.ComputerChangeInfo', {
          HasSucceeded: true, ComputerName: WS.sys.name, Domain: p.DomainName,
          Joined: joined?.joined ? true : true, SecureChannelEstablished: joined?.joined ? !!joined.joined.trustEstablished : true,
          RestartRequired: true, ComputerObjectId: joined?.joined?.computerObjectId || joined?.prepared?.computerObjectId
        }));
        if (p.Restart) setTimeout(() => WS.shell.restart(), 300);
        else ctx.warn(`The computer ${WS.sys.name} was joined to ${p.DomainName}. Restart is required for the domain membership to take effect.`);
      } catch (cause) {
        ctx.throw({ message: cause && cause.message ? cause.message : 'The computer could not join the specified domain.', category: 'OperationStopped', target: WS.sys.name, exception: 'InvalidOperationException', id: 'FailToJoinDomain,Microsoft.PowerShell.Commands.AddComputerCommand' });
      }
    } });
  cmdlet({ name: 'Remove-Computer', module: MGMT, shouldProcess: true, params: { UnjoinDomainCredential: { type: 'object' }, WorkgroupName: { type: 'string', dflt: 'WORKGROUP' }, Restart: { type: 'switch' }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      if (WS.sys.isDC()) ctx.throw({ message: 'A Domain Controller cannot be removed from its own Domain by Remove-Computer.', category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'RemoveDomainController,Microsoft.PowerShell.Commands.RemoveComputerCommand' });
      if (!WS.sys.view().domain) ctx.throw({ message: `The computer '${WS.sys.name}' is not joined to a domain.`, category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'ComputerNotInDomain,Microsoft.PowerShell.Commands.RemoveComputerCommand' });
      if ((!WS.directory.available())) ctx.throw({ message: 'Domain Leave requires an active Directory connection.', category: 'ResourceUnavailable', exception: 'InvalidOperationException', id: 'DirectoryRuntimeUnavailable,Microsoft.PowerShell.Commands.RemoveComputerCommand' });
      const credential = p.UnjoinDomainCredential;
      const username = credential && credential.UserName;
      const password = credential && credential.Password && credential.Password.value;
      if (typeof username !== 'string' || !username.trim() || typeof password !== 'string' || !password) {
        ctx.throw({ message: 'A domain administrator PSCredential is required. Use Get-Credential and specify -UnjoinDomainCredential.', category: 'InvalidArgument', exception: 'ParameterBindingException', id: 'MissingDomainCredential,Microsoft.PowerShell.Commands.RemoveComputerCommand' });
      }
      try {
        const result = await WS.domain.leaveDomain({ username, password, workgroup: p.WorkgroupName });
        if (p.PassThru) ctx.out(psobj('Microsoft.PowerShell.Commands.ComputerChangeInfo', {
          HasSucceeded: true, ComputerName: WS.sys.name, Workgroup: p.WorkgroupName,
          ComputerAccountRetained: !!(result?.left?.computerAccountRetained), RestartRequired: true
        }));
        if (p.Restart) setTimeout(() => WS.shell.restart(), 300);
        else ctx.warn(`The computer ${WS.sys.name} was removed from the domain. Restart is required for the change to take effect.`);
      } catch (cause) {
        ctx.throw({ message: cause && cause.message ? cause.message : 'The computer could not leave the domain.', category: 'OperationStopped', target: WS.sys.name, exception: 'InvalidOperationException', id: 'FailToLeaveDomain,Microsoft.PowerShell.Commands.RemoveComputerCommand' });
      }
    } });
  const tzObj = t => psobj('System.TimeZoneInfo', { Id: t.id, DisplayName: t.display, StandardName: t.id, DaylightName: t.id.replace('Standard', 'Daylight'), BaseUtcOffset: (t.display.match(/UTC([+-]\d\d:\d\d)?/) || [])[1] || '00:00:00', SupportsDaylightSavingTime: !/^(UTC|.*Arizona|.*Saskatchewan)/.test(t.display) }, { str: t.display });
  view('System.TimeZoneInfo', { list: ['Id', 'DisplayName', 'StandardName', 'DaylightName', 'BaseUtcOffset', 'SupportsDaylightSavingTime'] });
  cmdlet({ name: 'Get-TimeZone', module: MGMT, params: { Name: { type: 'string[]', pos: 0 }, Id: { type: 'string[]' }, ListAvailable: { type: 'switch' } },
    process(ctx, p) {
      if (p.ListAvailable || p.Name || p.Id) { WS.sys.timeZones.filter(t => (!p.Name || p.Name.some(n => wild(n, t.id) || wild(n, t.display))) && (!p.Id || p.Id.some(n => wild(n, t.id)))).forEach(t => ctx.out(tzObj(t))); return; }
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-timezone', WS.sys.timeZone().id, ctx.session.identity || WS.session);
      ctx.out(tzObj(WS.sys.timeZone()));
    } });
  cmdlet({ name: 'Set-TimeZone', module: MGMT, shouldProcess: true, params: { Id: { pos: 0 }, Name: {}, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const key = p.Id || p.Name;
      const t = WS.sys.timeZones.find(z => z.id.toLowerCase() === String(key).toLowerCase() || z.display.toLowerCase() === String(key).toLowerCase() || (p.Name && wild(p.Name, z.id)));
      if (!t) ctx.throw({ message: `The time zone ID '${key}' was not found on the local computer.`, category: 'InvalidArgument', target: key, exception: 'TimeZoneNotFoundException', id: 'TimeZoneNotFound,Microsoft.PowerShell.Commands.SetTimeZoneCommand' });
      if (!(await ctx.confirm('Set-TimeZone', t.display))) return;
      WS.sys.setTimeZone(t.id);
      if (p.PassThru) ctx.out(tzObj(t));
    } });
  cmdlet({ name: 'Get-ComputerInfo', module: MGMT, params: { Property: { type: 'string[]', pos: 0 } },
    async process(ctx, p) {
      ctx.progress({ activity: 'Get-ComputerInfo', status: 'Loading computer information', percent: 50 });
      await ctx.sleep(400);
      const s = WS.sys.view(); const inf = WS.sys.info();
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-computerinfo', inf.caption, ctx.session.identity || WS.session);
      const info = psobj('Microsoft.PowerShell.Commands.ComputerInfo', {
        WindowsBuildLabEx: inf.buildNumber + '.1.amd64fre.ge_release.240331-1435', WindowsCurrentVersion: '6.3',
        WindowsEditionId: inf.editionId, WindowsInstallationType: inf.installationType,
        WindowsInstallDateFromRegistry: new Date(s.installDate),
        WindowsProductName: inf.productName, WindowsRegisteredOwner: inf.registeredOwner,
        WindowsSystemRoot: 'C:\\Windows', WindowsVersion: inf.displayVersion,
        BiosManufacturer: inf.biosManufacturer, BiosSMBIOSBIOSVersion: inf.biosVersion,
        CsDNSHostName: s.computerName, CsDomain: s.domain || s.workgroup, CsDomainRole: inf.domainRole,
        CsManufacturer: inf.manufacturer, CsModel: inf.model, CsName: s.computerName,
        CsNumberOfLogicalProcessors: inf.logicalProcessors, CsPartOfDomain: inf.partOfDomain,
        CsTotalPhysicalMemory: inf.totalPhysicalMemory, CsWorkgroup: s.workgroup,
        CsProcessors: [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Processor', { Name: inf.processorName, NumberOfCores: inf.cores, NumberOfLogicalProcessors: inf.logicalProcessors })],
        OsName: inf.caption, OsType: 'WINNT', OsVersion: inf.version, OsBuildNumber: inf.buildNumber,
        OsArchitecture: inf.osArchitecture, OsLanguage: 'en-US',
        OsLastBootUpTime: new Date(s.lastBoot || new Date()),
        OsUptime: s.lastBoot ? Math.max(0, Math.floor((Date.now() - Date.parse(s.lastBoot)) / 1000)) : 0,
        OsProductType: inf.productType === 2 ? 'DomainController' : inf.productType === 3 ? 'Server' : 'WorkStation',
        OsSystemDrive: 'C:', OsWindowsDirectory: 'C:\\Windows', TimeZone: s.timeZone,
        LogonServer: '\\\\' + s.computerName, HyperVisorPresent: inf.hypervisorPresent
      });
      ctx.out(p.Property ? psobj('Selected.Microsoft.PowerShell.Commands.ComputerInfo', Object.fromEntries(Object.keys(info).filter(k => p.Property.some(x => wild(x, k))).map(k => [k, info[k]]))) : info);
    } });
  /* ---------------- processes (WS.proc) ---------------- */
  const K = n => Math.round(n / 1024);
  const procCols = [{ label: 'Handles', width: 7, align: 'right', value: 'Handles' }, { label: 'NPM(K)', width: 7, align: 'right', value: o => K(o.NPM) }, { label: 'PM(K)', width: 8, align: 'right', value: o => K(o.PM) },
    { label: 'WS(K)', width: 10, align: 'right', value: o => K(o.WS) }, { label: 'CPU(s)', width: 10, align: 'right', value: o => (o.CPU == null ? '' : o.CPU.toFixed(2)) }, { label: 'Id', width: 6, align: 'right', value: 'Id' },
    { label: 'SI', width: 3, align: 'right', value: 'SI' }, { label: 'ProcessName', value: 'ProcessName' }];
  view('System.Diagnostics.Process', { table: { columns: procCols }, list: ['Id', 'Handles', 'CPU', 'SI', 'Name'] });
  view('System.Diagnostics.Process#IncludeUserName', { table: { columns: [procCols[0], procCols[3], procCols[4], procCols[5], { label: 'UserName', width: 22, value: 'UserName' }, procCols[7]] }, list: ['Id', 'Handles', 'CPU', 'SI', 'Name', 'UserName'] });
  const isProcObj = v => /^System\.Diagnostics\.Process/.test(PS.typeName(v) || '');
  const procLabel = p => `${p.name} (${p.pid})`;
  function procObj(p, withUser) {
    const lv = WS.proc.live(p);
    const ws = Math.round(lv.memKB * 1024 * (p.key === 'idle' ? 1 : 1.18)), pm = Math.round(lv.memKB * 1024);
    const sys = p.key === 'idle' || p.key === 'system' || p.key === 'registry';
    const pr = p.key === 'idle' ? null : p.priority;
    const props = {
      Name: p.name, Id: p.pid, PriorityClass: p.protected ? null : pr, FileVersion: p.protected || sys ? null : p.version || '10.0.26100.1 (WinBuild.160101.0800)',
      HandleCount: p.handles, WorkingSet: ws, PagedMemorySize: pm, PrivateMemorySize: pm, VirtualMemorySize: 2203318222848 % 4294967296, TotalProcessorTime: p.key === 'idle' ? null : lv.cpuSeconds,
      SI: p.session, Handles: p.handles, VM: 2203318222848 + p.threads * 1048576, WS: ws, PM: pm, NPM: (8 + U.hashStr(p.image) % 40) * 1024,
      Path: p.protected || sys ? null : p.path, Company: p.protected || sys ? null : p.company, CPU: p.key === 'idle' ? null : Math.round(lv.cpuSeconds * 1000) / 1000,
      ProductVersion: p.protected || sys ? null : p.version || '10.0.26100.1', Description: p.protected || sys ? null : p.description, Product: p.protected || sys ? null : (p.company === 'Microsoft Corporation' ? 'Microsoft® Windows® Operating System' : p.description),
      BasePriority: pr ? WS.proc.PRIORITIES[pr].base : 0, HasExited: false, MachineName: '.', MainWindowHandle: p.windows.length ? 65536 + p.pid * 2 : 0, MainWindowTitle: p.windows.length ? p.windows[0].title : '',
      ProcessName: p.name, ProcessorAffinity: p.protected ? null : p.affinity, Responding: p.status !== 'Not responding', SessionId: p.session, StartTime: p.protected || sys ? null : p.started,
      Threads: Array.from({ length: Math.min(p.threads, 64) }, (_, i) => psobj('System.Diagnostics.ProcessThread', { Id: p.pid + 4 * (i + 1) }, { str: 'System.Diagnostics.ProcessThread' })),
      WorkingSet64: ws, PagedMemorySize64: pm, PrivateMemorySize64: pm, VirtualMemorySize64: 2203318222848 + p.threads * 1048576, NonpagedSystemMemorySize64: (8 + U.hashStr(p.image) % 40) * 1024
    };
    if (withUser) props.UserName = sys && p.key !== 'system' ? null : WS.proc.qualifiedUser(p);
    const find = () => WS.proc.get(p.pid);
    const check = r => { if (!r.ok) throw new Error(r.code === 'AccessDenied' ? 'Access is denied' : r.error); };
    return psobj(withUser ? 'System.Diagnostics.Process#IncludeUserName' : 'System.Diagnostics.Process', props, {
      str: `System.Diagnostics.Process (${p.name})`,
      setters: { PriorityClass: v => check(WS.proc.setPriority(p.pid, toStr(v))), ProcessorAffinity: v => check(WS.proc.setAffinity(p.pid, +v)) },
      methods: {
        Kill() { if (!find()) throw new Error('No process is associated with this object.'); check(WS.proc.kill(p.pid, {})); return null; },
        CloseMainWindow() { const q = find(); if (!q || !q.windows.length) return false; WS.proc.kill(p.pid, { force: false }); return true; },
        Refresh() { return null; }, WaitForExit() { return true; }
      } });
  }
  function procList() { return WS.proc.list().sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }) || a.pid - b.pid); }
  const notFoundId = (ctx, id, verb) => ctx.error({ message: `Cannot find a process with the process identifier ${id}.`, category: 'ObjectNotFound', target: id, targetType: 'Int32', exception: 'ProcessCommandException', id: `NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.${verb}ProcessCommand` });
  const notFoundName = (ctx, n, verb) => ctx.error({ message: `Cannot find a process with the name "${n}". Verify the process name and call the cmdlet again.`, category: 'ObjectNotFound', target: n, targetType: 'String', exception: 'ProcessCommandException', id: `NoProcessFoundForGivenName,Microsoft.PowerShell.Commands.${verb}ProcessCommand` });
  /** Processes chosen by -Name / -Id / -InputObject, with the cmdlet's not-found errors. */
  function pickProcs(ctx, p, verb) {
    const all = procList();
    if (p.InputObject) return p.InputObject.map(o => all.find(x => x.pid === o.Id)).filter(Boolean);
    if (p.Id) { const out = []; for (const id of p.Id) { const hit = all.find(x => x.pid === id); if (hit) out.push(hit); else notFoundId(ctx, id, verb); } return out; }
    const out = [];
    for (const n of p.Name || ['*']) {
      const hits = all.filter(x => wild(n, x.name));
      if (!hits.length && !hasWild(n)) notFoundName(ctx, n, verb);
      hits.forEach(h => { if (!out.includes(h)) out.push(h); });
    }
    return out;
  }
  cmdlet({ name: 'Get-Process', module: MGMT, synopsis: 'Gets the processes that are running on the local computer.',
    params: { Name: { type: 'string[]', pos: 0, pipe: 'name', alias: ['ProcessName'] }, Id: { type: 'int[]', pipe: 'name', alias: ['PID'] }, InputObject: { type: 'object[]', pipe: 'value', accepts: isProcObj },
      IncludeUserName: { type: 'switch' }, ComputerName: { type: 'string[]', alias: ['Cn'] }, Module: { type: 'switch' }, FileVersionInfo: { type: 'switch', alias: ['FV', 'FVI'] } },
    process(ctx, p) {
      const picked = pickProcs(ctx, p, 'Get');
      if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('get-process',
        picked.map(q => q.image).join(','), picked.length > 0, ctx.session.identity || WS.session,
        { processes: picked.map(q => ({ pid: q.pid, image: q.image, user: q.user, sessionId: q.session })) });
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('get-process',
        picked.map(q => q.image).join(','), picked.length > 0, ctx.session.identity || WS.session,
        { processes: picked.map(q => ({ pid: q.pid, image: q.image, user: q.user, sessionId: q.session })) });
      if (WS.fs && WS.fs.recordMic) WS.fs.recordMic('get-process',
        picked.map(q => q.image).join(','), picked.length > 0,
        { processes: picked.map(q => ({ pid: q.pid, image: q.image, user: q.user, sessionId: q.session })) });
      for (const q of picked) {
        if (p.FileVersionInfo || p.Module) {
          if (q.protected || !q.path) { ctx.error({ message: `Cannot enumerate the modules of the "${q.name}" process.`, category: 'PermissionDenied', target: `System.Diagnostics.Process (${q.name})`, targetType: 'Process', exception: 'ProcessCommandException', id: 'CouldNotEnumerateModules,Microsoft.PowerShell.Commands.GetProcessCommand' }); continue; }
          ctx.out(psobj('System.Diagnostics.FileVersionInfo', { ProductVersion: q.version || '10.0.26100.1', FileVersion: q.version || '10.0.26100.1 (WinBuild.160101.0800)', FileName: q.path, FileDescription: q.description, CompanyName: q.company }));
          continue;
        }
        ctx.out(procObj(q, p.IncludeUserName));
      }
    } });
  view('System.Diagnostics.FileVersionInfo', { table: { columns: [{ label: 'ProductVersion', width: 16, value: 'ProductVersion' }, { label: 'FileVersion', width: 16, value: o => String(o.FileVersion).slice(0, 16) }, { label: 'FileName', value: 'FileName' }] } });
  cmdlet({ name: 'Stop-Process', module: MGMT, shouldProcess: true, synopsis: 'Stops one or more running processes.',
    params: { Id: { type: 'int[]', pos: 0, pipe: 'name' }, Name: { type: 'string[]', pipe: 'name', alias: ['ProcessName'] }, InputObject: { type: 'object[]', pipe: 'value', accepts: isProcObj }, PassThru: { type: 'switch' }, Force: { type: 'switch' } },
    async process(ctx, p) {
      const me = (WS.session && WS.session.user) || 'Administrator';
      for (const q of pickProcs(ctx, p, 'Stop')) {
        if (!WS.proc.get(q.pid)) continue;
        // a process the current user doesn't own asks first unless -Force (as Stop-Process does)
        const owned = q.user.toLowerCase() === me.toLowerCase();
        const access = WS.proc.canTerminate ? WS.proc.canTerminate(q, { callerIdentity: ctx.session.identity || null }) : { ok: true };
        if (access.ok && !(await ctx.confirm('Stop-Process', procLabel(q), owned || p.Force ? {} : { impact: 'High', query: `Are you sure you want to perform the Stop-Process operation on the following item: ${q.name}(${q.pid})?` }))) continue;
        if (q.pid === 0 || q.key === 'system' || q.key === 'registry' || q.protected) {
          ctx.error({ message: `Cannot stop process "${procLabel(q)}" because of the following error: Access is denied`, category: 'CloseError', target: `System.Diagnostics.Process (${q.name})`, targetType: 'Process', exception: 'ProcessCommandException', id: 'CouldNotStopProcess,Microsoft.PowerShell.Commands.StopProcessCommand' });
          continue;
        }
        const obj = p.PassThru ? procObj(q) : null;
        const r = WS.proc.kill(q.pid, { callerIdentity: ctx.session.identity || null });
        if (!r.ok) { ctx.error({ message: `Cannot stop process "${procLabel(q)}" because of the following error: ${r.error.replace(/\.$/, '')}`, category: 'CloseError', target: `System.Diagnostics.Process (${q.name})`, targetType: 'Process', exception: 'ProcessCommandException', id: 'CouldNotStopProcess,Microsoft.PowerShell.Commands.StopProcessCommand' }); continue; }
        if (obj) { obj.HasExited = true; ctx.out(obj); }
        if (r.crashed) return;
      }
    } });
  cmdlet({ name: 'Start-Process', module: MGMT, synopsis: 'Starts one or more processes on the local computer.',
    params: { FilePath: { type: 'string', pos: 0, mandatory: true, alias: ['PSPath', 'Path'] }, ArgumentList: { type: 'string[]', pos: 1, alias: ['Args'] }, PassThru: { type: 'switch' }, Verb: { type: 'string' },
      WindowStyle: { type: 'string' }, Wait: { type: 'switch' }, NoNewWindow: { type: 'switch' }, WorkingDirectory: { type: 'string' }, Credential: { type: 'object' } },
    async process(ctx, p) {
      const text = p.FilePath + (p.ArgumentList ? ' ' + p.ArgumentList.map(a => (/\s/.test(a) ? `"${a}"` : a)).join(' ') : '');
      const r = WS.term.resolveLaunch(/\s/.test(p.FilePath) && !p.ArgumentList ? `"${p.FilePath}"` : text, ctx.session.cwd);
      if (!r) ctx.throw({ message: 'This command cannot be run due to the error: The system cannot find the file specified.', category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'InvalidOperationException,Microsoft.PowerShell.Commands.StartProcessCommand' });
      if (p.Verb && !/^runas$/i.test(p.Verb))
        ctx.throw({ message: `This command cannot be run due to the error: The specified verb '${p.Verb}' is not supported in the lab simulator.`, category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'InvalidOperationException,Microsoft.PowerShell.Commands.StartProcessCommand' });
      if (p.Verb) {
        // -Verb RunAs: UAC consent (or admin credentials for a standard
        // user), then the new process carries the elevated identity.
        const identity = await WS.sec.requestElevation(r.label || p.FilePath);
        if (!identity)
          ctx.throw({ message: 'This command cannot be run due to the error: The operation was canceled by the user.', category: 'InvalidOperation', exception: 'InvalidOperationException', id: 'InvalidOperationException,Microsoft.PowerShell.Commands.StartProcessCommand' });
        r.args = { ...(r.args || {}), identity };
      }
      r.args = { ...(r.args || {}), parentPid: ctx.session.pid || undefined,
        identity: (r.args && r.args.identity) || ctx.session.identity || undefined };
      if (WS.sec && WS.sec.recordTokenQuery)
        WS.sec.recordTokenQuery('start-process', p.FilePath,
          ctx.session.identity || WS.session);
      const before = new Set(WS.proc.list().map(x => x.pid));
      WS.term.launchResolved(r);
      if (!p.PassThru) return;
      const started = WS.proc.list().filter(x => !before.has(x.pid) && x.kind === 'app' && !x.tab).pop() || WS.proc.list().filter(x => x.appId === r.app).pop();
      if (started) ctx.out(procObj(started));
    } });
  view('System.Management.ManagementObject#root\\cimv2\\Win32_QuickFixEngineering', { table: { columns: [{ label: 'Source', width: 13, value: 'Source' }, { label: 'Description', width: 15, value: 'Description' }, { label: 'HotFixID', width: 11, value: 'HotFixID' }, { label: 'InstalledBy', width: 20, value: 'InstalledBy' }, { label: 'InstalledOn', value: o => U.fmtDate(o.InstalledOn) }] } });
  cmdlet({ name: 'Get-HotFix', module: MGMT, params: { Id: { type: 'string[]', pos: 0 }, Description: { type: 'string[]' } },
    process(ctx, p) {
      // Win32_QuickFixEngineering: CBS-supplied updates only (Microsoft
      // docs); a missing KB is not proof the fix is absent.
      const all = WS.wu.hotfixes();
      const hits = all.filter(x => (!p.Id || p.Id.some(i => wild(i, x.kb))) && (!p.Description || p.Description.some(d => wild(d, x.kind || ''))));
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-hotfix', p.Id ? p.Id.join(',') : 'all', ctx.session.identity || WS.session, hits.length > 0);
      if (p.Id && !hits.length && !p.Id.some(i => /[*?]/.test(i)))
        ctx.error({ message: `Get-HotFix : Cannot find the requested hotfix on the '${WS.sys.name}' computer. Verify the input and Run your command again.`, category: 'ObjectNotFound', target: WS.sys.name, exception: 'ArgumentException', id: 'GetHotFixNoEntriesFound,Microsoft.PowerShell.Commands.GetHotFixCommand' });
      for (const x of hits) ctx.out(psobj('System.Management.ManagementObject#root\\cimv2\\Win32_QuickFixEngineering', { Source: WS.sys.name, Description: x.kind, HotFixID: x.kb, InstalledBy: x.by, InstalledOn: x.installedOn }));
    } });

  cmdlet({ name: 'Join-Path', module: MGMT, synopsis: 'Combines a path and a child path into a single path.',
    params: { Path: { type: 'string', pos: 0, mandatory: true }, ChildPath: { type: 'string[]', pos: 1, mandatory: true } },
    process(ctx, p) {
      let out = p.Path.replace(/\\+$/, '');
      for (const child of p.ChildPath) out += '\\' + String(child).replace(/^\\+/, '');
      recordQuery(ctx, 'join-path', out);
      ctx.out(out);
    } });
  cmdlet({ name: 'Get-AuthenticodeSignature', module: 'Microsoft.PowerShell.Security', synopsis: 'Gets information about the Authenticode signature for a file.',
    params: { FilePath: { type: 'string[]', pos: 0, mandatory: true, alias: ['Path', 'LiteralPath'] } },
    process(ctx, p) {
      for (const fp of p.FilePath) {
        const full = WS.fs.full(fp, ctx.session.cwd);
        const st = WS.fs.stat(fp, ctx.session.cwd);
        if (!st) { ctx.error({ message: `Cannot find path '${full}' because it does not exist.`, category: 'ObjectNotFound', target: full, exception: 'ItemNotFoundException', id: 'PathNotFound,Microsoft.PowerShell.Commands.GetAuthenticodeSignatureCommand' }); continue; }
        // Windows system binaries are catalog/embedded-signed by Microsoft;
        // user-created files carry no signature.
        const signed = /^C:\\Windows\\/i.test(full) && /\.(exe|dll|sys|ocx|cpl|scr|cat)$/i.test(full);
        ctx.out(psobj('System.Management.Automation.Signature', {
          SignerCertificate: signed ? psobj('System.Security.Cryptography.X509Certificates.X509Certificate2',
            { Subject: 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',
              Issuer: 'CN=Microsoft Windows Production PCA 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' },
            { str: '[Subject]\n  CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }) : null,
          TimeStamperCertificate: null,
          Status: signed ? 'Valid' : 'NotSigned',
          StatusMessage: signed ? 'Signature verified.' : 'The file ' + full + ' is not digitally signed.',
          Path: full, SignatureType: signed ? 'Catalog' : 'None', IsOSBinary: signed
        }, { str: full }));
      }
    } });
  view('System.Management.Automation.Signature', { table: { columns: [
    { label: 'SignerCertificate', value: o => o.SignerCertificate ? o.SignerCertificate.Subject : '' },
    { label: 'Status', value: 'Status' }, { label: 'Path', value: 'Path' }] } });
  cmdlet({ name: 'Invoke-CimMethod', module: 'CimCmdlets', synopsis: 'Invokes a method of a CIM class.',
    params: { InputObject: { type: 'object', pipe: 'value' }, ClassName: { type: 'string' },
      MethodName: { type: 'string', mandatory: true }, Arguments: { type: 'object' } },
    process(ctx, p) {
      const pid = p.InputObject && (p.InputObject.ProcessId ?? p.InputObject.Id);
      const proc = pid != null ? WS.proc.get(pid) : null;
      if (!proc) ctx.throw({ message: 'The requested object could not be found.', category: 'ObjectNotFound', exception: 'CimException', id: 'HRESULT 0x80041002,Microsoft.Management.Infrastructure.CimCmdlets.InvokeCimMethodCommand' });
      const token = proc.token || {};
      if (/^GetOwner$/i.test(p.MethodName)) {
        recordQuery(ctx, 'cim-getowner', proc.image + '|' + proc.user);
        const domain = /^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$/i.test(proc.user) ? 'NT AUTHORITY' : WS.sys.name;
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Process#GetOwner',
          { Domain: domain, User: proc.user, ReturnValue: 0 }));
        return;
      }
      if (/^GetOwnerSid$/i.test(p.MethodName)) {
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Process#GetOwnerSid',
          { Sid: token.principalSid || null, ReturnValue: token.principalSid ? 0 : 2 }));
        return;
      }
      if (/^Terminate$/i.test(p.MethodName)) {
        const r = WS.proc.kill(proc.pid, { callerIdentity: ctx.session.identity || null });
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Process#Terminate',
          { ReturnValue: r.ok ? 0 : 2 }));
        return;
      }
      ctx.throw({ message: `Method "${p.MethodName}" is not supported in the lab simulator.`, category: 'NotImplemented', exception: 'NotSupportedException', id: 'MethodNotSupported,Microsoft.Management.Infrastructure.CimCmdlets.InvokeCimMethodCommand' });
    } });
  /* CIM / WMI classes students commonly query */
  const CIM = {
    win32_operatingsystem: () => { const inf = WS.sys.info(); return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_OperatingSystem', { SystemDirectory: 'C:\\Windows\\system32', Organization: '', BuildNumber: inf.buildNumber, RegisteredUser: inf.registeredOwner, SerialNumber: inf.productId, Version: inf.version, Caption: inf.caption, OSArchitecture: inf.osArchitecture, CSName: WS.sys.name, LastBootUpTime: new Date(WS.sys.view().lastBoot || new Date()), LocalDateTime: new Date(), InstallDate: new Date(WS.sys.view().installDate), TotalVisibleMemorySize: inf.totalVisibleMemoryKB, FreePhysicalMemory: 2366512, ProductType: inf.productType })]; },
    win32_computersystem: () => { const inf = WS.sys.info(); if (WS.sam && WS.sam.note) WS.sam.note('cim-computersystem', WS.sys.name, true, { partOfDomain: !!inf.partOfDomain }); return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_ComputerSystem', { Name: WS.sys.name, PrimaryOwnerName: inf.registeredOwner, Domain: WS.sys.view().domain || WS.sys.view().workgroup, TotalPhysicalMemory: inf.totalPhysicalMemory, Model: inf.model, Manufacturer: inf.manufacturer, PartOfDomain: inf.partOfDomain, DomainRole: WS.sys.isDC() ? 5 : (inf.partOfDomain ? (inf.productType === 1 ? 1 : 3) : (inf.productType === 1 ? 0 : 2)), Workgroup: WS.sys.view().workgroup, NumberOfLogicalProcessors: inf.logicalProcessors, NumberOfProcessors: 1, HypervisorPresent: inf.hypervisorPresent })]; },
    win32_logicaldisk: () => [...WS.fs.drives().map(l => { const v = WS.storage.volume(l); return psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogicalDisk', { DeviceID: l + ':', DriveType: 3, ProviderName: null, FreeSpace: v ? v.free : 0, Size: v ? v.size : 0, VolumeName: v ? v.label : '', FileSystem: 'NTFS' }); }), psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogicalDisk', { DeviceID: 'D:', DriveType: 5, ProviderName: null, FreeSpace: null, Size: null, VolumeName: null })],
    win32_bios: () => { const inf = WS.sys.info(); return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_BIOS', { SMBIOSBIOSVersion: inf.biosVersion, Manufacturer: inf.biosManufacturer, Name: inf.biosVersion, SerialNumber: '6587-3459-1201-8879-6125-2187-35', Version: 'VRTUAL - 4001628' })]; },
    win32_processor: () => { const inf = WS.sys.info(); return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Processor', { DeviceID: 'CPU0', Name: inf.processorName, Caption: inf.processorCaption, MaxClockSpeed: inf.maxClockSpeed, SocketDesignation: 'None', Manufacturer: 'GenuineIntel', NumberOfCores: inf.cores, NumberOfLogicalProcessors: inf.logicalProcessors, AddressWidth: 64, DataWidth: 64 })]; },
    win32_process: () => procList().sort((a, b) => a.started - b.started || a.pid - b.pid).map(q => { const lv = WS.proc.live(q); return psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Process', { ProcessId: q.pid, Name: q.key === 'idle' ? 'System Idle Process' : q.image, HandleCount: q.handles, WorkingSetSize: Math.round(lv.memKB * 1208), VirtualSize: 2203318222848 + q.threads * 1048576, ParentProcessId: q.ppid, CommandLine: q.protected || q.key === 'idle' || q.key === 'system' ? null : q.cmdLine || q.path, ExecutablePath: q.protected || q.key === 'idle' || q.key === 'system' ? null : q.path, SessionId: q.session, ThreadCount: q.threads, Priority: q.key === 'idle' ? 0 : WS.proc.PRIORITIES[q.priority].base, CreationDate: q.started, CSName: WS.sys.name, Caption: q.key === 'idle' ? 'System Idle Process' : q.image }); }),
    win32_startupcommand: () => WS.proc.startupApps().map(e => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_StartupCommand', { Command: e.command, User: e.location === 'HKCU' ? `${WS.proc.accountDomain()}\\Administrator` : 'Public', Caption: e.name, Name: e.name, Location: e.location === 'HKCU' ? 'HKU\\S-1-5-21-3623811015-3361044348-30300820-500\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' : e.location === 'Startup' ? 'Startup' : 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', UserSID: e.location === 'HKCU' ? 'S-1-5-21-3623811015-3361044348-30300820-500' : 'Public' })),
    win32_service: () => WS.svc.list().map(s => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Service', { ProcessId: s.status === 'Running' ? WS.proc.pidOfService(s.name) : 0, Name: s.name, StartMode: s.startType === 'Automatic' || s.startType === 'AutomaticDelayedStart' ? 'Auto' : s.startType, DelayedAutoStart: s.startType === 'AutomaticDelayedStart', State: s.status, Status: 'OK', DisplayName: s.display, Description: s.description, PathName: s.path, ServiceType: s.serviceType === 'share' ? 'Share Process' : 'Own Process', StartName: s.logon === 'Local System' ? 'LocalSystem' : s.logon.includes('\\') ? s.logon : 'NT AUTHORITY\\' + s.logon.replace(/ /g, '') })),
    win32_networkadapterconfiguration: () => WS.net.adapters().map(a => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_NetworkAdapterConfiguration', { DHCPEnabled: a.dhcp, IPAddress: [a.ip, a.linkLocal6.replace(/%\d+$/, '')], DefaultIPGateway: a.gateway ? [a.gateway] : null, DNSDomain: a.dnsSuffix || null, ServiceName: 'netvsc', Description: a.description, Index: 1, IPSubnet: [U.prefixToMask(a.prefix), '64'], DNSServerSearchOrder: a.dnsServers, MACAddress: a.mac.replace(/-/g, ':'), IPEnabled: a.enabled })),
    win32_useraccount: () => WS.sam.users().map(u => ({ name: u.name, domain: WS.sys.name, sid: u.sid, disabled: !u.enabled, full: u.fullName })).map(u => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_UserAccount', { AccountType: 512, Caption: `${u.domain}\\${u.name}`, Domain: u.domain, SID: u.sid, FullName: u.full || '', Name: u.name, Disabled: u.disabled })),
    win32_deviceguard: () => { const st = WS.sec && WS.sec.lsaState ? WS.sec.lsaState() : null;
      const prot = st ? st.protection : {};
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('deviceguard-query', 'Win32_DeviceGuard', true,
        WS.session, { protection: prot });
      return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DeviceGuard/Win32_DeviceGuard',
        { VirtualizationBasedSecurityStatus: prot.virtualizationBasedSecurityStatus ?? 0,
          SecurityServicesConfigured: prot.credentialGuardConfigured || [0],
          SecurityServicesRunning: prot.credentialGuardRunning || [0],
          AvailableSecurityProperties: [0], RequiredSecurityProperties: [0],
          CodeIntegrityPolicyEnforcementStatus: 0, UsermodeCodeIntegrityPolicyEnforcementStatus: 0 })]; },
    win32_logonsession: () => (WS.sec && WS.sec.cimLogonSessions ? WS.sec.cimLogonSessions() : [])
      .map(c => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogonSession', c)),
    win32_loggedonuser: () => (WS.sec && WS.sec.cimLogonSessions ? WS.sec.cimLogonSessions() : [])
      .map(c => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LoggedOnUser', {
        Antecedent: 'Win32_Account.Domain="' + WS.sys.name + '",Name="' + c.UserName + '"',
        Dependent: 'Win32_LogonSession.LogonId="' + c.LogonId + '"',
        UserName: c.UserName, UserSid: c.UserSid, LogonId: c.LogonId, LogonType: c.LogonType })),
    win32_tsgeneralsetting: () => { const cfg = WS.remote ? WS.remote.config() : { rdp: {} };
      if (WS.remote) WS.remote.record('get-ciminstance', 'Win32_TSGeneralSetting', true, WS.session, { userAuthenticationRequired: cfg.rdp.nla === false ? 0 : 1 });
      return [psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/TerminalServices/Win32_TSGeneralSetting',
        { TerminalName: 'RDP-tcp', UserAuthenticationRequired: cfg.rdp.nla === false ? 0 : 1,
          SecurityLayer: cfg.rdp.securityLayer ?? 2, Caption: 'RDP-tcp' })]; },
    win32_share: () => WS.smb.shares().map(s => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Share', { Name: s.name, Path: s.path, Description: s.description }))
  };
  const cimView = cols => ({ table: { columns: cols.map(c => (typeof c === 'string' ? { label: c, value: c } : c)) } });
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_OperatingSystem', cimView(['SystemDirectory', 'Organization', 'BuildNumber', 'RegisteredUser', 'SerialNumber', 'Version']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_ComputerSystem', cimView(['Name', 'PrimaryOwnerName', 'Domain', 'TotalPhysicalMemory', 'Model', 'Manufacturer']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogicalDisk', cimView(['DeviceID', 'DriveType', 'ProviderName', 'VolumeName', 'Size', 'FreeSpace']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Service', cimView(['ProcessId', 'Name', 'StartMode', 'State', 'Status', 'ExitCode']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Process', cimView(['ProcessId', 'Name', 'HandleCount', 'WorkingSetSize', 'VirtualSize']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_StartupCommand', cimView(['Command', 'User', 'Caption']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_NetworkAdapterConfiguration', cimView(['ServiceName', 'DHCPEnabled', 'Index', 'Description']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_UserAccount', cimView(['Name', 'Caption', 'AccountType', 'SID', 'Domain']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_BIOS', { list: ['SMBIOSBIOSVersion', 'Manufacturer', 'Name', 'SerialNumber', 'Version'] });
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogonSession', cimView(['LogonId', 'LogonType', 'StartTime', 'AuthenticationPackage']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LoggedOnUser', cimView(['Antecedent', 'Dependent']));
  view('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Processor', cimView(['DeviceID', 'Name', 'Caption', 'MaxClockSpeed', 'SocketDesignation', 'Manufacturer']));
  const cimCmd = (name, module, cls) => cmdlet({ name, module, cls, params: { ClassName: { pos: 0, mandatory: true, alias: ['Class'] }, Filter: {}, Property: { type: 'string[]' }, ComputerName: { type: 'string[]' }, Namespace: {}, CimSession: { type: 'object' } },
    process(ctx, p) {
      if ((p.ClassName.toLowerCase() === 'win32_useraccount')
        && (WS.sys.isDC() || p.ComputerName != null)) {
        ctx.throw({ message: 'Hosted domain or remote Win32_UserAccount queries are not implemented. Use Get-ADUser for Host directory queries.',
          category: 'NotImplemented', target: p.ClassName, exception: 'NotSupportedException', id: 'DIRECTORY_NOT_SUPPORTED,' + cls });
      }
      const f = CIM[p.ClassName.toLowerCase()];
      if (!f) {
        if (name === 'Get-WmiObject') ctx.throw({ message: 'Invalid class "' + p.ClassName + '"', category: 'InvalidType', target: '', exception: 'ManagementException', id: 'GetWMIManagementException,Microsoft.PowerShell.Commands.GetWmiObjectCommand' });
        ctx.throw({ message: 'Invalid class ', category: 'MetadataError', target: `root\\cimv2:${p.ClassName}`, targetType: 'String', exception: 'CimException', id: 'HRESULT 0x80041010,Microsoft.Management.Infrastructure.CimCmdlets.GetCimInstanceCommand' });
      }
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-ciminstance', p.ClassName + (p.Filter ? '|' + p.Filter : ''), ctx.session.identity || WS.session);
      if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('get-ciminstance',
        p.ClassName + (p.Filter ? '|' + p.Filter : ''), true, ctx.session.identity || WS.session);
      if (WS.sec && WS.sec.recordImpersonation) WS.sec.recordImpersonation('get-ciminstance',
        p.ClassName + (p.Filter ? '|' + p.Filter : ''), true, ctx.session.identity || WS.session, {});
      if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('get-ciminstance',
        p.ClassName + (p.Filter ? '|' + p.Filter : ''), true, ctx.session.identity || WS.session, {});
      if (WS.sec && WS.sec.recordLogonType) WS.sec.recordLogonType('get-ciminstance',
        p.ClassName + (p.Filter ? '|' + p.Filter : ''), true, ctx.session.identity || WS.session, {});
      // Remote CIM/WMI: DCOM transport through the RPC registry, or
      // an explicit CIM session (DCOM or WS-Man) created earlier.
      const remoteComputer = p.ComputerName && p.ComputerName[0]
        && p.ComputerName[0].toLowerCase() !== WS.sys.name.toLowerCase()
        ? p.ComputerName[0] : (p.ComputerName && p.ComputerName[0] ? p.ComputerName[0] : null);
      if (p.CimSession || remoteComputer) {
        if (!/win32_operatingsystem/i.test(p.ClassName) || !WS.rpcLab) {
          ctx.throw({ message: 'Remote CIM queries for this class are not implemented in WinLab.',
            category: 'NotImplemented', exception: 'NotSupportedException',
            id: 'NotSupported,' + cls });
        }
        const identity = ctx.session.identity || WS.session;
        let result;
        if (p.CimSession) {
          const sid = p.CimSession.__cimSessionId != null ? p.CimSession.__cimSessionId : p.CimSession.Id;
          const r = WS.rpcLab.cim.query(sid, identity);
          if (!r.ok) ctx.throw({ message: r.message, category: 'InvalidOperation',
            exception: 'CimException', id: 'HRESULT 0x800706ba,' + cls });
          result = r.result;
        } else {
          const r = WS.rpcLab.call({ target: remoteComputer,
            uuid: 'f309ad18-d86a-11d0-a075-00c04fb68820', version: '0.0',
            operation: 'Win32_OperatingSystem', identity });
          WS.rpcLab.record(name.toLowerCase() + '-remote', remoteComputer, r.ok, identity,
            { callId: r.trace.id, code: r.ok ? 0 : r.code });
          if (!r.ok) ctx.throw({ message: 'The RPC server is unavailable. (Exception from HRESULT: 0x800706BA)',
            category: 'InvalidOperation', exception: 'COMException',
            id: 'GetWMICOMException,' + cls });
          result = r.result;
        }
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_OperatingSystem',
          { CSName: result.CSName, Caption: result.Caption, Version: result.Version,
            BuildNumber: result.BuildNumber || '' }));
        return;
      }
      if (WS.remote) WS.remote.record('get-ciminstance',
        p.ClassName + (p.Filter ? '|' + p.Filter : ''), true, ctx.session.identity || WS.session, {});
      let items = f();
      if (p.Filter) { const m = p.Filter.match(/^\s*(\w+)\s*=\s*['"]?([^'"]*)['"]?\s*$/); if (m) items = items.filter(o => toStr(getProp(o, m[1])).toLowerCase() === m[2].toLowerCase()); }
      ctx.outMany(items);
    } });
  cimCmd('Get-CimInstance', 'CimCmdlets', 'Microsoft.Management.Infrastructure.CimCmdlets.GetCimInstanceCommand');
  cimCmd('Get-WmiObject', MGMT, 'Microsoft.PowerShell.Commands.GetWmiObjectCommand');
  PS.aliases.gwmi = 'Get-WmiObject';
  PS.aliases.gcim = 'Get-CimInstance';
  cmdlet({ name: 'New-CimSessionOption', module: 'CimCmdlets',
    params: { Protocol: { type: 'enum', values: ['Dcom', 'Wsman'] } },
    process(ctx, p) {
      ctx.out(psobj('Microsoft.Management.Infrastructure.Options.CimSessionOptions',
        { Protocol: p.Protocol || 'Wsman', __cimProtocol: p.Protocol || 'Wsman' }));
    } });
  cmdlet({ name: 'New-CimSession', module: 'CimCmdlets',
    params: { ComputerName: { pos: 0 }, SessionOption: { type: 'object' } },
    process(ctx, p) {
      const protocol = p.SessionOption && (p.SessionOption.__cimProtocol || p.SessionOption.Protocol) || 'Wsman';
      const r = WS.rpcLab ? WS.rpcLab.cim.newSession({ computer: p.ComputerName || WS.sys.name,
        protocol, identity: ctx.session.identity || WS.session })
        : { ok: false, message: 'CIM sessions are not available.' };
      if (!r.ok) ctx.throw({ message: r.message, category: 'InvalidOperation',
        exception: 'CimException', id: 'HRESULT 0x800706ba,Microsoft.Management.Infrastructure.CimCmdlets.NewCimSessionCommand' });
      ctx.out(psobj('Microsoft.Management.Infrastructure.CimSession',
        { Id: r.session.id, ComputerName: r.session.computer, Protocol: r.session.protocol,
          __cimSessionId: r.session.id }));
    } });
  cmdlet({ name: 'Remove-CimSession', module: 'CimCmdlets',
    params: { CimSession: { pos: 0, type: 'object', pipe: 'value' } },
    process(ctx, p) {
      const sid = p.CimSession && (p.CimSession.__cimSessionId != null
        ? p.CimSession.__cimSessionId : p.CimSession.Id);
      if (WS.rpcLab) WS.rpcLab.cim.removeSession(sid, ctx.session.identity || WS.session);
    } });
  cmdlet({ name: 'Get-CimSession', module: 'CimCmdlets', params: {},
    process(ctx) {
      const rows = WS.rpcLab ? WS.rpcLab.cim.sessions().filter(x => x.state === 'Connected') : [];
      ctx.outMany(rows.map(x => psobj('Microsoft.Management.Infrastructure.CimSession',
        { Id: x.id, ComputerName: x.computer, Protocol: x.protocol, __cimSessionId: x.id })));
    } });
  cmdlet({ name: 'Get-CimAssociatedInstance', module: 'CimCmdlets',
    params: { InputObject: { type: 'object', pipe: 'value', mandatory: true },
      Association: { type: 'string' }, ResultClassName: { type: 'string' } },
    process(ctx, p) {
      const input = p.InputObject || {};
      const assoc = String(p.Association || p.ResultClassName || '');
      if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession('get-cimassociatedinstance',
        assoc, true, ctx.session.identity || WS.session, { logonId: input.LogonId || null });
      if (/Win32_LoggedOnUser/i.test(assoc) && input.LogonId != null) {
        const rows = CIM.win32_loggedonuser().filter(r => String(r.LogonId) === String(input.LogonId));
        ctx.outMany(rows.map(r => psobj('Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_Account', {
          Caption: WS.sys.name + '\\' + r.UserName, Domain: WS.sys.name, Name: r.UserName,
          SID: r.UserSid, LogonId: r.LogonId })));
        return;
      }
      ctx.throw({ message: 'The association "' + assoc + '" is not supported in the lab simulator.',
        category: 'NotImplemented', exception: 'NotSupportedException',
        id: 'AssociationNotSupported,Microsoft.Management.Infrastructure.CimCmdlets.GetCimAssociatedInstanceCommand' });
    } });
  cmdlet({ name: 'Get-CimClass', module: 'CimCmdlets', params: { ClassName: { pos: 0 }, Namespace: {} },
    process(ctx, p) {
      const names = Object.keys(CIM);
      const hits = p.ClassName ? names.filter(n => wild(p.ClassName, n)) : names;
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-cimclass', p.ClassName || 'all', ctx.session.identity || WS.session, hits.length > 0);
      if (p.ClassName && !hits.length && !/[*?]/.test(p.ClassName))
        ctx.throw({ message: 'Invalid class ', category: 'MetadataError', target: `root\\cimv2:${p.ClassName}`, targetType: 'String', exception: 'CimException', id: 'HRESULT 0x80041010,Microsoft.Management.Infrastructure.CimCmdlets.GetCimClassCommand' });
      for (const n of hits) {
        const sample = CIM[n]()[0] || {};
        const props = Object.keys(sample).filter(k => !k.startsWith('__')).map(k =>
          psobj('Microsoft.Management.Infrastructure.CimPropertyDeclaration', { Name: k, CimType: typeof sample[k] === 'number' ? 'UInt64' : typeof sample[k] === 'boolean' ? 'Boolean' : 'String' }));
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimClass#root/cimv2/' + n,
          { CimClassName: n.replace(/(^|_)(\w)/g, (m, a, b) => (a ? '_' : '') + b.toUpperCase()).replace('Win32', 'Win32'),
            CimClassProperties: props, CimClassMethods: [] },
          { str: 'root/cimv2:' + n }));
      }
    } });
  view('Microsoft.Management.Infrastructure.CimClass#root/cimv2/win32_logicaldisk', { table: { columns: [
    { label: 'NameSpace', value: () => 'ROOT/cimv2' }, { label: 'CimClassName', value: 'CimClassName' },
    { label: 'CimClassMethods', value: () => '{}' }, { label: 'CimClassProperties', value: o => '{' + o.CimClassProperties.map(x => x.Name).join(', ') + '}' }] } });
  cmdlet({ name: 'Enable-PSRemoting', module: CORE, shouldProcess: true, params: { Force: { type: 'switch' }, SkipNetworkProfileCheck: { type: 'switch' } },
    process(ctx) {
      WS.svc.setStartup('WinRM', 'Automatic'); WS.svc.start('WinRM');
      WS.sys.update({ remoteMgmt: true }); WS.store.changed('system');
      if (WS.remote) { const cfg = WS.remote.config(); WS.remote.updateConfig({ winrm: { ...cfg.winrm, listeners: cfg.winrm.listeners.map(l => l.transport === 'HTTP' ? { ...l, enabled: true } : l) } }); }
      if (WS.fw) WS.fw.setGroupEnabled('Windows Remote Management', true);
      if (WS.remote) WS.remote.record('enable-psremoting', WS.sys.name, true, ctx.session.identity || WS.session, {});
      ctx.host('WinRM is already set up to receive requests on this computer.\nWinRM is already set up for remote management on this computer.\n');
    } });
  cmdlet({ name: 'Test-WSMan', module: 'Microsoft.WSMan.Management',
    params: { ComputerName: { pos: 0 }, UseSSL: { type: 'switch' },
      Authentication: {}, Credential: { type: 'object' }, Port: { type: 'int' } },
    async process(ctx, p) {
      const target = p.ComputerName || WS.sys.name;
      const fail = message => ctx.throw({ message, category: 'InvalidOperation',
        exception: 'InvalidOperationException',
        id: 'WsManError,Microsoft.WSMan.Management.TestWSManCommand' });
      if (target.toLowerCase() === WS.sys.name.toLowerCase()) {
        if (!WS.svc.isRunning('WinRM')) return fail('The client cannot connect to the destination specified in the request. Verify that the service on the destination is running and is accepting requests.');
        if (WS.remote) WS.remote.record('test-wsman', target, true, ctx.session.identity || WS.session, { authenticated: !!p.Credential });
        ctx.out(psobj('System.Xml.XmlElement', { wsmid: 'http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd', ProtocolVersion: 'http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd', ProductVendor: 'Microsoft Corporation', ProductVersion: 'OS: 10.0.26100 SP: 0.0 Stack: 3.0' }));
        return;
      }
      let username = null, password = '';
      if (p.Credential && typeof p.Credential === 'object') {
        username = getProp(p.Credential, 'UserName');
        try { const net = p.Credential.__methods.GetNetworkCredential(); password = net.Password; } catch (e) { password = ''; }
      }
      const r = await WS.remote.client.request({ kind: 'winrm-identify', target,
        username, password, useSsl: !!p.UseSSL });
      if (WS.remote) WS.remote.record('test-wsman', target, !!r.ok,
        ctx.session.identity || WS.session,
        { authenticated: !!username, code: r.code || null, stage: r.stage || null });
      if (!r.ok) return fail('The client cannot connect to the destination specified in the request. ' + (r.message || ''));
      ctx.out(psobj('System.Xml.XmlElement', { wsmid: 'http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd', ProtocolVersion: r.protocolVersion, ProductVendor: r.productVendor, ProductVersion: r.productVersion }));
    } });

  PS.helpers = Object.assign(PS.helpers || {}, { itemObj, svcObj, featObj, fsError, expandPaths, wild, hasWild, selectProps });
})();
