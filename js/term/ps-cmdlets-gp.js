/* PowerShell GroupPolicy module (installed with Group Policy Management, feature GPMC): GPOs, links, inheritance,
 * permissions, registry-based settings, reports, backups, Starter GPOs, Invoke-GPUpdate and Get-GPResultantSetOfPolicy.
 * Everything goes through WS.gpo, so GPMC and the Group Policy Management Editor show the same objects. */
(function () {
  'use strict';
  const WS = window.WS;
  const PS = WS.ps;
  const { psobj, toStr } = PS;
  const { wild, hasWild } = PS.helpers;
  const G = WS.gpo;
  const MOD = 'GroupPolicy';
  const cls = n => 'Microsoft.GroupPolicy.Commands.' + n.replace('-', '') + 'Command';
  const hostedCommands = {
    async 'Get-GPO'(ctx, p) {
      const { entries } = await hostedInventory(p);
      if (!p.All && p.Name == null && p.Guid == null) throw new Error('Specify -Name, -Guid or -All.');
      if (!entries.length && !p.All) throw new Error('Group Policy Object not found.');
      for (const entry of entries) ctx.out(hostedGpoObject(entry));
    },
    async 'New-GPO'(ctx, p) {
      if (p.Comment || p.StarterGpoName || p.StarterGpoGuid) throw new Error('Hosted GPO creation does not support comments or starter templates.');
      if (!await ctx.confirm('New-GPO', p.Name)) return;
      const { directoryRevision } = await WS.directory.domain();
      await WS.directory.createGpo({ displayName: toStr(p.Name) }, directoryRevision);
      const { entries } = await hostedInventory(p);
      for (const entry of entries) ctx.out(hostedGpoObject(entry));
    },
    async 'Remove-GPO'(ctx, p) {
      if (p.KeepLinks) throw new Error('Hosted GPO deletion removes its links.');
      const { entries, revision } = await hostedInventory(p);
      const entry = singleHostedGpo(entries);
      if (await ctx.confirm('Remove-GPO', hostedGpoName(entry))) await WS.directory.deleteGpo(entry.object.id, revision);
    },
    async 'Get-GPInheritance'(ctx, p) {
      const { scope } = await hostedScope(p.Target);
      const { entries } = await hostedInventory({});
      const links = entries.flatMap(entry => entry.links.filter(link => link.sourceObject?.id === scope.id)
        .map(link => ({ DisplayName: hostedGpoName(entry), GpoId: bare(entry.object.rdnValue), ...link })));
      ctx.out(psobj('Microsoft.GroupPolicy.Som', {
        Path: scope.distinguishedName,
        GpoInheritanceBlocked: ((WS.directory.attribute(scope, 'gPOptions')[0] ?? 0) & 1) !== 0,
        GpoLinks: links.sort((a, b) => a.order - b.order)
      }));
    },
    async 'Set-GPInheritance'(ctx, p) {
      const { scope, revision } = await hostedScope(p.Target);
      if (!await ctx.confirm(ctx.name, scope.distinguishedName)) return;
      await WS.directory.setGpoBlockInheritance(scope.id, /^(true|yes)$/i.test(toStr(p.IsBlocked)), revision);
      await hostedCommands['Get-GPInheritance'](ctx, p);
    },
    async 'Copy-GPO'(ctx, p) {
      if (p.CopyAcl || p.SourceDomain || p.TargetDomain) throw new Error('Hosted GPO copy is limited to the bound domain and retains the new object ACL.');
      const { entries, revision } = await hostedInventory({ Name: p.SourceName, Guid: p.SourceGuid });
      const entry = singleHostedGpo(entries);
      if (!await ctx.confirm(ctx.name, hostedGpoName(entry))) return;
      await WS.directory.copyGpo({ sourceGpoObjectId: entry.object.id, displayName: toStr(p.TargetName) }, revision);
      const copy = await hostedInventory({ Name: p.TargetName });
      ctx.out(hostedGpoObject(singleHostedGpo(copy.entries)));
    },
    async 'Rename-GPO'(ctx, p) {
      const { entries, revision } = await hostedInventory(p);
      const entry = singleHostedGpo(entries);
      if (!await ctx.confirm(ctx.name, hostedGpoName(entry))) return;
      await WS.directory.update(entry.object.id, { displayName: [{ type: 'string', value: toStr(p.TargetName) }] }, revision);
      const updated = await hostedInventory({ Guid: entry.object.rdnValue });
      ctx.out(hostedGpoObject(singleHostedGpo(updated.entries)));
    },
    async 'Get-GPOReport'(ctx, p) {
      if (!p.All && p.Name == null && p.Guid == null) throw new Error('Specify -Name, -Guid or -All.');
      const { entries } = await hostedInventory(p);
      if (!entries.length && !p.All) throw new Error('Group Policy Object not found.');
      const escape = value => String(value ?? '').replace(/[&<>"']/g, ch =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
      const xml = p.ReportType === 'Xml';
      const bodies = [];
      for (const entry of entries) {
        const policies = await Promise.all(['computer', 'user'].map(side => WS.directory.readGpoPolicy(entry.object.id, side)));
        const values = policies.flatMap(response => {
          const policy = response.result;
          if (!policy.exists) return [];
          return WS.registryPol.decode(WS.registryPol.fromBase64(policy.contentBase64)).map(value => ({
            category: policy.category, key: value.key, name: value.value, type: value.typeName,
            data: Array.isArray(value.data) ? value.data.join(', ') : String(value.data)
          }));
        });
        const name = escape(hostedGpoName(entry));
        const links = entry.links.map(link => ({ path: escape(link.sourceObject?.distinguishedName), order: link.order,
          enabled: !(link.options & 1), enforced: Boolean(link.options & 2) }));
        if (xml) {
          bodies.push('<Gpo><Name>' + name + '</Name>' + links.map(link =>
            '<Link order="' + link.order + '" enabled="' + link.enabled + '" enforced="' + link.enforced + '">' + link.path + '</Link>').join('')
            + values.map(value => '<RegistryValue category="' + escape(value.category) + '" key="' + escape(value.key)
              + '" name="' + escape(value.name) + '" type="' + escape(value.type) + '">' + escape(value.data) + '</RegistryValue>').join('') + '</Gpo>');
        } else {
          bodies.push('<h2>' + name + '</h2><ul>' + links.map(link => '<li>' + link.path + ' (order ' + link.order
            + ', enabled ' + link.enabled + ', enforced ' + link.enforced + ')</li>').join('') + '</ul><table>'
            + values.map(value => '<tr>' + [value.category, value.key, value.name, value.type, value.data]
              .map(cell => '<td>' + escape(cell) + '</td>').join('') + '</tr>').join('') + '</table>');
        }
      }
      const report = xml ? '<?xml version="1.0" encoding="UTF-8"?><GroupPolicyReport>' + bodies.join('') + '</GroupPolicyReport>'
        : '<!doctype html><meta charset="utf-8"><title>Group Policy Report</title>' + bodies.join('');
      if (p.Path) writeReport(ctx, p.Path, report); else ctx.out(report);
    },
    'Get-GPRegistryValue': (ctx, p) => hostedRegistry(ctx, p, 'get'),
    'Set-GPRegistryValue': (ctx, p) => hostedRegistry(ctx, p, 'set'),
    'Remove-GPRegistryValue': (ctx, p) => hostedRegistry(ctx, p, 'remove'),
    'New-GPLink': (ctx, p) => hostedLink(ctx, p, 'link'),
    'Set-GPLink': (ctx, p) => hostedLink(ctx, p, 'update'),
    'Remove-GPLink': (ctx, p) => hostedLink(ctx, p, 'unlink')
  };
  async function hostedInventory(p) {
    const result = await WS.directory.gpos();
    const name = p.Name == null ? null : toStr(p.Name);
    const guid = p.Guid == null ? null : bare(p.Guid.Id || p.Guid);
    return { revision: result.directoryRevision, entries: result.result.filter(entry =>
      (name == null || wild(name, hostedGpoName(entry))) && (guid == null || bare(entry.object.rdnValue) === guid)) };
  }
  function hostedGpoName(entry) {
    return WS.directory.attribute(entry.object, 'displayName')[0] || entry.object.rdnValue;
  }
  function hostedGpoObject(entry) {
    return psobj('Microsoft.GroupPolicy.Gpo', {
      DisplayName: hostedGpoName(entry), Id: bare(entry.object.rdnValue),
      DomainName: WS.state.system.domain, CreationTime: new Date(entry.object.createdAt),
      ModificationTime: new Date(entry.object.modifiedAt)
    }, { str: 'Microsoft.GroupPolicy.Gpo' });
  }
  function singleHostedGpo(entries) {
    if (entries.length !== 1) throw new Error('Specify a name or GUID identifying exactly one Group Policy Object.');
    return entries[0];
  }
  async function hostedScope(target) {
    const query = await WS.directory.searchAll({ baseDn: toStr(target), scope: 'base' });
    const scope = query.objects[0];
    if (!scope) throw new Error('Group Policy link target not found.');
    return { scope, revision: query.directoryRevision };
  }
  async function hostedLink(ctx, p, action) {
    const gpo = singleHostedGpo((await hostedInventory(p)).entries);
    const { scope, revision } = await hostedScope(p.Target);
    if (!await ctx.confirm(ctx.name, hostedGpoName(gpo) + ' → ' + scope.distinguishedName)) return;
    const args = { action, scopeObjectId: scope.id, gpoObjectId: gpo.object.id };
    if (action !== 'unlink') {
      if (p.Order != null) args.order = p.Order;
      if (p.LinkEnabled && p.LinkEnabled !== 'Unspecified') args.enabled = p.LinkEnabled === 'Yes';
      if (p.Enforced && p.Enforced !== 'Unspecified') args.enforced = p.Enforced === 'Yes';
    }
    const result = await WS.directory.mutateGpoLink(args, revision);
    if (action !== 'unlink') ctx.out(result.result);
  }
  async function hostedRegistry(ctx, p, action) {
    if (p.Additive) throw new Error('Hosted Registry.pol editing does not support additive value lists.');
    const gpo = singleHostedGpo((await hostedInventory(p)).entries);
    const key = /^(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER):?\\(.+)$/i.exec(toStr(p.Key));
    if (!key) throw new Error('Specify an HKLM or HKCU registry path.');
    const computer = /^(HKLM|HKEY_LOCAL_MACHINE)$/i.test(key[1]);
    const category = computer ? 'computer' : 'user';
    const hive = computer ? 'HKLM' : 'HKCU';
    const policy = await WS.directory.readGpoPolicy(gpo.object.id, category);
    const entries = policy.result.exists
      ? WS.registryPol.decode(WS.registryPol.fromBase64(policy.result.contentBase64)) : [];
    const names = p.ValueName === undefined ? null : [].concat(p.ValueName).map(value => toStr(value));
    const matches = entry => entry.key.toLowerCase() === key[2].toLowerCase()
      && (names === null || names.some(name => name.toLowerCase() === entry.value.toLowerCase()));
    if (action === 'get') {
      const found = entries.filter(matches);
      if (!found.length) throw new Error('Group Policy registry setting not found.');
      for (const entry of found) ctx.out(regObj({ ...entry, hive, type: entry.typeName }));
      return;
    }
    if (!await ctx.confirm(ctx.name, hostedGpoName(gpo))) return;
    const next = entries.slice();
    if (action === 'remove') {
      if (!entries.some(matches)) throw new Error('Group Policy registry setting not found.');
      for (let index = next.length - 1; index >= 0; index--) if (matches(next[index])) next.splice(index, 1);
    } else {
      const types = { String: 'REG_SZ', ExpandString: 'REG_EXPAND_SZ', Binary: 'REG_BINARY',
        DWord: 'REG_DWORD', MultiString: 'REG_MULTI_SZ', QWord: 'REG_QWORD' };
      const type = types[p.Type || (typeof p.Value === 'number' ? 'DWord' : 'String')];
      if (!type) throw new Error('Unsupported registry policy value type.');
      for (const value of names || ['']) {
        const index = next.findIndex(entry => entry.key.toLowerCase() === key[2].toLowerCase()
          && entry.value.toLowerCase() === value.toLowerCase());
        const entry = { key: key[2], value, type, data: p.Value };
        if (index < 0) next.push(entry);
        else next[index] = entry;
      }
    }
    await WS.directory.updateGpoPolicy({
      gpoObjectId: gpo.object.id, category,
      relativePath: computer ? 'Machine/Registry.pol' : 'User/Registry.pol',
      contentBase64: WS.registryPol.toBase64(WS.registryPol.encode(next))
    }, policy.directoryRevision);
    ctx.out(hostedGpoObject(gpo));
  }

  hostedCommands['Invoke-GPUpdate'] = async (ctx, p) => {
    if (p.Computer && !['localhost', WS.sys.name.toLowerCase()].includes(toStr(p.Computer).split('.')[0].toLowerCase())) {
      ctx.throw({ message: 'Remote Group Policy scheduling is unavailable.', category: 'OperationTimeout', exception: 'COMException', id: 'COMException,' + cls(ctx.name) });
    }
    if (p.AsJob || p.Boot || p.LogOff || p.Sync || p.RandomDelayInMinutes) {
      ctx.throw({ message: 'Group Policy refresh supports synchronous local processing.', category: 'NotImplemented', exception: 'NotSupportedException', id: 'DIRECTORY_NOT_SUPPORTED,' + cls(ctx.name) });
    }
    const sides = p.Target ? [p.Target.toLowerCase()] : ['computer', 'user'];
    const result = await WS.directory.refreshPolicies({ target: p.Target?.toLowerCase() || 'both', force: !!p.Force });
    const failed = sides.find(side => !result[side]?.ok);
    if (failed) throw new Error(result[failed]?.reason || result.reason || 'Group Policy processing failed.');
    ctx.out(psobj('WinLab.GroupPolicy.RefreshResult', { Computer: result.computer, User: result.user, Synchronous: true }));
  };
  hostedCommands['Get-GPResultantSetOfPolicy'] = (ctx, p) => {
    const result = G.loggedRsop();
    if (!result.computer && !result.user) throw new Error('No Group Policy processing has completed.');
    if (p.Computer && !['localhost', WS.sys.name.toLowerCase()].includes(toStr(p.Computer).split('.')[0].toLowerCase())) {
      throw new Error('Only this machine’s policy results are available.');
    }
    if (p.User && toStr(p.User).split('\\').pop().toLowerCase() !== String(WS.session?.principalName || WS.session?.user || '').toLowerCase()) {
      throw new Error('Only the signed-in user’s policy results are available.');
    }
    writeReport(ctx, p.Path, p.ReportType === 'Xml' ? G.rsopXml(result) : G.rsopHtml(result));
    ctx.out(psobj('Microsoft.GroupPolicy.RsopReport', { RsopMode: 'Logging', LoggingComputer: WS.sys.name, LoggingUser: result.user?.name || '' }));
  };
  hostedCommands['Get-GPPermission'] = async (ctx, p) => {
    const entry = singleHostedGpo((await hostedInventory(p)).entries);
    const descriptor = (await WS.directory.securityDescriptor(entry.object.id)).result;
    let trusteeSid;
    if (p.TargetName) {
      const name = toStr(p.TargetName);
      const principal = /^S-1-/i.test(name) ? { objectSid: name } :
        await WS.directory.findIdentity(name, p.TargetType?.toLowerCase());
      if (!principal?.objectSid) throw new Error('Trustee not found in the bound Directory.');
      trusteeSid = principal.objectSid.toUpperCase();
    } else if (!p.All) {
      throw new Error('Specify -All or -TargetName.');
    }
    for (const ace of descriptor.dacl) {
      if (trusteeSid && ace.trusteeSid.toUpperCase() !== trusteeSid) continue;
      ctx.out(psobj('Microsoft.GroupPolicy.GPPermission', {
        Trustee: psobj('Microsoft.GroupPolicy.GPTrustee', { Sid: ace.trusteeSid, Name: ace.trusteeSid }),
        Permission: 'Custom', AceType: ace.aceType, AccessMask: ace.accessMask,
        ObjectTypeGuid: ace.objectTypeGuid, Inherited: !!ace.inherited
      }));
    }
  };

  const gpCmd = def => PS.cmdlet({
    module: MOD, version: '1.0.0.0', feature: 'GPMC', cls: cls(def.name), ...def,
    async process(ctx, p, item) {
      if (!WS.directory || (WS.directory.available && !WS.directory.available())) throw new Error('The Directory connection is unavailable.');
      const command = hostedCommands[def.name];
      if (!command) ctx.throw({ message: 'The Directory engine does not implement ' + def.name + '.',
        category: 'NotImplemented', exception: 'NotSupportedException', id: 'DIRECTORY_NOT_SUPPORTED,' + cls(def.name) });
      if (p.Domain && toStr(p.Domain).toLowerCase() !== String(WS.state.system.domain || '').toLowerCase()) {
        throw new Error('Bind to the requested domain before issuing Group Policy commands.');
      }
      if (p.Server) throw new Error('Group Policy uses the bound Domain Controller.');
      return command(ctx, p, item);
    }
  });
  const bare = id => String(id).replace(/^\{|\}$/g, '').toLowerCase();
  const NAME = { Name: { pos: 0, alias: ['DisplayName'], pipe: 'name' }, Guid: { alias: ['Id'], pipe: 'name' } };
  const COMMON = { Domain: { alias: ['DomainName'] }, Server: { alias: ['DC'] } };
  const LINK = { ...NAME, Target: { mandatory: true, pos: 1 }, LinkEnabled: { type: 'enum', values: ['Unspecified', 'No', 'Yes'] }, Enforced: { type: 'enum', values: ['Unspecified', 'No', 'Yes'] }, Order: { type: 'int' }, ...COMMON };
  const fullHive = h => (h === 'HKLM' ? 'HKEY_LOCAL_MACHINE' : 'HKEY_CURRENT_USER');
  const regObj = r => psobj('Microsoft.GroupPolicy.PolicyRegistrySetting', { KeyPath: r.key, FullKeyPath: `${fullHive(r.hive)}\\${r.key}`, Hive: r.hive === 'HKLM' ? 'LocalMachine' : 'CurrentUser', PolicyState: 'Set', Value: r.data, Type: r.type, ValueName: r.value, HasValue: true }, { str: 'Microsoft.GroupPolicy.PolicyRegistrySetting' });
  const REPORT = { type: 'enum', values: ['Xml', 'Html'], mandatory: true };
  function writeReport(ctx, path, text) {
    const full = ctx.resolvePath(path);
    try { WS.fs.writeFile(full, text); } catch (e) { ctx.throw({ message: e.code === 'PathNotFound' ? `Could not find a part of the path '${full}'.` : e.message, category: 'WriteError', target: full, exception: 'IOException', id: `System.IO.IOException,${cls(ctx.name)}` }); }
  }
  gpCmd({ name: 'Get-GPO', synopsis: 'Gets one GPO or all the GPOs in a domain.', params: { ...NAME, All: { type: 'switch' }, ...COMMON } });
  gpCmd({ name: 'New-GPO', shouldProcess: true, synopsis: 'Creates a new GPO.', params: { Name: { pos: 0, mandatory: true, alias: ['DisplayName'] }, Comment: { pos: 1 }, StarterGpoName: {}, StarterGpoGuid: {}, ...COMMON } });
  gpCmd({ name: 'Remove-GPO', shouldProcess: true, impact: 'High', synopsis: 'Removes a GPO.', params: { ...NAME, KeepLinks: { type: 'switch' }, ...COMMON } });
  gpCmd({ name: 'Rename-GPO', shouldProcess: true, synopsis: 'Assigns a new display name to a GPO.', params: { ...NAME, TargetName: { mandatory: true, pos: 1 }, ...COMMON } });
  gpCmd({ name: 'Copy-GPO', shouldProcess: true, synopsis: 'Copies a GPO.', params: { SourceName: { pos: 0, alias: ['DisplayName'] }, SourceGuid: { alias: ['Id'] }, TargetName: { mandatory: true, pos: 1 }, CopyAcl: { type: 'switch' }, SourceDomain: {}, TargetDomain: {} } });
  gpCmd({ name: 'New-GPLink', shouldProcess: true, synopsis: 'Links a GPO to a site, domain, or organizational unit (OU).', params: LINK });
  gpCmd({ name: 'Set-GPLink', shouldProcess: true, synopsis: 'Sets the properties of the specified GPO link.', params: LINK });
  gpCmd({ name: 'Remove-GPLink', shouldProcess: true, synopsis: 'Removes a GPO link from a site, domain or organizational unit (OU).', params: { ...NAME, Target: { mandatory: true, pos: 1 }, ...COMMON } });
  gpCmd({ name: 'Get-GPInheritance', synopsis: 'Retrieves Group Policy inheritance information for a specified domain or OU.', params: { Target: { mandatory: true, pos: 0, pipe: 'value' }, ...COMMON } });
  gpCmd({ name: 'Set-GPInheritance', shouldProcess: true, synopsis: 'Blocks or unblocks inheritance for a specified domain or OU.', params: { Target: { mandatory: true, pos: 0 }, IsBlocked: { mandatory: true, pos: 1, type: 'enum', values: ['Yes', 'No'] }, ...COMMON } });
  gpCmd({ name: 'Get-GPPermission', synopsis: 'Gets the permission level for one or more security principals on a specified GPO.', params: { ...NAME, TargetName: {}, TargetType: { type: 'enum', values: ['Computer', 'User', 'Group'] }, All: { type: 'switch' }, ...COMMON } });
  gpCmd({ name: 'Set-GPPermission', shouldProcess: true, synopsis: 'Grants a level of permissions to a security principal for one GPO or for all the GPOs in a domain.',
    params: { ...NAME, All: { type: 'switch' }, PermissionLevel: { mandatory: true, type: 'enum', values: ['GpoRead', 'GpoApply', 'GpoEdit', 'GpoEditDeleteModifySecurity', 'WmiFilterEdit', 'WmiFilterEditAll', 'WmiFilterCustom', 'StarterGpoRead', 'StarterGpoEdit', 'StarterGpoEditDeleteModifySecurity', 'StarterGpoCustom', 'None'] }, TargetName: { mandatory: true }, TargetType: { mandatory: true, type: 'enum', values: ['Computer', 'User', 'Group'] }, Replace: { type: 'switch' }, ...COMMON } });
  gpCmd({ name: 'Get-GPRegistryValue', synopsis: 'Retrieves one or more registry-based policy settings under either Computer Configuration or User Configuration in a GPO.', params: { ...NAME, Key: { mandatory: true }, ValueName: {}, ...COMMON } });
  gpCmd({ name: 'Set-GPRegistryValue', shouldProcess: true, synopsis: 'Configures one or more registry-based policy settings under either Computer Configuration or User Configuration in a GPO.',
    params: { ...NAME, Key: { mandatory: true }, ValueName: { type: 'string[]' }, Type: { type: 'enum', values: ['String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord'] }, Value: { type: 'object' }, Additive: { type: 'switch' }, ...COMMON } });
  gpCmd({ name: 'Remove-GPRegistryValue', shouldProcess: true, synopsis: 'Removes one or more registry-based policy settings from either Computer Configuration or User Configuration in a GPO.', params: { ...NAME, Key: { mandatory: true }, ValueName: { type: 'string[]' }, ...COMMON } });
  gpCmd({ name: 'Get-GPOReport', synopsis: 'Generates a report either in XML or HTML format for a specified GPO or for all GPOs in a domain.', params: { ...NAME, All: { type: 'switch' }, ReportType: REPORT, Path: {}, ...COMMON } });
  gpCmd({ name: 'Get-GPResultantSetOfPolicy', synopsis: 'Gets and writes the RSoP information for a user, a computer, or both to a file.', params: { ReportType: REPORT, Path: { mandatory: true }, User: {}, Computer: {} } });
  gpCmd({ name: 'Invoke-GPUpdate', synopsis: 'Refreshes Group Policy on the local computer or current user.', params: { Computer: { pos: 0 }, Target: { type: 'enum', values: ['Computer', 'User'] }, Force: { type: 'switch' }, RandomDelayInMinutes: { type: 'int' }, AsJob: { type: 'switch' }, Boot: { type: 'switch' }, LogOff: { type: 'switch' }, Sync: { type: 'switch' } } });
  gpCmd({ name: 'Backup-GPO', shouldProcess: true, synopsis: 'Backs up one GPO or all the GPOs in a domain.', params: { ...NAME, All: { type: 'switch' }, Path: { mandatory: true, alias: ['BackupLocation'] }, Comment: {}, ...COMMON } });
  gpCmd({ name: 'Restore-GPO', shouldProcess: true, synopsis: 'Restores one GPO or all GPOs in a domain from one or more GPO backup files.', params: { ...NAME, All: { type: 'switch' }, Path: { mandatory: true, alias: ['BackupLocation'] }, BackupId: {}, ...COMMON } });
  gpCmd({ name: 'Import-GPO', shouldProcess: true, synopsis: 'Imports the Group Policy settings from a backed-up GPO into a specified GPO.', params: { BackupGpoName: {}, BackupId: {}, TargetName: {}, TargetGuid: {}, Path: { mandatory: true }, CreateIfNeeded: { type: 'switch' }, MigrationTable: {}, ...COMMON } });
  gpCmd({ name: 'New-GPStarterGPO', shouldProcess: true, synopsis: 'Creates a new Starter GPO.', params: { Name: { pos: 0, mandatory: true }, Comment: {}, ...COMMON } });
  gpCmd({ name: 'Get-GPStarterGPO', synopsis: 'Gets one Starter GPO or all Starter GPOs in a domain.', params: { Name: { pos: 0 }, Guid: {}, All: { type: 'switch' }, ...COMMON } });
})();
