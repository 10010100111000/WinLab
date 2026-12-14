/* PowerShell Registry provider backed by WS.registry. */
(function () {
  'use strict';
  const WS = window.WS, PS = WS.ps, R = () => WS.registry;
  const { cmdlet, psobj } = PS;
  const lc = v => String(v == null ? '' : v).toLowerCase();
  function parse(raw) {
    const m = /^(HKLM|HKCU|HKU|HKCR|HKCC):(?:\\)?(.*)$/i.exec(String(raw || '').trim());
    if (!m) return null;
    const hive = m[1].toUpperCase(), tail = (m[2] || '').replace(/^\\+|\\+$/g, '');
    return { hive, full: hive + (tail ? '\\' + tail : '') };
  }
  function keyObject(hive, full) {
    const tail = full.length > hive.length ? full.slice(hive.length + 1) : '';
    return psobj('Microsoft.Win32.RegistryKey', {
      Name: full, PSChildName: tail ? tail.split('\\').pop() : hive,
      PSPath: 'Microsoft.PowerShell.Core\\Registry::' + full,
      PSParentPath: 'Microsoft.PowerShell.Core\\Registry::' + (tail.includes('\\') ? full.replace(/\\[^\\]+$/, '') : hive),
      PSDrive: hive, PSProvider: 'Microsoft.PowerShell.Core\\Registry',
      SubKeyCount: R().listSubKeys(full).length, ValueCount: R().listValues(full).length
    }, { str: full });
  }
  function error(ctx, message, target, id) {
    ctx.error({ message, category: 'ObjectNotFound', target, exception: 'ItemNotFoundException',
      id: id + ',Microsoft.PowerShell.Commands.RegistryProviderCommand' });
  }
  PS.providers = PS.providers || {};
  const registryProvider = {
    childItems(ctx, raw, options) {
      const p = parse(raw);
      if (!p) return;
      if (!R().keyExists(p.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); return; }
      const walk = path => R().listSubKeys(path).forEach(name => {
        const child = path + '\\' + name;
        ctx.out(options && options.Name ? name : keyObject(p.hive, child));
        if (options && options.Recurse) walk(child);
      });
      walk(p.full);
    }
  };
  PS.providers.registry = registryProvider;
  ['hklm', 'hkcu', 'hku', 'hkcr', 'hkcc'].forEach(name => { PS.providers[name] = registryProvider; });
  cmdlet({ name: 'Get-ItemProperty', module: 'Microsoft.PowerShell.Management',
    params: { Path: { type: 'string[]', pos: 0, mandatory: true, alias: ['PSPath'] }, Name: { type: 'string[]' }, LiteralPath: { type: 'string[]' }, ExpandProperty: { type: 'switch' } },
    process(ctx, p) {
      for (const raw of p.Path || p.LiteralPath || []) {
        const parsed = parse(raw);
        if (!parsed || !R().keyExists(parsed.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        const values = R().listValues(parsed.full).filter(v => !p.Name || p.Name.some(n => lc(n) === lc(v.name)));
        if (p.Name && !values.length) { error(ctx, 'Property ' + p.Name.join(', ') + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound'); continue; }
        if (p.ExpandProperty) values.forEach(v => ctx.out(v.data));
        else { const out = {}; values.forEach(v => { out[v.name || '(default)'] = v.data; }); ctx.out(psobj('System.Management.Automation.PSCustomObject', out)); }
      }
    } });
  cmdlet({ name: 'Get-ItemPropertyValue', module: 'Microsoft.PowerShell.Management',
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', pos: 1, mandatory: true } },
    process(ctx, p) {
      for (const raw of p.Path) { const x = parse(raw), v = x && R().getValue(x.full, p.Name);
        if (!v) error(ctx, 'Property ' + p.Name + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound'); else ctx.out(v.data); }
    } });
  cmdlet({ name: 'Set-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', mandatory: true }, Value: { type: 'object', mandatory: true }, Type: {}, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw); if (!x || !R().keyExists(x.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        const old = R().getValue(x.full, p.Name);
        const type = String(p.Type || (old && old.type) || (typeof p.Value === 'number' ? 'REG_DWORD' : 'REG_SZ')).toUpperCase();
        const data = type === 'REG_QWORD' ? String(p.Value) : p.Value;
        if (await ctx.confirm('Set Registry Value', raw + '\\' + p.Name)) {
          try { const v = R().setValue(x.full, p.Name, type, data); if (p.PassThru) ctx.out(psobj('System.Management.Automation.PSCustomObject', { Name: v.name, Value: v.data, Type: v.type })); }
          catch (e) { ctx.error({ message: e.message, category: 'InvalidArgument', target: p.Name, exception: 'ArgumentException', id: 'InvalidRegistryValue,Microsoft.PowerShell.Commands.SetItemPropertyCommand' }); }
        }
      }
    } });
  cmdlet({ name: 'New-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', mandatory: true }, Value: { type: 'object', mandatory: true }, PropertyType: { alias: ['Type'] }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw); if (!x || !R().keyExists(x.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        if (R().getValue(x.full, p.Name) && !p.Force) { ctx.error({ message: 'The property ' + p.Name + ' already exists.', category: 'ResourceExists', target: p.Name, exception: 'IOException', id: 'PropertyAlreadyExists,Microsoft.PowerShell.Commands.NewItemPropertyCommand' }); continue; }
        let type = String(p.PropertyType || (typeof p.Value === 'number' ? 'DWord' : 'String')).toUpperCase();
        type = ({ DWORD: 'REG_DWORD', QWORD: 'REG_QWORD', STRING: 'REG_SZ', EXPANDSTRING: 'REG_EXPAND_SZ', BINARY: 'REG_BINARY', MULTISTRING: 'REG_MULTI_SZ' })[type] || type;
        const data = type === 'REG_QWORD' ? String(p.Value) : p.Value;
        if (await ctx.confirm('Create Registry Value', raw + '\\' + p.Name)) {
          try { const v = R().setValue(x.full, p.Name, type, data); if (p.PassThru) ctx.out(psobj('Microsoft.Win32.RegistryKey', { Name: v.name, Value: v.data, Type: v.type })); }
          catch (e) { ctx.error({ message: e.message, category: 'InvalidArgument', target: p.Name, exception: 'ArgumentException', id: 'InvalidRegistryValue,Microsoft.PowerShell.Commands.NewItemPropertyCommand' }); }
        }
      }
    } });
  cmdlet({ name: 'Remove-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string[]', mandatory: true }, LiteralPath: { type: 'string[]' } },
    async process(ctx, p) {
      for (const raw of p.Path || p.LiteralPath || []) {
        const x = parse(raw); if (!x || !R().keyExists(x.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        for (const name of p.Name) {
          if (!R().getValue(x.full, name)) { error(ctx, 'Property ' + name + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound'); continue; }
          if (await ctx.confirm('Remove Registry Value', raw + '\\' + name)) R().deleteValue(x.full, name);
        }
      }
    } });
  cmdlet({ name: 'New-Item', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: {}, ItemType: { alias: ['Type'] }, Force: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw); if (!x) { error(ctx, 'Only Registry PSDrives are supported by this provider.', raw, 'NotSupported'); continue; }
        const full = p.Name ? x.full + '\\' + p.Name : x.full;
        if (R().keyExists(full) && !p.Force) { ctx.error({ message: 'An item with the specified name already exists.', category: 'ResourceExists', target: full, exception: 'IOException', id: 'RegistryKeyExists,Microsoft.PowerShell.Commands.NewItemCommand' }); continue; }
        if (await ctx.confirm('Create Registry Key', full)) { R().createKey(full); ctx.out(keyObject(x.hive, full)); }
      }
    } });
  cmdlet({ name: 'Remove-Item', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Recurse: { type: 'switch' }, Force: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw); if (!x || !R().keyExists(x.full)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        if (await ctx.confirm('Remove Registry Key', raw)) try { R().deleteKey(x.full, !!p.Recurse); }
        catch (e) { ctx.error({ message: e.message, category: 'InvalidOperation', target: raw, exception: 'InvalidOperationException', id: 'RegistryKeyHasSubkeys,Microsoft.PowerShell.Commands.RemoveItemCommand' }); }
      }
    } });
})();
