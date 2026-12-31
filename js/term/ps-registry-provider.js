/* PowerShell Registry provider backed by WS.registry. */
(function () {
  'use strict';
  const WS = window.WS, PS = WS.ps, R = () => WS.registry;
  const { cmdlet, psobj } = PS;
  const lc = v => String(v == null ? '' : v).toLowerCase();
  const U = { user: true };
  const present = v => v && v.type === 'REG_EXPAND_SZ' && WS.fs && WS.fs.expandEnv
    ? WS.fs.expandEnv(v.data) : v && v.data;
  function denied(ctx, e, target) {
    if (e && e.code === 'AccessDenied' && WS.sam && WS.sam.note
      && /^(HKLM[:\\])?(SAM|SECURITY)(\\|$)/i.test(String(target || '').replace(/^HKLM:/i, 'HKLM\\')))
      WS.sam.note('registry-hive-denied', String(target).replace(/^HKLM:/i, 'HKLM\\'), false);
    ctx.error({ message: e.message, category: 'PermissionDenied', target,
      exception: 'UnauthorizedAccessException', id: 'RegistryAccessDenied,Microsoft.PowerShell.Commands.RegistryProviderCommand' });
  }
  function parse(raw, session) {
    const value = String(raw == null ? '' : raw).trim();
    const m = /^(HKLM|HKCU|HKU|HKCR|HKCC):(?:\\)?(.*)$/i.exec(value);
    if (m) {
      const hive = m[1].toUpperCase(), tail = (m[2] || '').replace(/^\\+|\\+$/g, '');
      return { hive, full: hive + (tail ? '\\' + tail : '') };
    }
    if (!session || !session.registryLocation) return null;
    const base = session.registryLocation;
    const tail = value.replace(/^\\+|\\+$/g, '');
    const full = tail === '.' || !tail ? base.full
      : tail === '..' ? base.full.replace(/\\[^\\]+$/, '') || base.hive
      : base.full + '\\' + tail;
    return { hive: base.hive, full };
  }
  function keyObject(hive, full) {
    const tail = full.length > hive.length ? full.slice(hive.length + 1) : '';
    return psobj('Microsoft.Win32.RegistryKey', {
      Name: full, PSChildName: tail ? tail.split('\\').pop() : hive,
      PSPath: 'Microsoft.PowerShell.Core\\Registry::' + full,
      PSParentPath: 'Microsoft.PowerShell.Core\\Registry::' + (tail.includes('\\') ? full.replace(/\\[^\\]+$/, '') : hive),
      PSDrive: hive, PSProvider: 'Microsoft.PowerShell.Core\\Registry',
      SubKeyCount: R().listSubKeys(full,U).length, ValueCount: R().listValues(full,U).length
    }, { str: full });
  }
  function error(ctx, message, target, id) {
    ctx.error({ message, category: 'ObjectNotFound', target, exception: 'ItemNotFoundException',
      id: id + ',Microsoft.PowerShell.Commands.RegistryProviderCommand' });
  }
  PS.providers = PS.providers || {};
  const registryProvider = {
    childItems(ctx, raw, options) {
      const p = parse(raw, ctx.session);
      if (!p) return;
      if (!R().keyExists(p.full,U)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); return; }
      const walk = path => { let kids; try { kids = R().listSubKeys(path, U); } catch (e) { denied(ctx, e, path); return; } kids.forEach(name => {
        const child = path + '\\' + name;
        ctx.out(options && options.Name ? name : keyObject(p.hive, child));
        if (options && options.Recurse) walk(child);
      }); };
      walk(p.full);
    }
  };
  PS.providers.registry = registryProvider;
  ['hklm', 'hkcu', 'hku', 'hkcr', 'hkcc'].forEach(name => { PS.providers[name] = registryProvider; });
  cmdlet({ name: 'Get-ItemProperty', module: 'Microsoft.PowerShell.Management',
    params: { Path: { type: 'string[]', pos: 0, alias: ['PSPath'] }, Name: { type: 'string[]' }, LiteralPath: { type: 'string[]' }, ExpandProperty: { type: 'switch' } },
    process(ctx, p) {
      for (const raw of p.Path || p.LiteralPath || []) {
        const parsed = parse(raw, ctx.session);
        if (!parsed || !R().keyExists(parsed.full,U)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        let values; try { values = R().listValues(parsed.full, U); } catch (e) { denied(ctx, e, raw); continue; } values = values.filter(v => !p.Name || p.Name.some(n => lc(n) === lc(v.name)));
        if (p.Name && !values.length) { error(ctx, 'Property ' + p.Name.join(', ') + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound'); continue; }
        if (WS.sys.recordQuery) WS.sys.recordQuery('get-itemproperty',
          parsed.full + (p.Name ? '|' + p.Name.join(',') : ''), ctx.session.identity || WS.session);
        if (p.ExpandProperty) values.forEach(v => ctx.out(present(v)));
        else { const out = {}; values.forEach(v => { out[v.name || '(default)'] = present(v); });
          if (WS.sec && WS.sec.recordLsa) WS.sec.recordLsa('registry-packages', parsed.full, true,
            ctx.session.identity || WS.session, { values: out });
          ctx.out(psobj('System.Management.Automation.PSCustomObject', out)); }
      }
    } });
  cmdlet({ name: 'Get-ItemPropertyValue', module: 'Microsoft.PowerShell.Management',
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', pos: 1, mandatory: true } },
    process(ctx, p) {
      for (const raw of p.Path) { const x = parse(raw, ctx.session); let v = null; try { v = x && R().getValue(x.full, p.Name, U); } catch (e) { denied(ctx, e, raw); continue; }
        if (!v) error(ctx, 'Property ' + p.Name + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound');
        else { if (WS.sys.recordQuery) WS.sys.recordQuery('get-itemproperty',
          x.full + '|' + p.Name, ctx.session.identity || WS.session); ctx.out(present(v)); } }
    } });
  cmdlet({ name: 'Set-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', mandatory: true }, Value: { type: 'object[]', mandatory: true }, Type: {}, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw, ctx.session); if (!x || !R().keyExists(x.full,U)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        const old = R().getValue(x.full, p.Name, U);
        const type = String(p.Type || (old && old.type) || (typeof p.Value === 'number' ? 'REG_DWORD' : 'REG_SZ')).toUpperCase();
        const rawValue = Array.isArray(p.Value) && p.Value.length === 1 && type !== 'REG_MULTI_SZ' && type !== 'REG_BINARY' ? p.Value[0] : p.Value;
        const data = type === 'REG_QWORD' ? String(rawValue) : rawValue;
        if (await ctx.confirm('Set Registry Value', raw + '\\' + p.Name)) {
          try { const v = R().setValue(x.full, p.Name, type, data, U); if (p.PassThru) ctx.out(psobj('System.Management.Automation.PSCustomObject', { Name: v.name, Value: v.data, Type: v.type })); }
          catch (e) { if (e.code === 'AccessDenied') denied(ctx, e, raw); else ctx.error({ message: e.message, category: 'InvalidArgument', target: p.Name, exception: 'ArgumentException', id: 'InvalidRegistryValue,Microsoft.PowerShell.Commands.SetItemPropertyCommand' }); }
        }
      }
    } });
  cmdlet({ name: 'New-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string', mandatory: true }, Value: { type: 'object[]', mandatory: true }, PropertyType: { alias: ['Type'] }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      for (const raw of p.Path) {
        const x = parse(raw, ctx.session); if (!x || !R().keyExists(x.full,U)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        if (R().getValue(x.full, p.Name, U) && !p.Force) { ctx.error({ message: 'The property ' + p.Name + ' already exists.', category: 'ResourceExists', target: p.Name, exception: 'IOException', id: 'PropertyAlreadyExists,Microsoft.PowerShell.Commands.NewItemPropertyCommand' }); continue; }
        let type = String(p.PropertyType || (typeof (Array.isArray(p.Value) ? p.Value[0] : p.Value) === 'number' ? 'DWord' : 'String')).toUpperCase();
        type = ({ DWORD: 'REG_DWORD', QWORD: 'REG_QWORD', STRING: 'REG_SZ', EXPANDSTRING: 'REG_EXPAND_SZ', BINARY: 'REG_BINARY', MULTISTRING: 'REG_MULTI_SZ' })[type] || type;
        const rawValue = Array.isArray(p.Value) && p.Value.length === 1 && type !== 'REG_MULTI_SZ' && type !== 'REG_BINARY' ? p.Value[0] : p.Value;
        const data = type === 'REG_QWORD' ? String(rawValue) : rawValue;
        if (await ctx.confirm('Create Registry Value', raw + '\\' + p.Name)) {
          try { const v = R().setValue(x.full, p.Name, type, data, U); if (p.PassThru) ctx.out(psobj('Microsoft.Win32.RegistryKey', { Name: v.name, Value: v.data, Type: v.type })); }
          catch (e) { if (e.code === 'AccessDenied') denied(ctx, e, raw); else ctx.error({ message: e.message, category: 'InvalidArgument', target: p.Name, exception: 'ArgumentException', id: 'InvalidRegistryValue,Microsoft.PowerShell.Commands.NewItemPropertyCommand' }); }
        }
      }
    } });
  cmdlet({ name: 'Remove-ItemProperty', module: 'Microsoft.PowerShell.Management', shouldProcess: true,
    params: { Path: { type: 'string[]', pos: 0, mandatory: true }, Name: { type: 'string[]', mandatory: true }, LiteralPath: { type: 'string[]' } },
    async process(ctx, p) {
      for (const raw of p.Path || p.LiteralPath || []) {
        const x = parse(raw, ctx.session); if (!x || !R().keyExists(x.full,U)) { error(ctx, "Cannot find path '" + raw + "' because it does not exist.", raw, 'PathNotFound'); continue; }
        for (const name of p.Name) {
          if (!R().getValue(x.full, name, U)) { error(ctx, 'Property ' + name + ' does not exist at path ' + raw + '.', raw, 'PropertyNotFound'); continue; }
          if (await ctx.confirm('Remove Registry Value', raw + '\\' + name)) { try { R().deleteValue(x.full, name, U); } catch (e) { denied(ctx, e, raw); } }
        }
      }
    } });
})();
