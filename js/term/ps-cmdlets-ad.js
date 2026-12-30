/* PowerShell modules for the server roles: ActiveDirectory, ADDSDeployment, DnsServer, DhcpServer.
 * Each module only exists once its feature is installed (RSAT-AD-PowerShell, AD-Domain-Services, RSAT-DNS-Server,
 * RSAT-DHCP), exactly like Get-Command shows on a real server. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;
  const PS = WS.ps;
  const { psobj, toStr, toBool, toArray, getProp, cmdlet, view, PSHashtable, ScriptBlock } = PS;
  const { wild, hasWild } = PS.helpers;

  /* ================================================================ ActiveDirectory */
  const AD = 'ActiveDirectory';
  const ADF = 'RSAT-AD-PowerShell';
  const adCls = n => 'Microsoft.ActiveDirectory.Management.Commands.' + n.replace('-', '');
  const adCmd = def => cmdlet({ module: AD, version: '1.0.1.0', feature: ADF, cls: adCls(def.name), ...def,
    async process(ctx, p, item) {
      return adProcess(def.name, ctx, p);
    }
  });
  const TYPE_CLASS = { user: 'ADUser', group: 'ADGroup', organizationalUnit: 'ADOrganizationalUnit', computer: 'ADComputer' };
  const ATTR_ALIAS = { sn: 'Surname', givenname: 'GivenName', mail: 'EmailAddress', samaccountname: 'SamAccountName', userprincipalname: 'UserPrincipalName', l: 'City', st: 'State', telephonenumber: 'OfficePhone', physicaldeliveryofficename: 'Office', displayname: 'DisplayName', objectclass: 'ObjectClass', distinguishedname: 'DistinguishedName', name: 'Name', cn: 'CN', description: 'Description', department: 'Department', title: 'Title', company: 'Company', manager: 'Manager', memberof: 'MemberOf', member: 'Members', enabled: 'Enabled', whencreated: 'whenCreated', whenchanged: 'whenChanged', streetaddress: 'StreetAddress', postalcode: 'PostalCode', protectedfromaccidentaldeletion: 'ProtectedFromAccidentalDeletion', groupscope: 'GroupScope', groupcategory: 'GroupCategory', lockedout: 'LockedOut', passwordneverexpires: 'PasswordNeverExpires', objectguid: 'ObjectGUID', objectsid: 'SID', sid: 'SID', homedirectory: 'HomeDirectory', scriptpath: 'ScriptPath', canonicalname: 'CanonicalName' };
  const attrName = n => ATTR_ALIAS[String(n).toLowerCase()] || n;
  const DEFAULTS = {
    user: ['DistinguishedName', 'Enabled', 'GivenName', 'LockedOut', 'Name', 'ObjectClass', 'ObjectGUID', 'SamAccountName', 'SID', 'Surname', 'UserPrincipalName'],
    group: ['DistinguishedName', 'GroupCategory', 'GroupScope', 'Name', 'ObjectClass', 'ObjectGUID', 'SamAccountName', 'SID'],
    organizationalUnit: ['City', 'Country', 'DistinguishedName', 'LinkedGroupPolicyObjects', 'ManagedBy', 'Name', 'ObjectClass', 'ObjectGUID', 'PostalCode', 'State', 'StreetAddress'],
    computer: ['DistinguishedName', 'DNSHostName', 'Enabled', 'Name', 'ObjectClass', 'ObjectGUID', 'SamAccountName', 'SID', 'UserPrincipalName'],
    object: ['DistinguishedName', 'Name', 'ObjectClass', 'ObjectGUID']
  };
  const getParams = extra => ({ Identity: { type: 'object', pos: 0, pipe: 'value', set: 'Identity' }, Filter: { type: 'object', mandatory: true, set: 'Filter' }, LDAPFilter: { set: 'LdapFilter' }, Properties: { type: 'string[]', alias: ['Property'] }, SearchBase: {}, SearchScope: { type: 'enum', values: ['Base', 'OneLevel', 'Subtree'] }, ResultSetSize: { type: 'int' }, Server: {}, Credential: { type: 'object' }, ...extra });
  const AD_QUERY_TYPES = {
    'Get-ADUser': 'user', 'Get-ADGroup': 'group', 'Get-ADComputer': 'computer',
    'Get-ADOrganizationalUnit': 'organizationalUnit', 'Get-ADObject': 'object'
  };
  const AD_ATTRIBUTES = {
    name: ['name', 'string'], cn: ['cn', 'string'], ou: ['ou', 'string'],
    objectclass: ['objectClass', 'string'], objectcategory: ['objectCategory', 'string'], distinguishedname: ['distinguishedName', 'dn'],
    objectguid: ['objectGUID', 'guid'], objectsid: ['objectSid', 'sid'], sid: ['objectSid', 'sid'],
    samaccountname: ['sAMAccountName', 'string'], userprincipalname: ['userPrincipalName', 'string'],
    displayname: ['displayName', 'string'], description: ['description', 'string'],
    givenname: ['givenName', 'string'], surname: ['sn', 'string'], sn: ['sn', 'string'],
    useraccountcontrol: ['userAccountControl', 'integer'], primarygroupid: ['primaryGroupID', 'integer'],
    badpwdcount: ['badPwdCount', 'integer'], lockouttime: ['lockoutTime', 'integer'],
    grouptype: ['groupType', 'integer'], dnshostname: ['dNSHostName', 'string'],
    serviceprincipalname: ['servicePrincipalName', 'string'],
    member: ['member', 'dn'], memberof: ['memberOf', 'dn']
  };
  const adError = (message, code = 'DIRECTORY_NOT_SUPPORTED') => Object.assign(new Error(message), { code });
  function parseLdapFilter(source) {
    const text = String(source || '').trim();
    let offset = 0, nodes = 0;
    const invalid = () => { throw adError('The LDAP filter is invalid or exceeds the supported query complexity.', 'DIRECTORY_FILTER_INVALID'); };
    const readValue = () => {
      let value = '';
      while (offset < text.length && text[offset] !== ')') {
        const ch = text[offset++];
        if (ch === '\\') {
          const hex = text.slice(offset, offset + 2);
          if (!/^[0-9a-f]{2}$/i.test(hex)) invalid();
          const decoded = String.fromCharCode(parseInt(hex, 16));
          value += decoded === '*' ? '\u0001' : decoded;
          offset += 2;
        } else if (ch === '(') invalid();
        else value += ch;
      }
      return value;
    };
    const parse = depth => {
      if (depth > 16 || ++nodes > 128 || text[offset++] !== '(') invalid();
      const op = text[offset];
      if (op === '&' || op === '|') {
        offset++;
        const filters = [];
        while (text[offset] === '(') filters.push(parse(depth + 1));
        if (!filters.length || text[offset++] !== ')') invalid();
        return { op: op === '&' ? 'and' : 'or', filters };
      }
      if (op === '!') {
        offset++;
        if (text[offset] !== '(') invalid();
        const filter = parse(depth + 1);
        if (text[offset++] !== ')') invalid();
        return { op: 'not', filter };
      }
      const equals = text.indexOf('=', offset);
      if (equals < 0) invalid();
      const field = text.slice(offset, equals).trim();
      if (!/^[a-z][a-z0-9-]*$/i.test(field)) invalid();
      offset = equals + 1;
      const raw = readValue();
      if (text[offset++] !== ')') invalid();
      const spec = AD_ATTRIBUTES[field.toLowerCase()];
      if (!spec) throw adError('Unsupported LDAP filter attribute: ' + field, 'DIRECTORY_FILTER_INVALID');
      const [attribute, type] = spec;
      const parts = [];
      let current = '';
      for (let i = 0; i < raw.length; i++) {
        if (raw[i] === '*') { parts.push(current); current = ''; }
        else current += raw[i] === '\u0001' ? '*' : raw[i];
      }
      const wildcard = raw.includes('*');
      if (!wildcard) {
        const decoded = raw.replace(/\u0001/g, '*');
        const value = type === 'integer' ? Number(decoded) : decoded;
        if (type === 'integer' && (!/^-?\d+$/.test(raw) || !Number.isSafeInteger(value))) invalid();
        return { op: 'eq', attribute, value: { type, value } };
      }
      if (raw === '*') return { op: 'present', attribute };
      const initial = raw.startsWith('*') ? undefined : parts.shift();
      const final = raw.endsWith('*') ? undefined : parts.pop();
      const any = parts.filter(Boolean);
      if (initial !== undefined && final === undefined && !any.length) {
        return { op: 'prefix', attribute, value: initial };
      }
      return { op: 'substring', attribute, ...(initial !== undefined ? { initial } : {}),
        ...(any.length ? { any } : {}), ...(final !== undefined ? { final } : {}) };
    };
    const filter = parse(0);
    if (offset !== text.length) invalid();
    return filter;
  }

  function adFilter(p) {
    if (p.Filter == null && !p.LDAPFilter) return undefined;
    const text = toStr(p.LDAPFilter || p.Filter).trim();
    if (!p.LDAPFilter && text === '*') return undefined;
    if (p.LDAPFilter) return parseLdapFilter(text);
    const match = /^([a-z][a-z0-9]*)\s+-(eq|like)\s+(?:'([^']*)'|"([^"]*)"|(-?\d+))$/i.exec(text);
    if (!match) throw adError('Filter currently supports *, literal -eq and prefix -like conditions.');
    const [, field, op] = match;
    const value = match[3] ?? match[4] ?? match[5];
    if (match[4] !== undefined && value.includes(String.fromCharCode(36))) throw adError('Variable expansion in filters is not supported.');
    const spec = AD_ATTRIBUTES[field.toLowerCase()];
    if (!spec) throw adError('Unsupported filter attribute: ' + field);
    const [attribute, type] = spec;
    if (op.toLowerCase() === 'like') {
      if (value === '*') return { op: 'present', attribute };
      if (type !== 'string' || !value.endsWith('*') || value.slice(0, -1).includes('*') || /[?[\]]/.test(value)) {
        throw adError('Only a trailing wildcard on a string attribute is supported.');
      }
      return { op: 'prefix', attribute, value: value.slice(0, -1) };
    }
    if (type === 'integer' && (!/^-?\d+$/.test(value) || !Number.isSafeInteger(Number(value)))) {
      throw adError('The filter attribute requires an integer value.');
    }
    return { op: 'eq', attribute, value: { type, value: type === 'integer' ? Number(value) : value } };
  }

  function adObject(o, props, type) {
    const D = WS.directory;
    const objectClass = D.structuralClass(o);
    const fields = {
      DistinguishedName: o.distinguishedName, Name: o.rdnValue,
      ObjectClass: objectClass, ObjectGUID: o.objectGuid
    };
    if (typeof o.passwordLastSetAt === 'number') {
      fields.PasswordLastSet = o.passwordLastSetAt > 0 ? new Date(o.passwordLastSetAt) : null;
    }
    if (o.objectSid) fields.SID = o.objectSid;
    const aliases = {
      samaccountname: 'SamAccountName', userprincipalname: 'UserPrincipalName',
      givenname: 'GivenName', sn: 'Surname', description: 'Description', displayname: 'DisplayName',
      useraccountcontrol: 'UserAccountControl', primarygroupid: 'PrimaryGroupID',
      badpwdcount: 'BadLogonCount', lockouttime: 'AccountLockoutTime',
      grouptype: 'GroupType', dnshostname: 'DNSHostName', serviceprincipalname: 'ServicePrincipalName'
    };
    for (const [key, name] of Object.entries(aliases)) {
      const values = D.attribute(o, key);
      if (!values.length) continue;
      fields[name] = key === 'serviceprincipalname' ? values : values.length === 1 ? values[0] : values;
    }
    if (typeof fields.UserAccountControl === 'number') fields.Enabled = (fields.UserAccountControl & 2) === 0;
    const lockoutTime = Number(fields.AccountLockoutTime || 0);
    const lockoutMinutes = Number(D.accountLockoutPolicy?.lockoutDurationMinutes ?? o.lockoutDurationMinutes ?? 15);
    fields.LockedOut = lockoutTime > 0 && (lockoutMinutes <= 0 || Date.now() - lockoutTime < lockoutMinutes * 60 * 1000);
    fields.AccountLockoutTime = lockoutTime > 0 ? new Date(lockoutTime) : null;
    if (fields.BadLogonCount == null) fields.BadLogonCount = 0;
    if (typeof fields.GroupType === 'number') {
      const bits = fields.GroupType >>> 0;
      fields.GroupScope = ({ 2: 'Global', 4: 'DomainLocal', 8: 'Universal' })[bits & 14];
      fields.GroupCategory = bits & 0x80000000 ? 'Security' : 'Distribution';
    }
    const defaults = (DEFAULTS[type] || DEFAULTS[objectClass] || DEFAULTS.object);
    const requested = toArray(props).map(toStr);
    const all = requested.includes('*');
    const names = new Set([...defaults, ...requested.map(attrName)]);
    const out = {};
    for (const [key, value] of Object.entries(fields)) if (all || names.has(key)) out[key] = value;
    return psobj('Microsoft.ActiveDirectory.Management.' + (type === 'object' ? 'ADObject' : TYPE_CLASS[objectClass] || 'ADObject'),
      out, { str: o.distinguishedName, hidden: { __adid: o.id } });
  }

  // Only the implemented Directory Engine write subset is exposed. Each
  // command submits one authorized mutation with an exact read revision.
  const AD_NEW_TYPES = {
    'New-ADUser': 'user', 'New-ADGroup': 'group',
    'New-ADComputer': 'computer', 'New-ADOrganizationalUnit': 'organizationalUnit'
  };
  const AD_SET_TYPES = {
    'Set-ADUser': 'user', 'Set-ADGroup': 'group',
    'Set-ADOrganizationalUnit': 'organizationalUnit', 'Set-ADObject': 'object'
  };
  const AD_REMOVE_TYPES = {
    'Remove-ADUser': 'user', 'Remove-ADGroup': 'group', 'Remove-ADComputer': 'computer',
    'Remove-ADOrganizationalUnit': 'organizationalUnit', 'Remove-ADObject': 'object'
  };
  const AD_WRITE_NAMES = new Set([
    ...Object.keys(AD_NEW_TYPES), ...Object.keys(AD_SET_TYPES), ...Object.keys(AD_REMOVE_TYPES),
    'Enable-ADAccount', 'Disable-ADAccount', 'Unlock-ADAccount', 'Set-ADAccountPassword',
    'Set-ADDefaultDomainPasswordPolicy',
    'Rename-ADObject', 'Move-ADObject', 'Add-ADGroupMember', 'Remove-ADGroupMember', 'Add-ADPrincipalGroupMembership'
  ]);
  const AD_WRITE_FIELDS = new Map([
    ['givenname', 'givenName'], ['surname', 'sn'], ['sn', 'sn'],
    ['displayname', 'displayName'], ['description', 'description'],
    ['samaccountname', 'sAMAccountName'], ['userprincipalname', 'userPrincipalName'],
    ['dnshostname', 'dNSHostName'], ['serviceprincipalname', 'servicePrincipalName']
  ]);
  const AD_COMMON_PARAMS = new Set([
    'WhatIf', 'Confirm', 'Verbose', 'Debug', 'ErrorAction', 'WarningAction',
    'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable',
    'OutVariable', 'OutBuffer', 'PipelineVariable'
  ]);
  function requireAdParams(p, allowed) {
    for (const key of Object.keys(p)) {
      if (p[key] != null && !AD_COMMON_PARAMS.has(key) && !allowed.includes(key)) {
        throw adError('Parameter -' + key + ' is not supported for this command.');
      }
    }
  }
  function adWriteAttributes(p, direct, tables = [], allowClear = false) {
    const bag = {};
    function assign(key, value, clear = false) {
      const name = AD_WRITE_FIELDS.get(String(key).toLowerCase());
      if (!name) throw adError('The attribute ' + key + ' is not supported for directory writes.');
      if (Object.prototype.hasOwnProperty.call(bag, name)) throw adError('Duplicate change for attribute ' + name + '.');
      const values = clear ? [] : toArray(value);
      if (values.some(item => typeof item !== 'string') || (!clear && !values.length)
        || (name !== 'servicePrincipalName' && values.length > 1)) {
        throw adError('Invalid value for attribute ' + name + '.', 'DIRECTORY_SCHEMA_VIOLATION');
      }
      bag[name] = values.map(value => ({ type: 'string', value }));
    }
    for (const field of direct) if (p[field] != null) assign(field, p[field]);
    for (const field of tables) if (p[field] != null) {
      for (const [key, value] of p[field].entries()) assign(key, value);
    }
    if (allowClear) for (const field of toArray(p.Clear)) assign(field, null, true);
    return bag;
  }

  async function adWriteProcess(name, ctx, p, session, guard) {
    const D = WS.directory;
    const domainResponse = await D.domain();
    const domain = domainResponse.result;
    const partitionId = domain.namingContextPartitionId;
    const revision = domainResponse.directoryRevision;
    const type = AD_NEW_TYPES[name] || AD_SET_TYPES[name] || AD_REMOVE_TYPES[name];
    const text = value => toStr(value);
    const integer = value => [{ type: 'integer', value }];
    const string = value => [{ type: 'string', value }];
    const assertRevision = actual => {
      guard();
      if (actual !== revision) throw adError('The Directory changed while resolving this command. Repeat the command.', 'DIRECTORY_REVISION_CONFLICT');
    };
    const resolve = async (identity, expectedType = null) => {
      const id = identity?.__hidden?.__adid || text(identity);
      const result = await D.findIdentityWithRevision(id, typeof expectedType === 'string' && expectedType !== 'object' ? expectedType : null, partitionId);
      guard();
      if (!result || (Array.isArray(expectedType) && !expectedType.includes(D.structuralClass(result.object)))) {
        throw adError('Cannot find an object with identity: ' + text(identity), 'DIRECTORY_NOT_FOUND');
      }
      assertRevision(result.directoryRevision);
      return result.object;
    };
    const read = async args => {
      const result = await D.get({ partitionId, ...args });
      assertRevision(result.directoryRevision);
      return result.result;
    };
    const confirm = async (action, target, high = false) => {
      const accepted = await ctx.confirm(action, target, high ? { impact: 'High' } : {});
      guard();
      return accepted;
    };
    const pass = (response, kind) => {
      if (!p.PassThru) return;
      if (!response?.result || response.result.redacted || !Array.isArray(response.result.objectClasses)) {
        ctx.warn('The operation completed, but the resulting object is not readable in the current session.');
        return;
      }
      ctx.out(adObject(response.result, [], kind || D.structuralClass(response.result)));
    };
    const uac = (object, enabled) => {
      const values = D.attribute(object, 'userAccountControl');
      if (values.length !== 1 || !Number.isSafeInteger(values[0])) {
        throw adError('The current userAccountControl value is not readable.', 'DIRECTORY_NOT_AUTHORIZED');
      }
      return integer((enabled ? (values[0] & ~2) : (values[0] | 2)) >>> 0);
    };

    if (name === 'Set-ADDefaultDomainPasswordPolicy') {
      requireAdParams(p, ['Identity', 'MinPasswordLength', 'ComplexityEnabled', 'MaxPasswordAge',
        'MinPasswordAge', 'PasswordHistoryCount', 'LockoutThreshold', 'LockoutDuration',
        'LockoutObservationWindow', 'ReversibleEncryptionEnabled', 'PassThru']);
      const inventory = await D.gpos({});
      assertRevision(inventory.directoryRevision);
      const defaultPolicy = inventory.result.find(entry => entry.partitionId === partitionId
        && entry.object?.attributes?.displayName?.some(value => value.type === 'string'
          && value.value === 'Default Domain Policy'));
      if (!defaultPolicy) throw adError('The Default Domain Policy GPO was not found.', 'DIRECTORY_NOT_FOUND');
      const currentGpt = await D.readGpoPolicy(defaultPolicy.object.id, 'computer');
      assertRevision(currentGpt.directoryRevision);
      const updates = {};
      const setInteger = (parameter, key, min, max, convert = value => Number(value)) => {
        if (p[parameter] == null) return;
        const value = convert(p[parameter]);
        if (!Number.isSafeInteger(value) || value < min || value > max) {
          throw adError(parameter + ' is outside the supported domain policy range.', 'DIRECTORY_SCHEMA_VIOLATION');
        }
        updates[key] = String(value);
      };
      setInteger('MinPasswordLength', 'MinimumPasswordLength', 0, 128);
      setInteger('PasswordHistoryCount', 'PasswordHistorySize', 0, 24);
      setInteger('LockoutThreshold', 'LockoutBadCount', 0, 999);
      setInteger('MaxPasswordAge', 'MaximumPasswordAge', 0, 999, spanDays);
      setInteger('MinPasswordAge', 'MinimumPasswordAge', 0, 998, spanDays);
      setInteger('LockoutDuration', 'LockoutDuration', 0, 99999, spanMinutes);
      setInteger('LockoutObservationWindow', 'ResetLockoutCount', 1, 99999, spanMinutes);
      if (p.ComplexityEnabled != null) {
        if (typeof p.ComplexityEnabled !== 'boolean') throw adError('ComplexityEnabled must be Boolean.');
        updates.PasswordComplexity = p.ComplexityEnabled ? '1' : '0';
      }
      if (p.ReversibleEncryptionEnabled != null) {
        if (typeof p.ReversibleEncryptionEnabled !== 'boolean') throw adError('ReversibleEncryptionEnabled must be Boolean.');
        updates.ClearTextPassword = p.ReversibleEncryptionEnabled ? '1' : '0';
      }
      if (!Object.keys(updates).length) throw adError('Specify at least one domain password or lockout policy setting.');
      const readExisting = key => Number(currentGpt.result.securityTemplateEntries?.find(entry =>
        entry.section.toLowerCase() === 'system access' && entry.name.toLowerCase() === key.toLowerCase())?.value ?? 0);
      const maxAge = updates.MaximumPasswordAge != null ? Number(updates.MaximumPasswordAge) : readExisting('MaximumPasswordAge');
      const minAge = updates.MinimumPasswordAge != null ? Number(updates.MinimumPasswordAge) : readExisting('MinimumPasswordAge');
      if (maxAge > 0 && minAge >= maxAge) {
        throw adError('MinimumPasswordAge must be less than MaximumPasswordAge unless MaximumPasswordAge is zero.');
      }
      if (!await confirm('Set Default Domain Policy', defaultPolicy.object.distinguishedName)) return;
      const sections = new Map();
      for (const entry of currentGpt.result.securityTemplateEntries || []) {
        const section = String(entry.section || '').trim();
        const key = String(entry.name || '').trim();
        if (!section || !key) continue;
        if (section.toLowerCase() === 'system access'
          && Object.keys(updates).some(updateKey => updateKey.toLowerCase() === key.toLowerCase())) continue;
        if (!sections.has(section)) sections.set(section, new Map());
        sections.get(section).set(key, String(entry.value));
      }
      const systemAccess = sections.get('System Access') || new Map();
      for (const [key, value] of Object.entries(updates)) systemAccess.set(key, value);
      sections.set('System Access', systemAccess);
      const content = Array.from(sections.entries()).map(([section, values]) =>
        '[' + section + ']\r\n' + Array.from(values.entries()).map(([key, value]) => key + ' = ' + value).join('\r\n')
      ).join('\r\n') + '\r\n';
      const bytes = new TextEncoder().encode(content);
      let binary = '';
      for (const byte of bytes) binary += String.fromCharCode(byte);
      const contentBase64 = btoa(binary);
      await D.updateGpoPolicy({
        gpoObjectId: defaultPolicy.object.id,
        category: 'computer',
        relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
        contentBase64
      }, revision);
      guard();
      if (p.PassThru) {
        const updated = await D.domainPasswordPolicy();
        guard();
        ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADDefaultDomainPasswordPolicy', {
          DistinguishedName: defaultPolicy.object.distinguishedName,
          ComplexityEnabled: updated.passwordComplexityEnabled,
          LockoutDuration: span(updated.lockoutDurationMinutes),
          LockoutObservationWindow: span(updated.lockoutObservationWindowMinutes),
          LockoutThreshold: updated.lockoutThreshold,
          MaxPasswordAge: span(updated.maximumPasswordAgeDays * 1440),
          MinPasswordAge: span(updated.minimumPasswordAgeDays * 1440),
          MinPasswordLength: updated.minimumPasswordLength,
          PasswordHistoryCount: updated.passwordHistoryCount,
          ReversibleEncryptionEnabled: updated.reversibleEncryptionEnabled,
          objectClass: ['domainDNS'], objectGuid: domain.domainGuid
        }));
      }
      return;
    }
    if (AD_NEW_TYPES[name]) {
      const direct = type === 'user'
        ? ['GivenName', 'Surname', 'DisplayName', 'SamAccountName', 'UserPrincipalName', 'Description']
        : type === 'group' || type === 'computer' ? ['Description', 'SamAccountName'] : ['Description'];
      requireAdParams(p, ['Name', 'Path', 'PassThru', ...direct,
        ...(type === 'group' ? ['GroupScope', 'GroupCategory'] : []),
        ...(type === 'user' || type === 'computer' ? ['Enabled'] : [])]);
      if (type === 'user' && p.Enabled === true) {
        throw adError('Create the User disabled, set its password with Set-ADAccountPassword -Reset, then enable the account.');
      }
      const attributes = adWriteAttributes(p, direct);
      const objectName = text(p.Name);
      if (!objectName.trim()) throw adError('The object Name is required.', 'DIRECTORY_SCHEMA_VIOLATION');
      if (type === 'user' || type === 'group' || type === 'computer') {
        const sam = p.SamAccountName != null ? text(p.SamAccountName) : type === 'computer' ? objectName + '$' : objectName;
        attributes.sAMAccountName = string(sam);
      }
      if (type === 'user') attributes.userAccountControl = integer(514);
      if (type === 'computer') attributes.userAccountControl = integer(p.Enabled === false ? 4098 : 4096);
      if (type === 'group') {
        const scope = ({ Global: 2, DomainLocal: 4, Universal: 8 })[p.GroupScope];
        if (!scope) throw adError('A supported GroupScope is required.');
        attributes.groupType = integer(p.GroupCategory === 'Distribution' ? scope : (scope | 0x80000000));
      }
      const root = await read({ objectId: domain.rootObjectId });
      const parent = p.Path ? await read({ distinguishedName: text(p.Path) })
        : type === 'organizationalUnit' ? root
          : await read({ distinguishedName: 'CN=' + (type === 'computer' ? 'Computers' : 'Users') + ',' + root.distinguishedName });
      if (!(await confirm('New', (type === 'organizationalUnit' ? 'OU=' : 'CN=') + objectName + ',' + parent.distinguishedName))) return;
      pass(await D.create({ partitionId, parentObjectId: parent.id, objectClass: type, rdnValue: objectName, attributes }, revision), type);
      return;
    }
    if (AD_SET_TYPES[name]) {
      const direct = type === 'user' ? ['GivenName', 'Surname', 'DisplayName', 'SamAccountName', 'UserPrincipalName', 'Description']
        : type === 'object' ? ['Description', 'DisplayName'] : ['Description'];
      const tableFields = type === 'user' || type === 'object' ? ['Replace', 'Clear'] : [];
      requireAdParams(p, ['Identity', 'PassThru', ...direct, ...tableFields, ...(type === 'user' ? ['Enabled'] : [])]);
      const target = await resolve(p.Identity, type);
      const attributes = adWriteAttributes(p, direct, tableFields.includes('Replace') ? ['Replace'] : [], tableFields.includes('Clear'));
      if (type === 'user' && p.Enabled != null) attributes.userAccountControl = uac(target, p.Enabled);
      if (!(await confirm('Set', target.distinguishedName))) return;
      if (Object.keys(attributes).length) pass(await D.update(target.id, attributes, revision), type);
      else if (p.PassThru) ctx.out(adObject(target, [], type));
      return;
    }
    if (AD_REMOVE_TYPES[name]) {
      requireAdParams(p, ['Identity', 'Recursive']);
      if (p.Recursive) throw adError('Recursive deletion is not implemented by the Host Directory Engine.');
      const target = await resolve(p.Identity, type);
      if (await confirm('Remove', target.distinguishedName, true)) await D.remove(target.id, revision);
      return;
    }
    if (name === 'Unlock-ADAccount') {
      requireAdParams(p, ['Identity']);
      const target = await resolve(p.Identity, 'user');
      if (await confirm('Unlock', target.distinguishedName)) {
        await D.unlockAccount(target.id, revision);
      }
      return;
    }
    if (name === 'Enable-ADAccount' || name === 'Disable-ADAccount') {
      requireAdParams(p, ['Identity', 'PassThru']);
      const target = await resolve(p.Identity, ['user', 'computer']);
      const attributes = { userAccountControl: uac(target, name === 'Enable-ADAccount') };
      if (await confirm('Set', target.distinguishedName)) pass(await D.update(target.id, attributes, revision));
      return;
    }
    if (name === 'Move-ADObject' || name === 'Rename-ADObject') {
      requireAdParams(p, ['Identity', 'PassThru', name === 'Move-ADObject' ? 'TargetPath' : 'NewName']);
      const target = await resolve(p.Identity);
      if (name === 'Move-ADObject') {
        const parent = await read({ distinguishedName: text(p.TargetPath) });
        if (await confirm('Move', target.distinguishedName + ' → ' + parent.distinguishedName)) pass(await D.move(target.id, parent.id, revision), 'object');
      } else if (await confirm('Rename', target.distinguishedName + ' → ' + text(p.NewName))) {
        pass(await D.rename(target.id, text(p.NewName), revision), 'object');
      }
      return;
    }
    if (name === 'Add-ADGroupMember' || name === 'Remove-ADGroupMember' || name === 'Add-ADPrincipalGroupMembership') {
      const principalFirst = name === 'Add-ADPrincipalGroupMembership';
      requireAdParams(p, ['Identity', principalFirst ? 'MemberOf' : 'Members', 'PassThru']);
      const values = toArray(principalFirst ? p.MemberOf : p.Members);
      if (values.length !== 1) throw adError('Membership writes require exactly one member/group per command; batch writes are not atomic.');
      const group = await resolve(principalFirst ? values[0] : p.Identity, 'group');
      const member = await resolve(principalFirst ? p.Identity : values[0], ['user', 'group', 'computer']);
      const removing = name === 'Remove-ADGroupMember';
      if (!await confirm(removing ? 'Remove member' : 'Add member', member.distinguishedName + ' → ' + group.distinguishedName, removing)) return;
      await (removing ? D.removeMember(group.id, member.id, revision) : D.addMember(group.id, member.id, revision));
      if (p.PassThru) {
        guard();
        try { pass(await D.get({ partitionId, objectId: group.id }), 'group'); }
        catch { ctx.warn('Membership was changed, but the group could not be read afterwards.'); }
      }
      return;
    }
    if (name === 'Set-ADAccountPassword') {
      requireAdParams(p, ['Identity', 'Reset', 'NewPassword', 'OldPassword']);
      const target = await resolve(p.Identity, 'user');
      if (!p.Reset && target.objectSid !== session.principalSid) {
        throw adError('Password change is limited to the signed-in account. Administrative recovery requires -Reset.', 'DIRECTORY_NOT_AUTHORIZED');
      }
      if (p.Reset && p.OldPassword != null) throw adError('Do not supply -OldPassword with -Reset.');
      if (!await confirm('Set-ADAccountPassword', target.distinguishedName)) return;
      let old = p.OldPassword?.value, next = p.NewPassword?.value;
      if (!p.Reset && old === undefined) old = await ctx.prompt('Current password: ', { secure: true });
      if (next === undefined) {
        next = await ctx.prompt('New password: ', { secure: true });
        const repeat = await ctx.prompt('Confirm new password: ', { secure: true });
        if (next !== repeat) throw adError('The passwords do not match.', 'PASSWORD_POLICY_VIOLATION');
      }
      guard();
      if (typeof next !== 'string' || (!p.Reset && typeof old !== 'string')) throw adError('Password entry cancelled.');
      try {
        if (p.Reset) await D.resetPassword(target.id, next, revision);
        else await D.changePassword(old, next, revision);
      } finally { old = next = undefined; }
      if (!p.Reset || target.objectSid === session.principalSid) ctx.warn('Sign in again before running another directory command.');
      return;
    }
    throw adError(name + ' has not yet been migrated to the Host Directory Engine.');
  }

  async function adProcess(name, ctx, p) {
    const D = WS.directory;
    try {
      if (p.Server != null || p.Credential != null || p.IncludeDeletedObjects) {
        throw adError('ActiveDirectory uses the current Host domain session; Server, Credential and deleted-object options are not supported.');
      }
      const guard = D.captureIdentityGuard();
      const type = AD_QUERY_TYPES[name];
      const session = await D.session();
      guard();
      if (!session.authenticated) throw adError('Sign in to Host Directory in Active Directory Users and Computers first.', 'AuthenticationRequired');
      if (AD_WRITE_NAMES.has(name)) return await adWriteProcess(name, ctx, p, session, guard);
      if (name === 'Get-ADDefaultDomainPasswordPolicy') {
        requireAdParams(p, ['Identity', 'Current']);
        const domainResponse = await D.domain();
        const domain = domainResponse.result;
        const root = await D.get({ partitionId: domain.namingContextPartitionId, objectId: domain.rootObjectId });
        const policy = await D.domainPasswordPolicy();
        guard();
        ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADDefaultDomainPasswordPolicy', {
          ComplexityEnabled: policy.passwordComplexityEnabled,
          DistinguishedName: root.result.distinguishedName,
          LockoutDuration: span(policy.lockoutDurationMinutes),
          LockoutObservationWindow: span(policy.lockoutObservationWindowMinutes),
          LockoutThreshold: policy.lockoutThreshold,
          MaxPasswordAge: span(policy.maximumPasswordAgeDays * 1440),
          MinPasswordAge: span(policy.minimumPasswordAgeDays * 1440),
          MinPasswordLength: policy.minimumPasswordLength,
          objectClass: ['domainDNS'], objectGuid: domain.domainGuid,
          PasswordHistoryCount: policy.passwordHistoryCount,
          ReversibleEncryptionEnabled: policy.reversibleEncryptionEnabled
        }));
        return;
      }
      if (name === 'Search-ADAccount') {
        requireAdParams(p, ['LockedOut', 'AccountDisabled', 'PasswordNeverExpires',
          'AccountInactive', 'PasswordExpired', 'UsersOnly', 'ComputersOnly', 'SearchBase']);
        if (p.AccountInactive) {
          throw adError('Search-ADAccount does not yet model inactivity evaluation.');
        }
        if (p.UsersOnly && p.ComputersOnly) throw adError('UsersOnly and ComputersOnly cannot be used together.');
        const domain = (await D.domain()).result;
        const lockoutPolicy = await D.accountLockoutPolicy();
        const passwordPolicy = p.PasswordExpired ? await D.domainPasswordPolicy() : null;
        const query = await D.searchAll({ partitionId: domain.namingContextPartitionId,
          ...(p.SearchBase ? { baseDn: toStr(p.SearchBase) } : {}), scope: 'subtree' });
        guard();
        const isLocked = lockoutTime => lockoutTime > 0 && Date.now() >= lockoutTime
          && (lockoutPolicy.durationMs === 0 || Date.now() - lockoutTime < lockoutPolicy.durationMs);
        const isPasswordExpired = (object, uac) => {
          if (!passwordPolicy || D.structuralClass(object) !== 'user'
            || (uac & 0x10000) !== 0 || passwordPolicy.maximumPasswordAgeDays <= 0) return false;
          const lastSet = Number(object.passwordLastSetAt || 0);
          return lastSet <= 0 || Date.now() - lastSet
            >= passwordPolicy.maximumPasswordAgeDays * 24 * 60 * 60 * 1000;
        };
        const objects = query.objects.filter(o => {
          const objectType = D.structuralClass(o);
          if (!['user', 'computer'].includes(objectType)) return false;
          if (p.UsersOnly && objectType !== 'user') return false;
          if (p.ComputersOnly && objectType !== 'computer') return false;
          const uacValues = D.attribute(o, 'userAccountControl');
          const uac = Number(uacValues[0] || 0);
          const lockoutValues = D.attribute(o, 'lockoutTime');
          const lockoutTime = Number(lockoutValues[0] || 0);
          const locked = isLocked(lockoutTime);
          if (p.LockedOut && !locked) return false;
          if (p.AccountDisabled && !(uac & 2)) return false;
          if (p.PasswordNeverExpires && !(uac & 0x10000)) return false;
          if (p.PasswordExpired && !isPasswordExpired(o, uac)) return false;
          return true;
        });
        for (const o of objects) {
          const base = adObject(o, ['DistinguishedName', 'Name', 'SamAccountName', 'SID'], D.structuralClass(o));
          const uac = Number(D.attribute(o, 'userAccountControl')[0] || 0);
          const lockoutTime = Number(D.attribute(o, 'lockoutTime')[0] || 0);
          const locked = isLocked(lockoutTime);
          ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADAccount', {
            DistinguishedName: o.distinguishedName, Enabled: !(uac & 2), LockedOut: locked,
            AccountLockoutTime: lockoutTime ? new Date(lockoutTime) : null,
            PasswordLastSet: o.passwordLastSetAt ? new Date(o.passwordLastSetAt) : null,
            PasswordExpired: isPasswordExpired(o, uac),
            BadLogonCount: (() => {
              const count = Number(D.attribute(o, 'badPwdCount')[0] || 0);
              const lastFailure = Number(D.attribute(o, 'badPasswordTime')[0] || 0);
              return lastFailure > 0 && Date.now() - lastFailure > lockoutPolicy.observationWindowMs ? 0 : count;
            })(),
            Name: o.rdnValue, ObjectClass: D.structuralClass(o), ObjectGUID: o.objectGuid,
            SamAccountName: D.attribute(o, 'sAMAccountName')[0] || null, SID: o.objectSid || null
          }, { str: o.distinguishedName, hidden: { __adid: o.id } }));
        }
        return;
      }
      if (type) {
        const domain = (await D.domain()).result;
        const partitionId = domain.namingContextPartitionId;
        if (p.Identity != null) {
          const id = p.Identity && p.Identity.__hidden && p.Identity.__hidden.__adid || toStr(p.Identity);
          const object = await D.findIdentity(id, type === 'object' ? null : type, partitionId);
          if (!object) throw adError('Cannot find an object with identity: ' + toStr(p.Identity), 'DIRECTORY_NOT_FOUND');
          ctx.out(adObject(object, p.Properties, type));
          return;
        }
        const filter = adFilter(p);
        const classFilter = type === 'object' ? undefined : { op: 'eq', attribute: 'objectClass', value: { type: 'string', value: type } };
        const combined = filter && classFilter ? { op: 'and', filters: [classFilter, filter] } : filter || classFilter;
        const scope = ({ Base: 'base', OneLevel: 'one-level', Subtree: 'subtree' })[p.SearchScope] || 'subtree';
        const query = await D.searchAll({ partitionId, ...(p.SearchBase ? { baseDn: p.SearchBase } : {}), scope,
          ...(combined ? { filter: combined } : {}) });
        const objects = query.objects.filter(o => type === 'object' || D.structuralClass(o) === type);
        const limit = p.ResultSetSize == null ? objects.length : Math.max(0, p.ResultSetSize);
        for (const object of objects.slice(0, limit)) ctx.out(adObject(object, p.Properties, type));
        return;
      }
      if (name === 'Get-ADGroupMember' || name === 'Get-ADPrincipalGroupMembership') {
        const domain = (await D.domain()).result;
        const groupMembers = name === 'Get-ADGroupMember';
        const id = p.Identity && p.Identity.__hidden && p.Identity.__hidden.__adid || toStr(p.Identity);
        const object = await D.findIdentity(id, groupMembers ? 'group' : null, domain.namingContextPartitionId);
        if (!object) throw adError('Directory object not found.', 'DIRECTORY_NOT_FOUND');
        const response = groupMembers ? await D.members(object.id, !!p.Recursive) : await D.memberOf(object.id);
        for (const row of groupMembers ? response.result.members : response.result.groups) {
          ctx.out(adObject(groupMembers ? row.object : row.group, ['SamAccountName'], 'object'));
        }
        return;
      }
      if (name === 'Get-ADDomain') {
        const domain = (await D.domain()).result;
        if (p.Identity != null && ![domain.dnsName, domain.netbiosName, domain.domainGuid, domain.domainSid].some(v => String(v).toLowerCase() === toStr(p.Identity).toLowerCase())) {
          throw adError('Directory domain not found.', 'DIRECTORY_NOT_FOUND');
        }
        const root = (await D.get({ partitionId: domain.namingContextPartitionId, objectId: domain.rootObjectId })).result;
        ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADDomain', {
          DNSRoot: domain.dnsName, NetBIOSName: domain.netbiosName, DomainSID: domain.domainSid,
          ObjectGUID: domain.domainGuid, DistinguishedName: root.distinguishedName, DomainMode: domain.functionalLevel
        }, { str: root.distinguishedName }));
        return;
      }
      throw adError(name + ' has not yet been migrated to the Host Directory Engine.');
    } catch (cause) {
      const code = cause.code || 'DirectoryEngineUnavailable';
      ctx.throw({ message: cause.message || String(cause), category: code === 'DIRECTORY_NOT_FOUND' ? 'ObjectNotFound'
        : code === 'AuthenticationRequired' || code === 'DIRECTORY_NOT_AUTHORIZED' ? 'PermissionDenied' : 'NotSpecified',
        target: '', exception: 'ADException', id: code + ',' + adCls(name) });
    }
  }

  const userAttrParams = { GivenName: {}, Surname: {}, Initials: {}, DisplayName: {}, SamAccountName: {}, UserPrincipalName: {}, Description: {}, Department: {}, Title: {}, Office: {}, Company: {}, EmailAddress: {}, OfficePhone: {}, MobilePhone: {}, City: {}, StreetAddress: {}, State: {}, PostalCode: {}, Country: {}, Manager: { type: 'object' }, HomeDirectory: {}, HomeDrive: {}, ProfilePath: {}, ScriptPath: {}, ChangePasswordAtLogon: { type: 'bool' }, PasswordNeverExpires: { type: 'bool' }, CannotChangePassword: { type: 'bool' } };
  adCmd({ name: 'Get-ADUser', synopsis: 'Gets one or more Active Directory users.', params: getParams() });
  adCmd({ name: 'New-ADUser', shouldProcess: true, synopsis: 'Creates a new Active Directory user.',
    params: { Name: { pos: 0, mandatory: true }, Path: {}, AccountPassword: { type: 'securestring' }, Enabled: { type: 'bool' }, PassThru: { type: 'switch' }, OtherAttributes: { type: 'hashtable' }, ...userAttrParams } });
  const identParam = { Identity: { type: 'object', pos: 0, mandatory: true, pipe: 'value' } };
  adCmd({ name: 'Set-ADUser', shouldProcess: true, synopsis: 'Modifies an Active Directory user.',
    params: { ...identParam, Enabled: { type: 'bool' }, Replace: { type: 'hashtable' }, Add: { type: 'hashtable' }, Clear: { type: 'string[]' }, Remove: { type: 'hashtable' }, PassThru: { type: 'switch' }, ...userAttrParams } });
  const removeCmd = (name, type, cls) => adCmd({ name, shouldProcess: true, impact: 'High', params: { ...identParam, Recursive: { type: 'switch' } } });
  removeCmd('Remove-ADUser', 'user', 'ADUser');
  removeCmd('Remove-ADGroup', 'group', 'ADGroup');
  removeCmd('Remove-ADComputer', 'computer', 'ADComputer');
  removeCmd('Remove-ADOrganizationalUnit', 'organizationalUnit', 'ADOrganizationalUnit');
  removeCmd('Remove-ADObject', null, 'ADObject');
  for (const [verb, on] of [['Enable', true], ['Disable', false]]) {
    adCmd({ name: `${verb}-ADAccount`, shouldProcess: true, params: { ...identParam, PassThru: { type: 'switch' } } });
  }
  adCmd({ name: 'Unlock-ADAccount', shouldProcess: true, params: identParam });
  adCmd({ name: 'Set-ADAccountPassword', shouldProcess: true, synopsis: "Modifies the password of an Active Directory account.",
    params: { ...identParam, NewPassword: { type: 'securestring' }, OldPassword: { type: 'securestring' }, Reset: { type: 'switch' }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Search-ADAccount', params: { LockedOut: { type: 'switch' }, AccountDisabled: { type: 'switch' }, PasswordNeverExpires: { type: 'switch' }, AccountInactive: { type: 'switch' }, PasswordExpired: { type: 'switch' }, UsersOnly: { type: 'switch' }, ComputersOnly: { type: 'switch' }, SearchBase: {} } });

  /* ---- groups ---- */
  adCmd({ name: 'Get-ADGroup', synopsis: 'Gets one or more Active Directory groups.', params: getParams() });
  adCmd({ name: 'New-ADGroup', shouldProcess: true, synopsis: 'Creates an Active Directory group.',
    params: { Name: { pos: 0, mandatory: true }, GroupScope: { type: 'enum', pos: 1, mandatory: true, values: ['DomainLocal', 'Global', 'Universal'], enumType: 'Microsoft.ActiveDirectory.Management.ADGroupScope' }, GroupCategory: { type: 'enum', values: ['Distribution', 'Security'], enumType: 'Microsoft.ActiveDirectory.Management.ADGroupCategory' }, Path: {}, Description: {}, DisplayName: {}, SamAccountName: {}, ManagedBy: { type: 'object' }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Set-ADGroup', shouldProcess: true, params: { ...identParam, Description: {}, DisplayName: {}, GroupScope: { type: 'enum', values: ['DomainLocal', 'Global', 'Universal'] }, GroupCategory: { type: 'enum', values: ['Distribution', 'Security'] }, ManagedBy: { type: 'object' }, PassThru: { type: 'switch' } } });
  const memberParams = { Identity: { type: 'object', pos: 0, mandatory: true }, Members: { type: 'object[]', pos: 1, mandatory: true, pipe: 'value', alias: ['Member'] }, PassThru: { type: 'switch' } };
  adCmd({ name: 'Add-ADGroupMember', shouldProcess: true, synopsis: 'Adds one or more members to an Active Directory group.', params: memberParams });
  adCmd({ name: 'Remove-ADGroupMember', shouldProcess: true, impact: 'High', params: memberParams });
  adCmd({ name: 'Get-ADGroupMember', synopsis: 'Gets the members of an Active Directory group.', params: { Identity: { type: 'object', pos: 0, mandatory: true, pipe: 'value' }, Recursive: { type: 'switch' } } });
  adCmd({ name: 'Get-ADPrincipalGroupMembership', params: { Identity: { type: 'object', pos: 0, mandatory: true, pipe: 'value' } } });
  adCmd({ name: 'Add-ADPrincipalGroupMembership', shouldProcess: true, params: { Identity: { type: 'object', pos: 0, mandatory: true, pipe: 'value' }, MemberOf: { type: 'object[]', pos: 1, mandatory: true } } });

  /* ---- OUs, computers, generic objects ---- */
  adCmd({ name: 'Get-ADOrganizationalUnit', synopsis: 'Gets one or more Active Directory organizational units.', params: getParams() });
  adCmd({ name: 'New-ADOrganizationalUnit', shouldProcess: true, synopsis: 'Creates an Active Directory organizational unit.',
    params: { Name: { pos: 0, mandatory: true }, Path: {}, Description: {}, ProtectedFromAccidentalDeletion: { type: 'bool' }, City: {}, State: {}, PostalCode: {}, Country: {}, StreetAddress: {}, ManagedBy: { type: 'object' }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Set-ADOrganizationalUnit', shouldProcess: true, params: { ...identParam, Description: {}, ProtectedFromAccidentalDeletion: { type: 'bool' }, City: {}, State: {}, PostalCode: {}, Country: {}, StreetAddress: {}, ManagedBy: { type: 'object' }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Get-ADComputer', synopsis: 'Gets one or more Active Directory computers.', params: getParams() });
  adCmd({ name: 'New-ADComputer', shouldProcess: true, params: { Name: { pos: 0, mandatory: true }, Path: {}, Description: {}, Enabled: { type: 'bool' }, SamAccountName: {}, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Get-ADObject', synopsis: 'Gets one or more Active Directory objects.', params: getParams({ IncludeDeletedObjects: { type: 'switch' } }) });
  adCmd({ name: 'Set-ADObject', shouldProcess: true, params: { ...identParam, ProtectedFromAccidentalDeletion: { type: 'bool' }, Description: {}, DisplayName: {}, Replace: { type: 'hashtable' }, Clear: { type: 'string[]' }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Move-ADObject', shouldProcess: true, synopsis: 'Moves an Active Directory object or a container of objects to a different container or domain.', params: { ...identParam, TargetPath: { pos: 1, mandatory: true }, PassThru: { type: 'switch' } } });
  adCmd({ name: 'Rename-ADObject', shouldProcess: true, params: { ...identParam, NewName: { pos: 1, mandatory: true }, PassThru: { type: 'switch' } } });

  /* ---- domain, forest, DC, password policy ---- */
  adCmd({ name: 'Get-ADDomain', synopsis: 'Gets an Active Directory domain.', params: { Identity: { type: 'object', pos: 0 }, Current: {} } });
  cmdlet({ name: 'Get-ADForest', module: 'ActiveDirectory', params: { Identity: { type: 'object', pos: 0 } },
    async process(ctx) {
      if (!WS.directory?.forest) ctx.throw({ message: 'Get-ADForest requires an active Directory connection.', category: 'ResourceUnavailable', exception: 'InvalidOperationException', id: 'DirectoryUnavailable,Get-ADForest' });
      const res = await WS.directory.forest();
      if (!res?.ok) ctx.throw({ message: res?.error?.message || 'Failed to query AD forest.', category: 'OperationStopped', exception: 'ADException', id: 'ForestQueryFailed,Get-ADForest' });
      ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADForest', res.result || res));
    } });
  cmdlet({ name: 'Get-ADDomainController', module: 'ActiveDirectory', params: { Identity: { type: 'object', pos: 0 }, Discover: { type: 'switch' }, Filter: { type: 'object' } },
    async process(ctx, p) {
      try {
        if (p.Filter != null && toStr(p.Filter).trim() !== '*') {
          throw adError('Get-ADDomainController currently supports only the wildcard filter.');
        }
        if (p.Discover) {
          const dc = await WS.domain.locateDomainController();
          ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADDomainController', {
            Name: dc.netbiosComputerName, HostName: dc.dnsHostName, Domain: dc.dnsDomainName,
            Forest: dc.dnsForestName, Site: dc.dcSiteName, IPv4Address: dc.address,
            IsGlobalCatalog: Boolean(dc.flags & 4), IsPdcEmulator: Boolean(dc.flags & 1)
          }));
          return;
        }
        const controllers = await WS.domain.listDomainControllers();
        const identity = p.Identity == null ? null : toStr(p.Identity).toLowerCase();
        const selected = identity == null ? controllers : controllers.filter(dc =>
          [dc.id, dc.hostName, dc.dnsHostName, dc.distinguishedName, dc.ipv4Address]
            .some(value => value?.toLowerCase() === identity));
        if (identity != null && !selected.length) throw adError('Domain controller not found: ' + toStr(p.Identity), 'DIRECTORY_NOT_FOUND');
        for (const dc of selected) {
          if (!dc.dnsHostName) throw adError('Directory server object is missing for domain controller ' + dc.id, 'DIRECTORY_NOT_FOUND');
          ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADDomainController', {
            Name: dc.hostName, HostName: dc.dnsHostName, Domain: dc.domainDnsName, Site: dc.siteName,
            IPv4Address: dc.ipv4Address, ServerObjectDN: dc.distinguishedName, IsGlobalCatalog: dc.isGlobalCatalog,
            IsPdcEmulator: dc.isPdcEmulator, PromotionState: dc.promotionState
          }));
        }
      } catch (cause) {
        ctx.throw({ message: cause.message, category: 'OperationStopped', exception: 'ADException',
          id: (cause.code || 'ControllerQueryFailed') + ',Get-ADDomainController' });
      }
    } });
  const span = m => `${m >= 1440 ? Math.floor(m / 1440) + '.' : ''}${U.pad(Math.floor(m % 1440 / 60))}:${U.pad(m % 60)}:00`;
  adCmd({ name: 'Get-ADDefaultDomainPasswordPolicy', params: { Identity: { type: 'object', pos: 0 }, Current: {} } });
  const spanMinutes = v => { const m = toStr(v).match(/^(?:(\d+)\.)?(\d+):(\d\d)(?::\d\d)?$/); return m ? (+m[1] || 0) * 1440 + (+m[2]) * 60 + (+m[3]) : Math.round(PS.toNum(v)); };
  const spanDays = v => { const s = toStr(v); const m = s.match(/^(\d+)(?:\.(\d\d):\d\d:\d\d)?$/); return m ? +m[1] : Math.round(PS.toNum(s)); };
  adCmd({ name: 'Set-ADDefaultDomainPasswordPolicy', shouldProcess: true, params: { Identity: { type: 'object', pos: 0 }, MinPasswordLength: { type: 'int' }, ComplexityEnabled: { type: 'bool' }, MaxPasswordAge: {}, MinPasswordAge: {}, PasswordHistoryCount: { type: 'int' }, LockoutThreshold: { type: 'int' }, LockoutDuration: {}, LockoutObservationWindow: {}, ReversibleEncryptionEnabled: { type: 'bool' }, PassThru: { type: 'switch' } } });
  cmdlet({ name: 'Get-ADRootDSE', module: 'ActiveDirectory', params: { Server: {} },
    async process(ctx, p) {
      try {
        let address;
        if (p.Server) {
          const target = await WS.net.resolve(toStr(p.Server));
          if (!target.ok) throw adError('Unable to resolve LDAP server ' + toStr(p.Server), 'LDAP_SERVER_UNAVAILABLE');
          address = target.ip;
        } else {
          address = (await WS.domain.locateDomainController()).address;
        }
        const { resultCode, diagnosticMessage, entries } = await WS.protocol.ldap.rootDse(address);
        if (resultCode !== 0) throw adError(diagnosticMessage || 'LDAP result code ' + resultCode, 'LDAP_' + resultCode);
        if (entries.length !== 1) throw adError('The LDAP server did not return a single RootDSE entry.', 'LDAP_PROTOCOL_ERROR');
        ctx.out(psobj('Microsoft.ActiveDirectory.Management.ADRootDSE', entries[0].attributes));
      } catch (cause) {
        ctx.throw({ message: cause.message, category: 'OperationStopped', exception: 'ADException',
          id: (cause.code || 'RootDseQueryFailed') + ',Get-ADRootDSE' });
      }
    } });

  /* ================================================================ ADDSDeployment */
  const DEP = 'ADDSDeployment';
  const depCls = n => 'Microsoft.DirectoryServices.Deployment.PowerShell.Commands.' + n.replace('-', '') + 'Command';
  view('Microsoft.DirectoryServices.Deployment.Types.ADDSDeploymentResult', { table: { columns: [{ label: 'Message', width: 57, value: 'Message' }, { label: 'Context', width: 17, value: 'Context' }, { label: 'RebootRequired', width: 14, align: 'right', value: 'RebootRequired' }, { label: 'Status', value: 'Status' }] } });
  const LEVELS = { win2016: 'Win2016', winthreshold: 'Win2016', '7': 'Win2016', win2025: 'Win2025', '10': 'Win2025', default: 'Win2025' };
  async function promoteFlow(ctx, p, testOnly) {
    if (WS.sys.isDC() && !WS.ad.promotionPending()) ctx.throw({ message: 'Verification of prerequisites for Domain Controller promotion failed. This server is already a domain controller.', category: 'NotSpecified', target: '', exception: 'TestFailedException', id: 'Test.VerifyDcPromoCore.DCPromo.General.74,' + depCls(ctx.name) });
    const fm = LEVELS[String(p.ForestMode || 'Default').toLowerCase()];
    const dm = LEVELS[String(p.DomainMode || p.ForestMode || 'Default').toLowerCase()];
    if (!fm || !dm) ctx.throw({ message: `Verification of user input for the computer failed. The specified forest functional level (${p.ForestMode}) is not supported by Windows Server 2025. Specify Win2016 (WinThreshold) or Win2025.`, category: 'InvalidArgument', target: '', exception: 'ArgumentException', id: 'Test.VerifyUserInput.DCPromo.General.74,' + depCls(ctx.name) });
    let dsrm = p.SafeModeAdministratorPassword;
    if (!dsrm && !WS.ad.promotionPending()) {
      const a = await ctx.prompt('SafeModeAdministratorPassword: ', { secure: true });
      const b = await ctx.prompt('Confirm SafeModeAdministratorPassword: ', { secure: true });
      if (a !== b) ctx.throw({ message: 'The passwords do not match.', category: 'InvalidArgument', target: '', exception: 'ArgumentException', id: 'Test.VerifyUserInput.DCPromo.General.74,' + depCls(ctx.name) });
      dsrm = { value: a };
    }
    const opts = { domainName: p.DomainName, netbios: p.DomainNetbiosName, safeModePassword: dsrm?.value, forestMode: fm, domainMode: dm, installDns: p.InstallDns !== false, databasePath: p.DatabasePath, logPath: p.LogPath, sysvolPath: p.SysvolPath, noReboot: true };
    const chk = await WS.ad.preflight(opts);
    if (!testOnly && !p.Force) {
      const a = await ctx.ask('', 'The target server will be configured as a domain controller and restarted when this operation is complete.\nDo you want to continue with this operation?', [['Y', 'Yes'], ['A', 'Yes to All'], ['N', 'No'], ['L', 'No to All'], ['S', 'Suspend']], 'Y');
      if (!['Y', 'A'].includes(a)) return;
    }
    for (const w of chk.warnings) ctx.warn(w);
    if (chk.errors.length) ctx.throw({ message: `Verification of prerequisites for Domain Controller promotion failed. ${chk.errors[0]}`, category: 'NotSpecified', target: '', exception: 'TestFailedException', id: 'Test.VerifyDcPromoCore.DCPromo.General.74,' + depCls(ctx.name) });
    if (testOnly) { ctx.out(psobj('Microsoft.DirectoryServices.Deployment.Types.ADDSDeploymentResult', { Message: 'Operation completed successfully', Context: 'Test.VerifyDcPromoCore.DCPromo.General.1', RebootRequired: false, Status: 'Success' })); return; }
    const status = WS.ad.promotionStatus();
    const credentials = { dsrmPassword: dsrm?.value };
    if (WS.runtime.autoLogon?.username.toLowerCase() !== 'administrator' || status.failure?.step === 'prepare-administrator') {
      credentials.administratorPassword = await ctx.prompt('Current Administrator password: ', { secure: true });
    }
    const r = WS.ad.promotionPending()
      ? await WS.ad.resumePromotion(status.operationId, credentials, { noReboot: true, options: opts })
      : await WS.ad.promoteForest(opts, credentials);
    if (!r.ok) ctx.throw({ message: r.error, category: 'NotSpecified', target: '', exception: 'DeploymentException', id: 'DCPromo.General.3,' + depCls(ctx.name) });
    ctx.out(psobj('Microsoft.DirectoryServices.Deployment.Types.ADDSDeploymentResult', { Message: 'Operation completed successfully', Context: 'DCPromo.General.3', RebootRequired: r.restartRequired, Status: 'Success' }));
    if (!p.NoRebootOnCompletion) {
      setTimeout(() => {
        WS.ui.msgbox({ title: "You're about to be signed out", icon: 'warning', message: 'Your computer will restart because Active Directory Domain Services was installed or removed.', buttons: ['Close'] });
        setTimeout(() => WS.shell.restart(), 6000);
      }, 400);
    } else ctx.warn('A restart is required to complete the promotion. Restart the server before you use it as a domain controller.');
  }
  const forestParams = { DomainName: { pos: 0, mandatory: true }, DomainNetbiosName: {}, SafeModeAdministratorPassword: { type: 'securestring' }, ForestMode: {}, DomainMode: {}, InstallDns: { type: 'switch' }, DatabasePath: {}, LogPath: {}, SysvolPath: {}, NoRebootOnCompletion: { type: 'switch' }, Force: { type: 'switch' }, CreateDnsDelegation: { type: 'switch' }, SkipPreChecks: { type: 'switch' }, NoDnsOnNetwork: { type: 'switch' } };
  cmdlet({ name: 'Install-ADDSForest', module: DEP, version: '1.0.0.0', feature: 'AD-Domain-Services', cls: depCls('Install-ADDSForest'), shouldProcess: true, synopsis: 'Installs a new Active Directory forest configuration.', params: forestParams,
    async process(ctx, p) { await promoteFlow(ctx, p, false); } });
  cmdlet({ name: 'Test-ADDSForestInstallation', module: DEP, version: '1.0.0.0', feature: 'AD-Domain-Services', cls: depCls('Test-ADDSForestInstallation'), params: forestParams,
    async process(ctx, p) { await promoteFlow(ctx, p, true); } });
  for (const n of ['Install-ADDSDomainController', 'Install-ADDSDomain', 'Test-ADDSDomainControllerInstallation']) {
    cmdlet({ name: n, module: DEP, version: '1.0.0.0', feature: 'AD-Domain-Services', cls: depCls(n), shouldProcess: true, params: { DomainName: { pos: 0, mandatory: true, alias: ['ParentDomainName'] }, NewDomainName: {}, Credential: { type: 'object' }, SafeModeAdministratorPassword: { type: 'securestring' }, InstallDns: { type: 'switch' }, Force: { type: 'switch' } },
      process(ctx, p) { ctx.throw({ message: `Verification of prerequisites for Domain Controller promotion failed. The specified domain "${p.DomainName}" either does not exist or could not be contacted.`, category: 'NotSpecified', target: '', exception: 'TestFailedException', id: 'Test.VerifyDcPromoCore.DCPromo.General.74,' + depCls(n) }); } });
  }
  cmdlet({ name: 'Uninstall-ADDSDomainController', module: DEP, version: '1.0.0.0', feature: 'AD-Domain-Services', cls: depCls('Uninstall-ADDSDomainController'), shouldProcess: true, params: { LastDomainControllerInDomain: { type: 'switch' }, LocalAdministratorPassword: { type: 'securestring' }, RemoveApplicationPartitions: { type: 'switch' }, DemoteOperationMasterRole: { type: 'switch' }, Force: { type: 'switch' } },
    process(ctx) { ctx.throw({ message: WS.sys.isDC() ? 'Demoting the domain controller is not supported in the lab simulator. Use "Reset the lab" or start a lab to return to a member server.' : 'Verification of prerequisites for Domain Controller demotion failed. This computer is not a domain controller.', category: 'NotSpecified', exception: 'TestFailedException', id: 'Test.VerifyDcDemoteCore.DCPromo.General.74,' + depCls('Uninstall-ADDSDomainController') }); } });

  /* ================================================================ DnsServer */
  const DNSM = 'DnsServer';
  // ps-cmdlets-net.js registers the Host-owned DNS commands before this file loads.
  // Do not let the legacy WS.dns definitions below overwrite those handlers.
  // Other DnsServer commands remain discoverable but fail explicitly
  // until their Host Protocol Service operations are implemented.
  const NET_DNS_CMDLETS = new Set([
    'Get-DnsServerZone',
    'Add-DnsServerPrimaryZone',
    'Remove-DnsServerZone',
    'Get-DnsServerResourceRecord',
    'Add-DnsServerResourceRecordA',
    'Add-DnsServerResourceRecordCName',
    'Add-DnsServerResourceRecordSrv',
    'Add-DnsServerResourceRecordTxt',
    'Remove-DnsServerResourceRecord'
  ]);
  const dnsCmd = def => {
    if (NET_DNS_CMDLETS.has(def.name)) return;
    return cmdlet({
      name: def.name,
      module: DNSM,
      version: '2.0.0.0',
      cls: def.cls || def.name,
      synopsis: def.synopsis,
      params: def.params,
      shouldProcess: def.shouldProcess,
      impact: def.impact,
      process: def.process || (ctx => {
        ctx.throw({
          message: `${def.name} is not implemented by the DNS Service.`,
          category: 'NotImplemented',
          exception: 'NotSupportedException',
          id: `NotSupported,${def.name}`
        });
      })
    });
  };
  const dnsErr = (ctx, error, target) => ctx.throw({
    message: error && error.message ? error.message : String(error),
    category: 'NotSpecified',
    target: target || WS.sys.name,
    exception: 'CimException',
    id: `${(error && error.code) || 'DNS_ERROR'},${ctx.name}`
  });
  async function dnsService(ctx) {
    let services;
    try { services = await WS.protocol.dns.listServices(); }
    catch (error) { dnsErr(ctx, error, 'DnsServer'); }
    const service = (services || []).find(item => item.serviceType === 'dns');
    if (!service) {
      ctx.throw({
        message: 'The DNS Server role has no registered Protocol Service Instance on this Machine.',
        category: 'ResourceUnavailable',
        exception: 'CimException',
        id: 'DNS_SERVER_NOT_CONFIGURED,' + ctx.name
      });
    }
    if (service.status !== 'running') {
      ctx.throw({
        message: 'The DNS Server service is not running.',
        category: 'ResourceUnavailable',
        exception: 'CimException',
        id: 'DNS_SERVICE_STOPPED,' + ctx.name
      });
    }
    return service;
  }
  const forwarderObj = (ips, useRootHint = true) => psobj(
    'Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerForwarder',
    {
      UseRootHint: useRootHint,
      'Timeout(s)': 3,
      EnableReordering: true,
      IPAddress: [...ips],
      ReorderedIPAddress: [...ips]
    }
  );
  const cfZoneObj = (name, servers) => psobj(
    'Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerConditionalForwarderZone',
    {
      ZoneName: name,
      ZoneType: 'Forwarder',
      IsAutoCreated: false,
      IsDsIntegrated: false,
      IsReverseLookupZone: false,
      IsSigned: false,
      MasterServers: [...servers]
    },
    { str: name }
  );
  const ZONE_TABLE = { table: { columns: [{ label: 'ZoneName', width: 32, value: 'ZoneName' }, { label: 'ZoneType', width: 10, value: 'ZoneType' }, { label: 'IsAutoCreated', width: 13, value: 'IsAutoCreated' }, { label: 'IsDsIntegrated', width: 14, value: 'IsDsIntegrated' }, { label: 'IsReverseLookupZone', width: 19, value: 'IsReverseLookupZone' }, { label: 'IsSigned', value: 'IsSigned' }] } };
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerPrimaryZone', ZONE_TABLE);
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerConditionalForwarderZone', ZONE_TABLE);
  dnsCmd({ name: 'Get-DnsServerZone', synopsis: 'Gets details of DNS zones on a DNS server.', params: { Name: { type: 'string[]', pos: 0, alias: ['ZoneName'] }, ComputerName: {} } });
  dnsCmd({ name: 'Add-DnsServerPrimaryZone', shouldProcess: true, synopsis: 'Adds a primary zone to a DNS server.',
    params: { Name: { pos: 0, alias: ['ZoneName'] }, NetworkId: {}, ReplicationScope: { type: 'enum', values: ['Forest', 'Domain', 'Legacy', 'Custom'] }, ZoneFile: {}, DynamicUpdate: { type: 'enum', values: ['None', 'Secure', 'NonsecureAndSecure'] }, PassThru: { type: 'switch' }, ComputerName: {} } });
  dnsCmd({ name: 'Remove-DnsServerZone', shouldProcess: true, impact: 'High', params: { Name: { pos: 0, mandatory: true, alias: ['ZoneName'] }, Force: { type: 'switch' }, PassThru: { type: 'switch' } } });
  dnsCmd({ name: 'Set-DnsServerPrimaryZone', shouldProcess: true, params: { Name: { pos: 0, mandatory: true, alias: ['ZoneName'] }, DynamicUpdate: { type: 'enum', values: ['None', 'Secure', 'NonsecureAndSecure'] }, PassThru: { type: 'switch' } } });
  dnsCmd({ name: 'Add-DnsServerConditionalForwarderZone', shouldProcess: true, synopsis: 'Adds a conditional forwarder to a DNS server.',
    params: { Name: { pos: 0, mandatory: true, alias: ['ZoneName'] }, MasterServers: { type: 'string[]', pos: 1, mandatory: true }, ReplicationScope: { type: 'enum', values: ['Forest', 'Domain', 'Legacy', 'Custom'] }, ForwarderTimeout: { type: 'int' }, PassThru: { type: 'switch' }, ComputerName: {} },
    async process(ctx, p) {
      const service = await dnsService(ctx);
      if (!(await ctx.confirm('Add', p.Name))) return;
      try {
        const result = await WS.protocol.dns.setConditionalForwarder(service.id, p.Name, p.MasterServers);
        if (p.PassThru) ctx.out(cfZoneObj(result.domainName || p.Name, result.servers || p.MasterServers));
      } catch (error) { dnsErr(ctx, error, p.Name); }
    } });
  dnsCmd({ name: 'Set-DnsServerConditionalForwarderZone', shouldProcess: true, params: { Name: { pos: 0, mandatory: true, alias: ['ZoneName'] }, MasterServers: { type: 'string[]' }, ForwarderTimeout: { type: 'int' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const service = await dnsService(ctx);
      if (!p.MasterServers || !p.MasterServers.length) {
        ctx.throw({ message: 'Specify -MasterServers to update a conditional forwarder zone.', category: 'InvalidArgument', target: p.Name, exception: 'ArgumentException', id: 'InvalidArgument,' + ctx.name });
      }
      if (!(await ctx.confirm('Set', p.Name))) return;
      try {
        const result = await WS.protocol.dns.setConditionalForwarder(service.id, p.Name, p.MasterServers);
        if (p.PassThru) ctx.out(cfZoneObj(result.domainName || p.Name, result.servers || p.MasterServers));
      } catch (error) { dnsErr(ctx, error, p.Name); }
    } });
  const TYPE_NUM = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33 };
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerResourceRecord', { table: { columns: [{ label: 'HostName', width: 25, value: 'HostName' }, { label: 'RecordType', width: 10, value: 'RecordType' }, { label: 'Type', width: 10, value: 'Type' }, { label: 'Timestamp', width: 20, value: 'Timestamp' }, { label: 'TimeToLive', width: 15, value: 'TimeToLive' }, { label: 'RecordData', value: 'RecordData' }] } });
  dnsCmd({ name: 'Get-DnsServerResourceRecord', synopsis: 'Gets resource records from a specified DNS zone.', params: { ZoneName: { pos: 0, mandatory: true }, Name: { pos: 1 }, RRType: { type: 'enum', values: Object.keys(TYPE_NUM) } } });
  const rrBase = { ZoneName: { mandatory: true }, Name: { mandatory: true }, TimeToLive: {}, PassThru: { type: 'switch' }, AllowUpdateAny: { type: 'switch' }, ComputerName: {} };
  dnsCmd({ name: 'Add-DnsServerResourceRecordA', shouldProcess: true, synopsis: 'Adds a type A resource record to a DNS zone.', params: { ...rrBase, IPv4Address: { type: 'string[]', mandatory: true }, CreatePtr: { type: 'switch' } } });
  dnsCmd({ name: 'Add-DnsServerResourceRecordCName', shouldProcess: true, params: { ...rrBase, HostNameAlias: { mandatory: true } } });
  dnsCmd({ name: 'Add-DnsServerResourceRecordMX', shouldProcess: true, params: { ...rrBase, MailExchange: { mandatory: true }, Preference: { type: 'int', mandatory: true } } });
  dnsCmd({ name: 'Add-DnsServerResourceRecordPtr', shouldProcess: true, params: { ...rrBase, PtrDomainName: { mandatory: true } } });
  dnsCmd({ name: 'Add-DnsServerResourceRecord', shouldProcess: true, params: { ...rrBase, A: { type: 'switch' }, CName: { type: 'switch' }, Ptr: { type: 'switch' }, MX: { type: 'switch' }, Txt: { type: 'switch' }, IPv4Address: {}, HostNameAlias: {}, PtrDomainName: {}, MailExchange: {}, Preference: { type: 'int' }, DescriptiveText: {}, CreatePtr: { type: 'switch' } } });
  dnsCmd({ name: 'Remove-DnsServerResourceRecord', shouldProcess: true, impact: 'High', params: { ZoneName: { pos: 0, mandatory: true }, Name: { pos: 1 }, RRType: { type: 'enum', values: Object.keys(TYPE_NUM), pos: 2 }, RecordData: { type: 'string[]' }, Force: { type: 'switch' } } });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DNS/DnsServerForwarder', { list: ['UseRootHint', 'Timeout(s)', 'EnableReordering', 'IPAddress', 'ReorderedIPAddress'] });
  dnsCmd({ name: 'Get-DnsServerForwarder',
    async process(ctx) {
      const service = await dnsService(ctx);
      try {
        const list = await WS.protocol.dns.listForwarders(service.id);
        ctx.out(forwarderObj(list || []));
      } catch (error) { dnsErr(ctx, error, 'DnsServerForwarder'); }
    } });
  dnsCmd({ name: 'Set-DnsServerForwarder', shouldProcess: true, params: { IPAddress: { type: 'string[]', pos: 0 }, UseRootHint: { type: 'bool' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const service = await dnsService(ctx);
      if (!(await ctx.confirm('Set', 'forwarders'))) return;
      try {
        const ips = p.IPAddress != null ? p.IPAddress : await WS.protocol.dns.listForwarders(service.id);
        const result = await WS.protocol.dns.setForwarders(service.id, ips);
        if (p.PassThru) ctx.out(forwarderObj(result.forwarders || ips, p.UseRootHint !== false));
      } catch (error) { dnsErr(ctx, error, 'DnsServerForwarder'); }
    } });
  dnsCmd({ name: 'Add-DnsServerForwarder', shouldProcess: true, params: { IPAddress: { type: 'string[]', pos: 0, mandatory: true }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      const service = await dnsService(ctx);
      if (!(await ctx.confirm('Add', p.IPAddress.join(', ')))) return;
      try {
        const current = await WS.protocol.dns.listForwarders(service.id);
        const next = [...new Set([...(current || []), ...p.IPAddress])];
        const result = await WS.protocol.dns.setForwarders(service.id, next);
        if (p.PassThru) ctx.out(forwarderObj(result.forwarders || next));
      } catch (error) { dnsErr(ctx, error, 'DnsServerForwarder'); }
    } });
  dnsCmd({ name: 'Remove-DnsServerForwarder', shouldProcess: true, impact: 'High', params: { IPAddress: { type: 'string[]', pos: 0, mandatory: true }, Force: { type: 'switch' } },
    async process(ctx, p) {
      const service = await dnsService(ctx);
      if (!p.Force && !(await ctx.confirm('Remove', p.IPAddress.join(', '), { impact: 'High' }))) return;
      try {
        const current = await WS.protocol.dns.listForwarders(service.id);
        const removeSet = new Set(p.IPAddress);
        const next = (current || []).filter(ip => !removeSet.has(ip));
        await WS.protocol.dns.setForwarders(service.id, next);
      } catch (error) { dnsErr(ctx, error, 'DnsServerForwarder'); }
    } });
  dnsCmd({ name: 'Clear-DnsServerCache', shouldProcess: true, params: { Force: { type: 'switch' } } });

  /* ================================================================ DhcpServer */
  const DH = 'DhcpServer';
  const dhcpCmd = def => cmdlet({ module: DH, version: '2.0.0.0', feature: 'RSAT-DHCP', cls: def.name, ...def });
  function dhcpCheck(ctx, what = 'scopes') {
    if (!WS.dhcp.isInstalled() || !WS.svc.isRunning('DHCPServer')) ctx.throw({ message: `Failed to get the ${what} on DHCP server ${WS.sys.name}.`, category: 'NotSpecified', target: WS.sys.name, targetType: 'root/Microsoft/Windows/DHCP/DhcpServerv4Scope', exception: 'CimException', id: `WIN32 1722,${ctx.name}` });
  }
  /** TimeSpan text for a scope lease; fractional days come from the console's Days/Hours/Minutes, unlimited is TimeSpan.MaxValue. */
  const leaseSpan = s => { if (s.leaseUnlimited) return '10675199.02:48:05.4775807'; const m = Math.round(s.leaseDays * 1440), d = Math.floor(m / 1440); return `${d}.${U.pad(Math.floor(m % 1440 / 60))}:${U.pad(m % 60)}:00`; };
  const dhcpErr = (ctx, msg, code, category = 'InvalidArgument', target) => ctx.error({ message: msg, category, target: target || WS.sys.name, targetType: 'root/Microsoft/Windows/DHCP/DhcpServerv4Scope', exception: 'CimException', id: `DHCP ${code},${ctx.name}` });
  const scopeObj = s => psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Scope', { ScopeId: s.id, SubnetMask: s.mask, Name: s.name, State: s.active ? 'Active' : 'Inactive', StartRange: s.start, EndRange: s.end, LeaseDuration: leaseSpan(s), Description: s.description, Type: s.type || 'Dhcp' }, { str: s.id });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Scope', { table: { columns: [{ label: 'ScopeId', width: 15, value: 'ScopeId' }, { label: 'SubnetMask', width: 15, value: 'SubnetMask' }, { label: 'Name', width: 20, value: 'Name' }, { label: 'State', width: 8, value: 'State' }, { label: 'StartRange', width: 15, value: 'StartRange' }, { label: 'EndRange', width: 15, value: 'EndRange' }, { label: 'LeaseDuration', value: 'LeaseDuration' }] } });
  const scopeOf = (ctx, id) => { const s = WS.dhcp.scope(toStr(id)); if (!s) dhcpErr(ctx, `Failed to get the scope ${id} on DHCP server ${WS.sys.name}.`, 20022, 'ObjectNotFound', toStr(id)); return s; };
  dhcpCmd({ name: 'Get-DhcpServerv4Scope', synopsis: 'Returns the IPv4 scope configuration of the specified scopes.', params: { ScopeId: { type: 'string[]', pos: 0, pipe: 'name' }, ComputerName: {} },
    process(ctx, p) { dhcpCheck(ctx); if (p.ScopeId) { for (const id of p.ScopeId) { const s = scopeOf(ctx, id); if (s) ctx.out(scopeObj(s)); } return; } WS.dhcp.scopes().forEach(s => ctx.out(scopeObj(s))); } });
  const leaseDays = v => { if (v == null) return undefined; const s = toStr(v); const m = s.match(/^(\d+)\.(\d\d):(\d\d):(\d\d)$/) || s.match(/^(\d+)$/); if (m) return +m[1] + (m[2] ? (+m[2]) / 24 : 0); const t = s.match(/^(\d\d):(\d\d):(\d\d)$/); return t ? (+t[1]) / 24 : PS.toNum(s); };
  dhcpCmd({ name: 'Add-DhcpServerv4Scope', shouldProcess: true, synopsis: 'Adds an IPv4 scope on the DHCP server service.',
    params: { Name: { mandatory: true }, StartRange: { mandatory: true }, EndRange: { mandatory: true }, SubnetMask: { mandatory: true }, State: { type: 'enum', values: ['Active', 'InActive'] }, LeaseDuration: {}, Description: {}, Type: {}, PassThru: { type: 'switch' }, ComputerName: {} },
    async process(ctx, p) {
      dhcpCheck(ctx);
      if (!(await ctx.confirm('Add', p.Name))) return;
      const r = WS.dhcp.addScope({ name: p.Name, start: p.StartRange, end: p.EndRange, mask: p.SubnetMask, description: p.Description, leaseDays: leaseDays(p.LeaseDuration), active: p.State !== 'InActive' });
      if (!r.ok) return dhcpErr(ctx, r.code === 'Exists' ? `Failed to add scope ${U.networkOf(p.StartRange, U.maskToPrefix(p.SubnetMask))} on DHCP server ${WS.sys.name}.` : r.error, r.code === 'Exists' ? 20021 : 20018, r.code === 'Exists' ? 'ResourceExists' : 'InvalidArgument');
      if (p.PassThru) ctx.out(scopeObj(r.scope));
    } });
  dhcpCmd({ name: 'Set-DhcpServerv4Scope', shouldProcess: true, params: { ScopeId: { pos: 0, mandatory: true, pipe: 'name' }, Name: {}, Description: {}, State: { type: 'enum', values: ['Active', 'InActive'] }, LeaseDuration: {}, StartRange: {}, EndRange: {}, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      dhcpCheck(ctx);
      const s = scopeOf(ctx, p.ScopeId); if (!s) return;
      if (!(await ctx.confirm('Set', s.id))) return;
      const props = {};
      for (const k of ['Name', 'Description']) if (p[k] != null) props[k.toLowerCase()] = p[k];
      if (p.State) props.active = p.State === 'Active';
      if (p.LeaseDuration) props.leaseDays = leaseDays(p.LeaseDuration);
      if (p.StartRange) props.start = p.StartRange;
      if (p.EndRange) props.end = p.EndRange;
      const r = WS.dhcp.setScope(s.id, props);
      if (!r.ok) dhcpErr(ctx, r.error, 20018); else if (p.PassThru) ctx.out(scopeObj(WS.dhcp.scope(s.id)));
    } });
  dhcpCmd({ name: 'Remove-DhcpServerv4Scope', shouldProcess: true, impact: 'High', params: { ScopeId: { type: 'string[]', pos: 0, mandatory: true, pipe: 'name' }, Force: { type: 'switch' } },
    async process(ctx, p) { dhcpCheck(ctx); for (const id of p.ScopeId) { const s = scopeOf(ctx, id); if (!s) continue; if (!p.Force && !(await ctx.confirm('Remove', id, { impact: 'High' }))) continue; WS.dhcp.removeScope(s.id); } } });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpExclusionRange', { table: { columns: [{ label: 'ScopeId', width: 15, value: 'ScopeId' }, { label: 'StartRange', width: 15, value: 'StartRange' }, { label: 'EndRange', value: 'EndRange' }] } });
  dhcpCmd({ name: 'Add-DhcpServerv4ExclusionRange', shouldProcess: true, params: { ScopeId: { pos: 0, mandatory: true, pipe: 'name' }, StartRange: { pos: 1, mandatory: true }, EndRange: { pos: 2, mandatory: true }, PassThru: { type: 'switch' } },
    async process(ctx, p) { dhcpCheck(ctx); const s = scopeOf(ctx, p.ScopeId); if (!s || !(await ctx.confirm('Add', `${p.StartRange}-${p.EndRange}`))) return; const r = WS.dhcp.addExclusion(s.id, p.StartRange, p.EndRange); if (!r.ok) dhcpErr(ctx, `Failed to add exclusion range ${p.StartRange}-${p.EndRange} for scope ${s.id} on DHCP server ${WS.sys.name}. ${r.error}`, 20020); } });
  dhcpCmd({ name: 'Get-DhcpServerv4ExclusionRange', params: { ScopeId: { type: 'string[]', pos: 0, pipe: 'name' } },
    process(ctx, p) { dhcpCheck(ctx); for (const s of p.ScopeId ? p.ScopeId.map(id => scopeOf(ctx, id)).filter(Boolean) : WS.dhcp.scopes()) for (const e of s.exclusions) ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpExclusionRange', { ScopeId: s.id, StartRange: e.start, EndRange: e.end })); } });
  dhcpCmd({ name: 'Remove-DhcpServerv4ExclusionRange', shouldProcess: true, params: { ScopeId: { pos: 0, mandatory: true }, StartRange: { pos: 1 }, EndRange: { pos: 2 } },
    async process(ctx, p) { dhcpCheck(ctx); const s = scopeOf(ctx, p.ScopeId); if (!s || !(await ctx.confirm('Remove', p.StartRange))) return; for (const e of s.exclusions.filter(x => !p.StartRange || x.start === p.StartRange)) WS.dhcp.removeExclusion(s.id, e.start); } });
  const resObj = (s, r) => psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Reservation', { IPAddress: r.ip, ScopeId: s.id, ClientId: r.mac.toLowerCase(), Name: r.name, Type: r.type || 'Both', Description: r.description });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Reservation', { table: { columns: [{ label: 'IPAddress', width: 15, value: 'IPAddress' }, { label: 'ScopeId', width: 15, value: 'ScopeId' }, { label: 'ClientId', width: 20, value: 'ClientId' }, { label: 'Name', width: 20, value: 'Name' }, { label: 'Type', width: 6, value: 'Type' }, { label: 'Description', value: 'Description' }] } });
  dhcpCmd({ name: 'Add-DhcpServerv4Reservation', shouldProcess: true, params: { ScopeId: { pos: 0, mandatory: true, pipe: 'name' }, IPAddress: { pos: 1, mandatory: true }, ClientId: { pos: 2, mandatory: true }, Name: {}, Description: {}, Type: {}, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      dhcpCheck(ctx);
      const s = scopeOf(ctx, p.ScopeId); if (!s || !(await ctx.confirm('Add', p.IPAddress))) return;
      const r = WS.dhcp.addReservation(s.id, { ip: p.IPAddress, mac: p.ClientId, name: p.Name, description: p.Description, type: p.Type });
      if (!r.ok) return dhcpErr(ctx, r.error, r.code === 'Exists' ? 20022 : 20018, r.code === 'Exists' ? 'ResourceExists' : 'InvalidArgument');
      if (p.PassThru) ctx.out(resObj(s, WS.dhcp.scope(s.id).reservations.find(x => x.ip === p.IPAddress)));
    } });
  dhcpCmd({ name: 'Get-DhcpServerv4Reservation', params: { ScopeId: { type: 'string[]', pos: 0, pipe: 'name' }, IPAddress: { type: 'string[]' } },
    process(ctx, p) { dhcpCheck(ctx); for (const s of p.ScopeId ? p.ScopeId.map(id => scopeOf(ctx, id)).filter(Boolean) : WS.dhcp.scopes()) for (const r of s.reservations) if (!p.IPAddress || p.IPAddress.includes(r.ip)) ctx.out(resObj(s, r)); } });
  dhcpCmd({ name: 'Remove-DhcpServerv4Reservation', shouldProcess: true, params: { ScopeId: { pos: 0 }, IPAddress: { type: 'string[]' }, ClientId: { type: 'string[]' } },
    async process(ctx, p) {
      dhcpCheck(ctx);
      for (const s of p.ScopeId ? [scopeOf(ctx, p.ScopeId)].filter(Boolean) : WS.dhcp.scopes()) for (const key of [...(p.IPAddress || []), ...(p.ClientId || [])]) { if (!(await ctx.confirm('Remove', key))) continue; const r = WS.dhcp.removeReservation(s.id, key); if (!r.ok && p.ScopeId) dhcpErr(ctx, r.error, 20022, 'ObjectNotFound'); }
    } });
  const OPT_TYPES = { 'ip[]': 'IPv4Address', string: 'String', byte: 'Byte', long: 'DWord' };
  const OPT_NAMES = { 3: 'Router', 6: 'DNS Servers', 15: 'DNS Domain Name', 44: 'WINS/NBNS Servers', 46: 'WINS/NBT Node Type', 42: 'NTP Servers', 66: 'Boot Server Host Name', 67: 'Bootfile Name', 51: 'Lease' };
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4OptionValue', { table: { columns: [{ label: 'OptionId', width: 8, align: 'right', value: 'OptionId' }, { label: 'Name', width: 20, value: 'Name' }, { label: 'Type', width: 10, value: 'Type' }, { label: 'Value', width: 30, value: 'Value' }, { label: 'VendorClass', width: 11, value: 'VendorClass' }, { label: 'UserClass', width: 9, value: 'UserClass' }, { label: 'PolicyName', value: 'PolicyName' }] } });
  dhcpCmd({ name: 'Set-DhcpServerv4OptionValue', shouldProcess: true, synopsis: 'Sets an IPv4 option value at the server, scope, or reservation level.',
    params: { ScopeId: { pos: 0, pipe: 'name' }, Router: { type: 'string[]' }, DnsServer: { type: 'string[]' }, DnsDomain: {}, WinsServer: { type: 'string[]' }, OptionId: { type: 'int' }, Value: { type: 'string[]' }, Force: { type: 'switch' }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      dhcpCheck(ctx);
      const sid = p.ScopeId || null;
      if (sid && !scopeOf(ctx, sid)) return;
      if (!(await ctx.confirm('Set', sid || 'server options'))) return;
      if (p.DnsServer && !p.Force) {
        for (const d of p.DnsServer) {
          const v = await WS.dhcp.validateDnsServer(d);
          if (!v.ok) return dhcpErr(ctx, v.error, 87);
        }
      }
      const sets = [[3, p.Router], [6, p.DnsServer], [15, p.DnsDomain], [44, p.WinsServer]];
      if (p.OptionId) sets.push([p.OptionId, p.Value]);
      for (const [code, v] of sets) if (v != null) { const r = WS.dhcp.setOption(sid, code, code === 15 ? toStr(v) : v); if (!r.ok) dhcpErr(ctx, r.error, 87); }
    } });
  dhcpCmd({ name: 'Get-DhcpServerv4OptionValue', params: { ScopeId: { pos: 0, pipe: 'name' }, OptionId: { type: 'int[]' }, All: { type: 'switch' } },
    process(ctx, p) {
      dhcpCheck(ctx, 'option values');
      const opts = p.ScopeId ? (scopeOf(ctx, p.ScopeId) ? WS.dhcp.scope(p.ScopeId).options : null) : WS.dhcp.serverOptions();
      if (!opts) return;
      const rows = Object.entries(opts).map(([code, v]) => ({ OptionId: +code, Name: OPT_NAMES[code] || (WS.dhcp.OPTIONS[code] || {}).name || 'Option ' + code, Type: OPT_TYPES[(WS.dhcp.OPTIONS[code] || {}).type] || (Array.isArray(v) ? 'IPv4Address' : 'String'), Value: toArray(v), VendorClass: '', UserClass: '', PolicyName: '' }));
      if (p.ScopeId) { const s = WS.dhcp.scope(p.ScopeId); rows.push({ OptionId: 51, Name: 'Lease', Type: 'DWord', Value: [String(s.leaseDays * 86400)], VendorClass: '', UserClass: '', PolicyName: '' }); }
      rows.sort((a, b) => a.OptionId - b.OptionId).filter(r => !p.OptionId || p.OptionId.includes(r.OptionId)).forEach(r => ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4OptionValue', r)));
    } });
  dhcpCmd({ name: 'Remove-DhcpServerv4OptionValue', shouldProcess: true, params: { ScopeId: { pos: 0 }, OptionId: { type: 'int[]', mandatory: true } },
    async process(ctx, p) { dhcpCheck(ctx); for (const c of p.OptionId) if (await ctx.confirm('Remove', String(c))) WS.dhcp.removeOption(p.ScopeId || null, c); } });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Lease', { table: { columns: [{ label: 'IPAddress', width: 15, value: 'IPAddress' }, { label: 'ScopeId', width: 15, value: 'ScopeId' }, { label: 'ClientId', width: 20, value: 'ClientId' }, { label: 'HostName', width: 20, value: 'HostName' }, { label: 'AddressState', width: 15, value: 'AddressState' }, { label: 'LeaseExpiryTime', value: 'LeaseExpiryTime' }] } });
  dhcpCmd({ name: 'Get-DhcpServerv4Lease', params: { ScopeId: { type: 'string[]', pos: 0, pipe: 'name' }, IPAddress: { type: 'string[]' } },
    process(ctx, p) {
      dhcpCheck(ctx, 'leases');
      for (const s of p.ScopeId ? p.ScopeId.map(id => scopeOf(ctx, id)).filter(Boolean) : WS.dhcp.scopes()) for (const l of s.leases) if (!p.IPAddress || p.IPAddress.includes(l.ip)) ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Lease', { IPAddress: l.ip, ScopeId: s.id, ClientId: l.mac.toLowerCase(), HostName: l.hostname, AddressState: l.type === 'Reservation' ? 'ActiveReservation' : 'Active', LeaseExpiryTime: l.expires ? new Date(l.expires) : null }));
    } });
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerInDC', { table: { columns: [{ label: 'IPAddress', width: 15, value: 'IPAddress' }, { label: 'DnsName', value: 'DnsName' }] } });
  dhcpCmd({ name: 'Add-DhcpServerInDC', shouldProcess: true, synopsis: 'Adds the computer that runs the DHCP server service to the list of authorized DHCP server services in Active Directory.', params: { DnsName: { pos: 0 }, IPAddress: { pos: 1 }, PassThru: { type: 'switch' } },
    async process(ctx) {
      ctx.throw({ message: 'NotSupported: DHCP server authorization in Active Directory (dHCPClass) is not modeled in this simulation.', category: 'NotImplemented', exception: 'NotSupportedException', id: 'NotSupported,Add-DhcpServerInDC' });
    } });
  dhcpCmd({ name: 'Get-DhcpServerInDC', process(ctx) { if (WS.dhcp.authorized) ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerInDC', { IPAddress: WS.net.primaryIp(), DnsName: WS.sys.fqdn().toLowerCase() })); } });
  dhcpCmd({ name: 'Remove-DhcpServerInDC', shouldProcess: true, params: { DnsName: { pos: 0 }, IPAddress: { pos: 1 } }, async process(ctx) { if (await ctx.confirm('Remove', WS.sys.fqdn())) WS.dhcp.unauthorize(); } });
  dhcpCmd({ name: 'Add-DhcpServerSecurityGroup', async process(ctx) {
    try { await WS.dhcp.ensureSecurityGroups(); }
    catch (error) { ctx.throw({ message: error.message, category: 'InvalidOperation', exception: 'CimException', id: error.code || 'DhcpSecurityGroups' }); }
  } });
  dhcpCmd({ name: 'Set-DhcpServerv4Reservation', shouldProcess: true, params: { IPAddress: { pos: 0, mandatory: true, pipe: 'name' }, ClientId: {}, Name: {}, Description: {}, Type: { type: 'enum', values: ['Dhcp', 'Bootp', 'Both'] }, PassThru: { type: 'switch' } },
    async process(ctx, p) {
      dhcpCheck(ctx, 'reservations');
      const s = WS.dhcp.scopes().find(x => x.reservations.some(r => r.ip === p.IPAddress));
      if (!s) return dhcpErr(ctx, `Failed to get reservation for IP address ${p.IPAddress} on DHCP server ${WS.sys.name}.`, 20022, 'ObjectNotFound', p.IPAddress);
      if (!(await ctx.confirm('Set', p.IPAddress))) return;
      const props = {};
      for (const [k, m] of [['ClientId', 'mac'], ['Name', 'name'], ['Description', 'description'], ['Type', 'type']]) if (p[k] != null) props[m] = p[k];
      const r = WS.dhcp.setReservation(s.id, p.IPAddress, props);
      if (!r.ok) dhcpErr(ctx, r.error, r.code === 'Exists' ? 20022 : 20018); else if (p.PassThru) ctx.out(resObj(s, WS.dhcp.scope(s.id).reservations.find(x => x.ip === p.IPAddress)));
    } });
  dhcpCmd({ name: 'Remove-DhcpServerv4Lease', shouldProcess: true, synopsis: 'Deletes one or more lease records from the DHCP server service.', params: { IPAddress: { type: 'string[]', pos: 0, pipe: 'name' }, ScopeId: { type: 'string[]' }, ComputerName: {} },
    async process(ctx, p) {
      dhcpCheck(ctx, 'leases');
      if (!p.IPAddress) { for (const s of (p.ScopeId || []).map(id => scopeOf(ctx, id)).filter(Boolean)) for (const l of WS.dhcp.leases(s.id)) if (await ctx.confirm('Remove', l.ip)) WS.dhcp.removeLease(s.id, l.ip); return; }
      for (const ip of p.IPAddress) {
        const s = WS.dhcp.scopes().find(x => x.leases.some(l => l.ip === ip));
        if (!s) { dhcpErr(ctx, `Failed to get the lease ${ip} on DHCP server ${WS.sys.name}.`, 20013, 'ObjectNotFound', ip); continue; }
        if (await ctx.confirm('Remove', ip)) WS.dhcp.removeLease(s.id, ip);
      }
    } });
  const FILTER = 'Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Filter';
  const FILTERLIST = 'Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4FilterList';
  const filterObj = (list, f) => psobj(FILTER, { List: list, MacAddress: f.mac.toLowerCase(), Description: f.description });
  const filterListObj = () => { const f = WS.dhcp.filters(); return psobj(FILTERLIST, { Allow: f.allowEnabled, Deny: f.denyEnabled }); };
  view(FILTER, { table: { columns: [{ label: 'List', width: 8, value: 'List' }, { label: 'MacAddress', width: 20, value: 'MacAddress' }, { label: 'Description', value: 'Description' }] } });
  view(FILTERLIST, { table: { columns: [{ label: 'Allow', width: 20, value: 'Allow' }, { label: 'Deny', value: 'Deny' }] } });
  dhcpCmd({ name: 'Add-DhcpServerv4Filter', shouldProcess: true, synopsis: 'Adds a MAC address filter to the allow or deny list of the DHCP server service.',
    params: { List: { mandatory: true, type: 'enum', values: ['Allow', 'Deny'] }, MacAddress: { type: 'string[]', pos: 0, mandatory: true, pipe: 'name' }, Description: {}, Force: { type: 'switch' }, PassThru: { type: 'switch' }, ComputerName: {} },
    async process(ctx, p) {
      dhcpCheck(ctx, 'filters');
      for (const mac of p.MacAddress) {
        if (!(await ctx.confirm('Add', mac))) continue;
        const r = WS.dhcp.addFilter(p.List, mac, p.Description || '');
        if (!r.ok) { dhcpErr(ctx, r.error, r.code === 'Exists' ? 20096 : 87, r.code === 'Exists' ? 'ResourceExists' : 'InvalidArgument', mac); continue; }
        if (p.PassThru) ctx.out(filterObj(p.List, { mac: r.mac, description: p.Description || '' }));
      }
    } });
  dhcpCmd({ name: 'Get-DhcpServerv4Filter', synopsis: 'Gets the MAC address filters from the allow or deny list.', params: { List: { type: 'enum', values: ['Allow', 'Deny'] }, ComputerName: {} },
    process(ctx, p) {
      dhcpCheck(ctx, 'filters');
      const f = WS.dhcp.filters();
      for (const [key, list] of [['allow', 'Allow'], ['deny', 'Deny']]) if (!p.List || p.List === list) f[key].forEach(x => ctx.out(filterObj(list, x)));
    } });
  dhcpCmd({ name: 'Remove-DhcpServerv4Filter', shouldProcess: true, params: { MacAddress: { type: 'string[]', pos: 0, mandatory: true, pipe: 'name' }, ComputerName: {} },
    async process(ctx, p) {
      dhcpCheck(ctx, 'filters');
      for (const mac of p.MacAddress) { if (!(await ctx.confirm('Remove', mac))) continue; const r = WS.dhcp.removeFilter(mac); if (!r.ok) dhcpErr(ctx, r.error, 20097, 'ObjectNotFound', mac); }
    } });
  dhcpCmd({ name: 'Set-DhcpServerv4FilterList', shouldProcess: true, synopsis: 'Enables or disables the allow and deny filter lists.', params: { Allow: { type: 'bool' }, Deny: { type: 'bool' }, PassThru: { type: 'switch' }, ComputerName: {} },
    async process(ctx, p) {
      dhcpCheck(ctx, 'filters');
      if (!(await ctx.confirm('Set', 'FilterList'))) return;
      const o = {};
      if (p.Allow != null) o.allow = p.Allow;
      if (p.Deny != null) o.deny = p.Deny;
      WS.dhcp.setFilterList(o);
      if (p.PassThru) ctx.out(filterListObj());
    } });
  dhcpCmd({ name: 'Get-DhcpServerv4FilterList', params: { ComputerName: {} }, process(ctx) { dhcpCheck(ctx, 'filters'); ctx.out(filterListObj()); } });
  const pct = (n, total) => (total ? Math.round(n * 100 / total) : 0);
  view('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4ScopeStatistics', { table: { columns: [{ label: 'ScopeId', width: 15, value: 'ScopeId' }, { label: 'Free', width: 8, align: 'right', value: 'Free' }, { label: 'InUse', width: 8, align: 'right', value: 'InUse' }, { label: 'PercentageInUse', width: 16, align: 'right', value: 'PercentageInUse' }, { label: 'Reserved', width: 9, align: 'right', value: 'Reserved' }, { label: 'Pending', width: 8, align: 'right', value: 'Pending' }, { label: 'SuperscopeName', value: 'SuperscopeName' }] } });
  dhcpCmd({ name: 'Get-DhcpServerv4ScopeStatistics', params: { ScopeId: { type: 'string[]', pos: 0, pipe: 'name' }, ComputerName: {} },
    process(ctx, p) {
      dhcpCheck(ctx, 'scope statistics');
      for (const s of p.ScopeId ? p.ScopeId.map(id => scopeOf(ctx, id)).filter(Boolean) : WS.dhcp.scopes()) {
        const st = WS.dhcp.statistics(s.id);
        ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4ScopeStatistics', { ScopeId: s.id, Free: st.available, InUse: st.inUse, PercentageInUse: pct(st.inUse, st.totalAddresses), Reserved: s.reservations.length, Pending: 0, SuperscopeName: '' }));
      }
    } });
  dhcpCmd({ name: 'Get-DhcpServerv4Statistics', params: { ComputerName: {} },
    process(ctx) {
      dhcpCheck(ctx, 'server statistics');
      const st = WS.dhcp.statistics();
      ctx.out(psobj('Microsoft.Management.Infrastructure.CimInstance#root/Microsoft/Windows/DHCP/DhcpServerv4Statistics', { InUse: st.inUse, Available: st.available, Acks: st.acks, AddressesAvailable: st.available, AddressesInUse: st.inUse,
        Declines: st.declines, DelayedOffers: st.delayedOffers, Discovers: st.discovers, Naks: st.nacks, Offers: st.offers, PendingOffers: 0, PercentageAvailable: 100 - pct(st.inUse, st.totalAddresses),
        PercentageInUse: pct(st.inUse, st.totalAddresses), PercentagePendingOffers: 0, Releases: st.releases, Requests: st.requests, ScopesWithDelayConfigured: st.scopesWithDelay,
        ServerStartTime: new Date(st.startTime), TotalAddresses: st.totalAddresses, TotalScopes: st.totalScopes }));
    } });
})();
