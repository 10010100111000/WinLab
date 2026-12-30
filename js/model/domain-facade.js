/* Unified Active Directory Domain Facade (WS.domain).
 *
 * Single shared domain query/mutation layer for CMD tools (net, nltest, setspn),
 * PowerShell cmdlets, and GUI consoles. Uses the machine's directory client.
 */
(() => {
  'use strict';
  const WS = window.WS = window.WS || {};

  function attrList(obj, name) {
    if (!obj) return [];
    if (WS.directory?.attribute) {
      const vals = WS.directory.attribute(obj, name);
      if (Array.isArray(vals)) return vals;
      if (vals != null && vals !== '') return [vals];
      return [];
    }
    const raw = obj.attributes && obj.attributes[name];
    if (!raw) return [];
    if (Array.isArray(raw)) return raw.map(v => (v && typeof v === 'object' && 'value' in v ? v.value : v));
    return [raw && typeof raw === 'object' && 'value' in raw ? raw.value : raw];
  }

  function attrOne(obj, name, fallback = '') {
    const vals = attrList(obj, name);
    return vals.length ? vals[0] : fallback;
  }

  function wildcardToRegExp(pattern) {
    const escaped = String(pattern || '*').replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    return new RegExp('^' + escaped + '$', 'i');
  }

  function mapHostedUser(obj) {
    const uac = Number(attrOne(obj, 'userAccountControl', 512)) || 0;
    return {
      id: obj.id,
      sam: String(attrOne(obj, 'sAMAccountName', obj.rdnValue || '')),
      displayName: String(attrOne(obj, 'displayName', attrOne(obj, 'cn', obj.rdnValue || ''))),
      dn: obj.distinguishedName || '',
      sid: obj.objectSid || '',
      description: String(attrOne(obj, 'description', '')),
      upn: String(attrOne(obj, 'userPrincipalName', '')),
      enabled: (uac & 0x2) === 0,
      uac,
      spns: attrList(obj, 'servicePrincipalName').map(String),
      raw: obj
    };
  }

  function mapHostedGroup(obj) {
    const groupType = Number(attrOne(obj, 'groupType', 0)) || 0;
    const builtin = (groupType & 0x1) !== 0 || /cn=builtin,/i.test(obj.distinguishedName || '');
    const scope = (groupType & 0x8) !== 0 ? 'Universal' : (groupType & 0x4) !== 0 ? 'DomainLocal' : 'Global';
    return {
      id: obj.id,
      name: String(attrOne(obj, 'cn', obj.rdnValue || '')),
      sam: String(attrOne(obj, 'sAMAccountName', obj.rdnValue || '')),
      dn: obj.distinguishedName || '',
      sid: obj.objectSid || '',
      description: String(attrOne(obj, 'description', '')),
      scope,
      builtin,
      raw: obj
    };
  }

  async function getDomainInfo() {
    {
      const domain = (await WS.directory.domain()).result;
      let forestName = domain.dnsName;
      const forest = (await WS.directory.forest()).result;
      if (forest?.rootDomainDnsName) forestName = forest.rootDomainDnsName;
      return {
        id: domain.id,
        dnsName: domain.dnsName,
        netbiosName: domain.netbiosName,
        forestName,
        distinguishedName: domain.distinguishedName || '',
        domainSid: domain.domainSid || '',
        partitionId: domain.namingContextPartitionId
      };
    }
  }

  async function listUsers() {
    {
      const domain = await getDomainInfo();
      const query = await WS.directory.searchAll({
        partitionId: domain.partitionId,
        scope: 'subtree',
        filter: { op: 'eq', attribute: 'objectClass', value: { type: 'string', value: 'user' } }
      });
      return query.objects
        .filter(obj => WS.directory.structuralClass(obj) === 'user')
        .map(mapHostedUser)
        .sort((a, b) => a.sam.localeCompare(b.sam));
    }
  }

  async function getUser(identity) {
    {
      const obj = await WS.directory.findIdentity(identity, 'user');
      if (!obj) return null;
      const user = mapHostedUser(obj);
      let groups = [];
      const res = await WS.directory.memberOf(obj.id, false);
      const list = Array.isArray(res?.result?.groups) ? res.result.groups
        : Array.isArray(res?.result) ? res.result : [];
      groups = list.map(g => String(attrOne(g, 'sAMAccountName', g.rdnValue || g.name || g.distinguishedName || '')));
      return { ...user, groups };
    }
  }

  async function listGroups(options = {}) {
    {
      const domain = await getDomainInfo();
      const query = await WS.directory.searchAll({
        partitionId: domain.partitionId,
        scope: 'subtree',
        filter: { op: 'eq', attribute: 'objectClass', value: { type: 'string', value: 'group' } }
      });
      let groups = query.objects
        .filter(obj => WS.directory.structuralClass(obj) === 'group')
        .map(mapHostedGroup);
      if (options.builtinOnly) groups = groups.filter(g => g.builtin);
      if (options.excludeBuiltin) groups = groups.filter(g => !g.builtin);
      return groups.sort((a, b) => a.name.localeCompare(b.name));
    }
  }

  async function getGroup(identity) {
    {
      const obj = await WS.directory.findIdentity(identity, 'group');
      if (!obj) return null;
      const group = mapHostedGroup(obj);
      let members = [];
      const res = await WS.directory.members(obj.id, false);
      const list = Array.isArray(res?.result?.members) ? res.result.members
        : Array.isArray(res?.result) ? res.result : [];
      members = list.map(m => String(attrOne(m, 'sAMAccountName', m.rdnValue || m.name || m.distinguishedName || '')));
      return { ...group, members };
    }
  }

  async function listDomainControllers() {
    {
      const res = await WS.directory.controllers();
      const list = Array.isArray(res?.result?.controllers) ? res.result.controllers
        : Array.isArray(res?.result) ? res.result : [];
      return list.map(dc => ({
        id: dc.id,
        name: dc.hostName || dc.computerName || dc.dnsHostName?.split('.')[0] || dc.id,
        fqdn: dc.dnsHostName || dc.hostName || '',
        site: dc.siteName || 'Default-First-Site-Name',
        isGc: Boolean(dc.isGlobalCatalog),
        ipv4: dc.ipv4Address || dc.address || '',
        isPrimary: Boolean(dc.isPdcEmulator || dc.fsmoRoles?.includes?.('PdcEmulator'))
      }));
    }
  }

  async function listSpns(options = {}) {
    const accountFilter = options.account ? String(options.account).toLowerCase() : null;
    const spnRegex = options.pattern ? wildcardToRegExp(options.pattern) : null;
    {
      const domain = await getDomainInfo();
      const query = await WS.directory.searchAll({
        partitionId: domain.partitionId,
        scope: 'subtree',
        filter: { op: 'present', attribute: 'servicePrincipalName' }
      });
      const results = [];
      for (const obj of query.objects) {
        const sam = String(attrOne(obj, 'sAMAccountName', obj.rdnValue || ''));
        if (accountFilter && sam.toLowerCase() !== accountFilter && sam.toLowerCase() !== accountFilter + '$') {
          continue;
        }
        const spns = attrList(obj, 'servicePrincipalName').map(String).filter(s => !spnRegex || spnRegex.test(s));
        if (spns.length || accountFilter) {
          results.push({
            account: sam,
            dn: obj.distinguishedName || '',
            type: WS.directory.structuralClass(obj),
            spns
          });
        }
      }
      return results;
    }
  }

  async function getPasswordPolicy() {
    {
      let pwd = {};
      let lock = {};
      pwd = (await WS.directory.domainPasswordPolicy()) || {};
      lock = (await WS.directory.accountLockoutPolicy()) || {};
      return {
        minAgeDays: pwd.minPasswordAgeDays ?? 1,
        maxAgeDays: pwd.maxPasswordAgeDays ?? 42,
        minLength: pwd.minPasswordLength ?? 7,
        history: pwd.passwordHistoryCount ?? 24,
        lockoutThreshold: lock.lockoutThreshold ?? 0,
        lockoutMinutes: lock.lockoutDurationMinutes ?? 30,
        lockoutWindowMinutes: lock.lockoutObservationWindowMinutes ?? 30
      };
    }
  }

  async function joinDomain({ domainName, username, password, ouPath, serverAddress }) {
    const preflight = await WS.directory.joinPreflight({ domainDnsName: domainName });
    const prepared = await WS.directory.prepareJoin({
      domainDnsName: domainName,
      username,
      password,
      ...(ouPath ? { ouPath } : {}),
      ...(serverAddress ? { serverAddress } : {})
    });
    const computerObjectId = prepared?.result?.computerObjectId;
    if (computerObjectId) {
      await WS.directory.enableJoinAccount({ computerObjectId });
    }
    const joined = await WS.directory.joinDomain({
      domainDnsName: domainName,
      username,
      password,
      ...(serverAddress ? { serverAddress } : {})
    });
    if (WS.sys?.setDomainMembership) {
      WS.sys.setDomainMembership(domainName, joined?.result);
    }
    return { preflight: preflight?.result, prepared: prepared?.result, joined: joined?.result };
  }

  async function leaveDomain({ username, password, workgroup = 'WORKGROUP' } = {}) {
    const status = await WS.directory.joinStatus();
    const left = await WS.directory.leaveDomain({
      ...(username ? { username } : {}),
      ...(password ? { password } : {})
    });
    if (WS.sys?.leaveDomainMembership) {
      WS.sys.leaveDomainMembership(workgroup);
    }
    return { status: status?.result, left: left?.result };
  }

  WS.domain = {
    getDomainInfo,
    listUsers,
    getUser,
    listGroups,
    getGroup,
    listDomainControllers,
    listSpns,
    getPasswordPolicy,
    joinDomain,
    leaveDomain
  };
})();
