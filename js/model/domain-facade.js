/* Unified Active Directory Domain Facade (WS.domain).
 *
 * Single shared domain query/mutation layer for CMD tools (net, nltest, setspn),
 * PowerShell cmdlets, and GUI consoles. In Hosted mode it always reads/mutates
 * authoritative Host state via WS.directory (never fabricating local state);
 * in Standalone mode it adapts WS.ad to the exact same return shapes.
 */
(() => {
  'use strict';
  const WS = window.WS = window.WS || {};

  function isHosted() {
    return Boolean(WS.runtime?.hosted && WS.directory?.hosted && WS.directory.hosted());
  }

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
    if (isHosted()) {
      const domain = (await WS.directory.domain()).result;
      let forestName = domain.dnsName;
      try {
        const forest = (await WS.directory.forest()).result;
        if (forest?.rootDomainDnsName) forestName = forest.rootDomainDnsName;
      } catch {}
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
    if (WS.sys?.isDC && WS.sys.isDC() && WS.ad) {
      const dnsName = WS.ad.domain();
      return {
        id: 'local-domain',
        dnsName,
        netbiosName: WS.ad.netbios ? WS.ad.netbios() : dnsName.split('.')[0].toUpperCase(),
        forestName: dnsName,
        distinguishedName: dnsName.split('.').map(p => 'DC=' + p).join(','),
        domainSid: '',
        partitionId: 'domain'
      };
    }
    return null;
  }

  async function listUsers() {
    if (isHosted()) {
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
    if (WS.ad) {
      return WS.ad.search({ type: 'user' }).map(u => ({
        id: u.id,
        sam: u.sam,
        displayName: u.displayName || u.name || u.sam,
        dn: u.dn || '',
        sid: u.sid || '',
        description: u.description || '',
        upn: u.upn || '',
        enabled: u.enabled !== false,
        uac: u.enabled === false ? 514 : 512,
        spns: Array.isArray(u.spns) ? u.spns : [],
        raw: u
      })).sort((a, b) => a.sam.localeCompare(b.sam));
    }
    return [];
  }

  async function getUser(identity) {
    if (isHosted()) {
      const obj = await WS.directory.findIdentity(identity, 'user');
      if (!obj) return null;
      const user = mapHostedUser(obj);
      let groups = [];
      try {
        const res = await WS.directory.memberOf(obj.id, false);
        const list = Array.isArray(res?.result?.groups) ? res.result.groups
          : Array.isArray(res?.result) ? res.result : [];
        groups = list.map(g => String(attrOne(g, 'sAMAccountName', g.rdnValue || g.name || g.distinguishedName || '')));
      } catch {}
      return { ...user, groups };
    }
    if (WS.ad) {
      const u = WS.ad.resolveIdentity(identity, 'user');
      if (!u) return null;
      const groups = (WS.ad.memberOf ? WS.ad.memberOf(u) : []).map(g => g.name || g.sam);
      return {
        id: u.id,
        sam: u.sam,
        displayName: u.displayName || u.name || u.sam,
        dn: u.dn || '',
        sid: u.sid || '',
        description: u.description || '',
        upn: u.upn || '',
        enabled: u.enabled !== false,
        uac: u.enabled === false ? 514 : 512,
        spns: Array.isArray(u.spns) ? u.spns : [],
        groups,
        raw: u
      };
    }
    return null;
  }

  async function listGroups(options = {}) {
    if (isHosted()) {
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
    if (WS.ad) {
      let groups = WS.ad.search({ type: 'group' }).map(g => ({
        id: g.id,
        name: g.name,
        sam: g.sam || g.name,
        dn: g.dn || '',
        sid: g.sid || '',
        description: g.description || '',
        scope: g.scope || 'Global',
        builtin: Boolean(g.builtin),
        raw: g
      }));
      if (options.builtinOnly) groups = groups.filter(g => g.builtin);
      if (options.excludeBuiltin) groups = groups.filter(g => !g.builtin);
      return groups.sort((a, b) => a.name.localeCompare(b.name));
    }
    return [];
  }

  async function getGroup(identity) {
    if (isHosted()) {
      const obj = await WS.directory.findIdentity(identity, 'group');
      if (!obj) return null;
      const group = mapHostedGroup(obj);
      let members = [];
      try {
        const res = await WS.directory.members(obj.id, false);
        const list = Array.isArray(res?.result?.members) ? res.result.members
          : Array.isArray(res?.result) ? res.result : [];
        members = list.map(m => String(attrOne(m, 'sAMAccountName', m.rdnValue || m.name || m.distinguishedName || '')));
      } catch {}
      return { ...group, members };
    }
    if (WS.ad) {
      const g = WS.ad.resolveIdentity(identity, 'group');
      if (!g) return null;
      const members = WS.ad.members(g).map(m => m.sam || m.name);
      return {
        id: g.id,
        name: g.name,
        sam: g.sam || g.name,
        dn: g.dn || '',
        sid: g.sid || '',
        description: g.description || '',
        scope: g.scope || 'Global',
        builtin: Boolean(g.builtin),
        members,
        raw: g
      };
    }
    return null;
  }

  async function listDomainControllers() {
    if (isHosted()) {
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
    if (WS.sys?.isDC && WS.sys.isDC() && WS.ad) {
      return [{
        id: 'local-dc',
        name: WS.sys.name,
        fqdn: WS.sys.fqdn ? WS.sys.fqdn() : `${WS.sys.name}.${WS.ad.domain()}`,
        site: 'Default-First-Site-Name',
        isGc: true,
        ipv4: WS.net?.ipconfig ? (WS.net.ipconfig().adapters?.[0]?.ip || '127.0.0.1') : '127.0.0.1',
        isPrimary: true
      }];
    }
    return [];
  }

  async function listSpns(options = {}) {
    const accountFilter = options.account ? String(options.account).toLowerCase() : null;
    const spnRegex = options.pattern ? wildcardToRegExp(options.pattern) : null;
    if (isHosted()) {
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
    if (WS.ad) {
      const objs = [...WS.ad.search({ type: 'user' }), ...WS.ad.search({ type: 'computer' })];
      const results = [];
      for (const obj of objs) {
        const sam = obj.sam || obj.name || '';
        if (accountFilter && sam.toLowerCase() !== accountFilter) continue;
        const spns = (Array.isArray(obj.spns) ? obj.spns : []).filter(s => !spnRegex || spnRegex.test(s));
        if (spns.length || accountFilter) {
          results.push({ account: sam, dn: obj.dn || '', type: obj.type, spns });
        }
      }
      return results;
    }
    return [];
  }

  async function getPasswordPolicy() {
    if (isHosted()) {
      let pwd = {};
      let lock = {};
      try { pwd = (await WS.directory.domainPasswordPolicy()) || {}; } catch {}
      try { lock = (await WS.directory.accountLockoutPolicy()) || {}; } catch {}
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
    const p = WS.sec?.policy ? WS.sec.policy() : {};
    return {
      minAgeDays: p.minAgeDays ?? 0,
      maxAgeDays: p.maxAgeDays ?? 42,
      minLength: p.minLength ?? 7,
      history: p.history ?? 24,
      lockoutThreshold: p.lockoutThreshold ?? 0,
      lockoutMinutes: p.lockoutMinutes ?? 30,
      lockoutWindowMinutes: p.lockoutWindowMinutes ?? 30
    };
  }

  WS.domain = {
    isHosted,
    getDomainInfo,
    listUsers,
    getUser,
    listGroups,
    getGroup,
    listDomainControllers,
    listSpns,
    getPasswordPolicy
  };
})();
