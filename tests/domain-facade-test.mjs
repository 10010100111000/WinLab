import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function runScript(relPath, sandbox) {
  const code = fs.readFileSync(path.join(root, relPath), 'utf8');
  vm.runInContext(code, sandbox, { filename: relPath });
}

const mockUsers = [
  {
    id: 'obj-admin',
    rdnValue: 'Administrator',
    distinguishedName: 'CN=Administrator,CN=Users,DC=contoso,DC=local',
    objectSid: 'S-1-5-21-100-200-300-500',
    objectClasses: ['top', 'person', 'organizationalPerson', 'user'],
    attributes: {
      sAMAccountName: [{ type: 'string', value: 'Administrator' }],
      displayName: [{ type: 'string', value: 'Administrator' }],
      userAccountControl: [{ type: 'number', value: 512 }]
    }
  },
  {
    id: 'obj-svc',
    rdnValue: 'svc_sql',
    distinguishedName: 'CN=svc_sql,CN=Users,DC=contoso,DC=local',
    objectSid: 'S-1-5-21-100-200-300-1105',
    objectClasses: ['top', 'person', 'organizationalPerson', 'user'],
    attributes: {
      sAMAccountName: [{ type: 'string', value: 'svc_sql' }],
      displayName: [{ type: 'string', value: 'SQL Service' }],
      userAccountControl: [{ type: 'number', value: 512 }],
      servicePrincipalName: [{ type: 'string', value: 'MSSQLSvc/sql01.contoso.local:1433' }]
    }
  }
];

const mockGroups = [
  {
    id: 'obj-da',
    rdnValue: 'Domain Admins',
    distinguishedName: 'CN=Domain Admins,CN=Users,DC=contoso,DC=local',
    objectSid: 'S-1-5-21-100-200-300-512',
    objectClasses: ['top', 'group'],
    attributes: {
      cn: [{ type: 'string', value: 'Domain Admins' }],
      sAMAccountName: [{ type: 'string', value: 'Domain Admins' }],
      groupType: [{ type: 'number', value: -2147483646 }]
    }
  },
  {
    id: 'obj-admins',
    rdnValue: 'Administrators',
    distinguishedName: 'CN=Administrators,CN=Builtin,DC=contoso,DC=local',
    objectSid: 'S-1-5-32-544',
    objectClasses: ['top', 'group'],
    attributes: {
      sAMAccountName: [{ type: 'string', value: 'Administrators' }],
      groupType: [{ type: 'number', value: -2147483644 }]
    }
  }
];

function createSandbox() {
  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    window: null
  };
  sandbox.window = sandbox;
  sandbox.WS = {
    util: {
      fmtDate: () => '2026-12-29',
      fmtTime: () => '00:00:00',
      prefixToMask: () => '255.255.255.0'
    },
    runtime: {},
    kvm: { machine: () => ({ ports: { list: () => [
      { protocol: 'tcp', port: 88, serviceName: 'Kdc' },
      { protocol: 'tcp', port: 389, serviceName: 'NTDS' }
    ] } }) },
    sys: { name: 'DC01', isDC: () => true, view: () => ({ domain: 'contoso.local' }) },
    state: { system: { computerName: 'DC01', domain: 'contoso.local', build: 26100, installDate: '2026-01-01' } },
    session: { loggedIn: true, user: 'Administrator', domain: 'CONTOSO' },
    svc: {
      isRunning: name => ['DNS', 'Kdc', 'NTDS', 'LanmanServer', 'RpcSs'].includes(name),
      list: () => []
    },
    proc: {
      list: () => [
        { key: 'lsass', pid: 612, services: ['NTDS', 'Kdc', 'Netlogon'] },
        { key: 'dns', pid: 1420, services: ['DNS'] }
      ]
    },
    protocol: {
      kerberos: {
        listCache: async () => ({ tickets: [] }),
        purgeCache: async () => ({ purged: 0 }),
        getServiceTicket: async () => ({ tickets: [] })
      },
      lsass: {
        listSessions: async () => ({
          sessions: [
            { logonId: '0x3e7', sessionId: 0, username: 'DC01$', domain: 'NT AUTHORITY', logonType: 'Service', authPackage: 'SYSTEM', state: 'Active', logonTime: 1800000000000 },
            { logonId: '0x14b07', sessionId: 1, username: 'Administrator', domain: 'CONTOSO', logonType: 'Interactive', authPackage: 'Kerberos', state: 'Active', logonTime: 1800000000000 }
          ]
        }),
        currentSession: async () => ({ session: { logonId: '0x14b07' } })
      }
    },
    directory: {
      structuralClass: obj => (obj.objectClasses.includes('group') ? 'group' : 'user'),
      attribute: (obj, name) => (obj.attributes[name] || []).map(v => v.value),
      domain: async () => ({
        result: {
          id: 'dom-1',
          dnsName: 'contoso.local',
          netbiosName: 'CONTOSO',
          distinguishedName: 'DC=contoso,DC=local',
          domainSid: 'S-1-5-21-100-200-300',
          namingContextPartitionId: 'part-dom'
        }
      }),
      forest: async () => ({ result: { rootDomainDnsName: 'contoso.local' } }),
      domains: async () => ({ result: [{ id: 'dom-1', dnsName: 'contoso.local', netbiosName: 'CONTOSO' }] }),
      controllers: async ({ domainId }) => {
        assert.equal(domainId, 'dom-1');
        return { result: [{
          id: 'dc-1', hostName: 'DC01', dnsHostName: 'dc01.contoso.local', domainDnsName: 'contoso.local',
          siteName: 'Default-First-Site-Name', isGlobalCatalog: true, ipv4Address: '10.10.1.10',
          isPdcEmulator: true, promotionState: 'active'
        }] };
      },
      locateController: async ({ domainDnsName }) => {
        if (domainDnsName !== 'contoso.local') {
          throw Object.assign(new Error('No verified DC for ' + domainDnsName), { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE' });
        }
        return { selected: { dnsHostName: 'dc01.contoso.local', address: '10.10.1.10', dnsDomainName: domainDnsName,
          dnsForestName: 'contoso.local', dcSiteName: 'Default-First-Site-Name', flags: 29 } };
      },
      searchAll: async ({ filter }) => {
        if (filter?.op === 'present' && filter.attribute === 'servicePrincipalName') {
          return { objects: mockUsers.filter(u => (u.attributes.servicePrincipalName || []).length > 0) };
        }
        if (filter?.value?.value === 'group') return { objects: mockGroups };
        return { objects: mockUsers };
      },
      findIdentity: async (identity, type) => {
        const list = type === 'group' ? mockGroups : mockUsers;
        return list.find(o => o.rdnValue.toLowerCase() === identity.toLowerCase()) || null;
      },
      memberOf: async () => ({ result: { groups: [{ group: mockGroups[0], membershipTypes: ['direct'] }] } }),
      members: async (id, recursive) => {
        assert.equal(recursive, false);
        assert.ok(mockGroups.some(group => group.id === id));
        return { result: { members: [
          { object: mockUsers[0], membershipTypes: ['direct'], viaGroupIds: [id] }
        ] } };
      },
      domainPasswordPolicy: async () => ({ minPasswordAgeDays: 1, maxPasswordAgeDays: 42, minPasswordLength: 8, passwordHistoryCount: 24 }),
      accountLockoutPolicy: async () => ({ lockoutThreshold: 5, lockoutDurationMinutes: 30, lockoutObservationWindowMinutes: 30 })
    }
  };
  return vm.createContext(sandbox);
}

async function runNative(ctx, name, argv) {
  const lines = [];
  const io = { writeLine: l => lines.push(String(l)) };
  const code = await ctx.WS.term.natives[name].run(argv, io);
  return { code, text: lines.join('\n') };
}

const ctx = createSandbox();
runScript('js/model/domain-facade.js', ctx);
runScript('js/term/natives.js', ctx);

// 1. net user /domain
const netUserAll = await runNative(ctx, 'net', ['user', '/domain']);
assert.equal(netUserAll.code, 0);
assert.match(netUserAll.text, /Administrator/);
assert.match(netUserAll.text, /svc_sql/);

const netUserOne = await runNative(ctx, 'net', ['user', 'Administrator', '/domain']);
assert.equal(netUserOne.code, 0);
assert.match(netUserOne.text, /Domain Admins/);

// 2. net group /domain
const netGroupOne = await runNative(ctx, 'net', ['group', 'Domain Admins', '/domain']);
assert.equal(netGroupOne.code, 0);
assert.match(netGroupOne.text, /Members\s+-+\s+Administrator\b/);

const netLocalGroup = await runNative(ctx, 'net', ['localgroup', 'administrators']);
assert.equal(netLocalGroup.code, 0);
assert.match(netLocalGroup.text, /Members\s+-+\s+Administrator\b/);

// 3. net accounts /domain
const netAccounts = await runNative(ctx, 'net', ['accounts', '/domain']);
assert.equal(netAccounts.code, 0);
assert.match(netAccounts.text, /Minimum password length:\s+8/);
assert.match(netAccounts.text, /Lockout threshold:\s+5/);

// 4. nltest /dclist
const nltest = await runNative(ctx, 'nltest', ['/dclist:contoso.local']);
assert.equal(nltest.code, 0);
assert.match(nltest.text, /dc01\.contoso\.local/);
assert.match(nltest.text, /\[PDC\]/);

const discovery = await runNative(ctx, 'nltest', ['/dsgetdc:contoso.local']);
assert.equal(discovery.code, 0);
assert.match(discovery.text, /dc01\.contoso\.local/);
assert.match(discovery.text, /10\.10\.1\.10/);

const failedDiscovery = await runNative(ctx, 'nltest', ['/dsgetdc:missing.local']);
assert.equal(failedDiscovery.code, 1);
assert.match(failedDiscovery.text, /No verified DC for missing\.local/);
assert.doesNotMatch(failedDiscovery.text, /dc01\.contoso\.local/);

// 5. setspn -Q */*
const setspn = await runNative(ctx, 'setspn', ['-Q', '*/*']);
assert.equal(setspn.code, 0);
assert.match(setspn.text, /MSSQLSvc\/sql01\.contoso\.local:1433/);

// 6. netstat -ano
const netstat = await runNative(ctx, 'netstat', ['-ano']);
assert.equal(netstat.code, 0);
assert.match(netstat.text, /TCP\s+0\.0\.0\.0:88\s+0\.0\.0\.0:0\s+LISTENING\s+612/);
assert.match(netstat.text, /TCP\s+0\.0\.0\.0:389\s+0\.0\.0\.0:0\s+LISTENING\s+612/);

// 7. klist sessions & quser
const klistSessions = await runNative(ctx, 'klist', ['sessions']);
assert.equal(klistSessions.code, 0);
assert.match(klistSessions.text, /0:0x14b07 CONTOSO\\Administrator Kerberos:Interactive/);

const quser = await runNative(ctx, 'quser', []);
assert.equal(quser.code, 0);
assert.match(quser.text, />Administrator/);

// Domain join callers supply credentials; the facade owns concurrency tokens.
const joinCtx = createSandbox();
runScript('js/model/domain-facade.js', joinCtx);
const domainName = 'contoso.local';
const username = 'CONTOSO\\Administrator';
const password = 'Fixture-Only!2026';
const domainGuid = '00112233-4455-6677-8899-aabbccddeeff';
const preflight = { domainGuid, directoryRevision: 0 };
const prepared = { computerObjectId: 'obj-ws01', domainGuid, directoryRevision: 4 };
const enabled = { computerObjectId: 'obj-ws01', domainGuid, directoryRevision: 7 };
const joined = { computerObjectId: 'obj-ws01', domainGuid, joined: true, secureChannel: 'established' };
const joinCalls = [];
for (const [operation, result] of Object.entries({
  joinPreflight: preflight,
  prepareJoin: prepared,
  enableJoinAccount: enabled,
  joinDomain: joined
})) {
  joinCtx.WS.directory[operation] = async args => {
    joinCalls.push([operation, { ...args }]);
    return result;
  };
}
joinCtx.WS.sys.setDomainMembership = (...args) => joinCalls.push(['setDomainMembership', ...args]);

const result = await joinCtx.WS.domain.joinDomain({ domainName, username, password });
const expected = { domainDnsName: domainName, expectedDomainGuid: domainGuid, username, password };
assert.deepEqual(joinCalls, [
  ['joinPreflight', { domainDnsName: domainName }],
  ['prepareJoin', { ...expected, expectedRevision: 0 }],
  ['enableJoinAccount', { ...expected, expectedRevision: 4 }],
  ['joinDomain', { ...expected, expectedRevision: 7 }],
  ['setDomainMembership', domainName, joined]
]);
assert.deepEqual({ ...result }, { preflight, prepared, joined });

console.log('domain-facade-test.mjs: all assertions passed');
