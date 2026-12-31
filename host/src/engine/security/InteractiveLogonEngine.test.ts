import { LsaProvider } from '../lsa/LsaProvider';
import { LsaAuthenticationEngine } from '../lsa/AuthenticationEngine';
import { cachedInteractiveLogon } from './CachedInteractiveLogon';
import { TokenAccess } from './TokenManager';
import { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { describe, expect, it } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { LabPackageSpecSchema, type LabPackageSpec } from '../../labs/schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { KerberosKeyVault, MemoryKerberosKeyVaultStorage } from '../../storage/KerberosKeyVault';
import { MachineTrustVault, IndexedDbMachineTrustStorage } from '../../storage/MachineTrustVault';
import { LabRecordSchema } from '../../storage/lab-schema';
import { prepareLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { MachineStateEngine } from '../machine/MachineStateEngine';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { MachineKernel } from '../machine/MachineKernel';
import { NetworkEngine } from '../network/NetworkEngine';
import { DnsServiceEngine } from '../protocol/DnsServiceEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { KerberosKdcEngine } from '../protocol/KerberosKdcEngine';
import { KerberosTicketCacheService } from '../protocol/KerberosTicketCacheService';
import { LsassSessionEngine } from './LsassSessionEngine';
import { InteractiveLogonEngine } from './InteractiveLogonEngine';
import type { LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';

class MemorySecretVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}

function buildTestSpec(): LabPackageSpec {
  const spec: LabPackageSpec = LabPackageSpecSchema.parse({
    schemaVersion: 1,
    id: 'interactive-logon-test',
    title: 'Interactive Logon Test',
    domain: 'corp.local',
    capabilities: ['ad', 'dns'],
    topology: {
      segments: [{ id: 'lan', name: 'LAN', cidr: '192.168.10.0/24' }],
      machines: [
        {
          id: 'dc-01', displayName: 'DC01', kind: 'windows-server',
          nics: [{ name: 'Ethernet', segmentId: 'lan', ip: '192.168.10.10', prefixLength: 24, dns: ['192.168.10.10'] }],
          initialPower: 'running'
        },
        {
          id: 'ws-01', displayName: 'WS01', kind: 'windows-workstation',
          osProfileId: 'windows-11-workstation',
          nics: [{ name: 'Ethernet', segmentId: 'lan', ip: '192.168.10.20', prefixLength: 24, dns: ['192.168.10.10'] }],
          initialPower: 'running'
        }
      ]
    },
    credentials: [],
    setup: { steps: [] },
    tasks: [{ id: 't1', title: 'noop', body: 'noop', check: { type: 'none' } }]
  });
  spec.setup.run = async ctx => {
    await ctx.setupMachine('dc-01', { computerName: 'DC01' });
    await ctx.promoteFirstDC('dc-01', {
      domainDnsName: 'corp.local', netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026', adminPassword: 'Admin-Lab-Pass!2026'
    });
    await ctx.setupMachine('ws-01', { computerName: 'WS01' });
    await ctx.joinMember('ws-01', { domainDnsName: 'corp.local', dcMachineId: 'dc-01' });
    await ctx.createDomainUser({
      samAccountName: 'alice', password: 'Winter-Blue-42!x', displayName: 'Alice'
    });
  };
  return spec;
}

describe('InteractiveLogonEngine — real protocol boundaries', () => {
  it('routes domain logon through real DNS/CLDAP/Kerberos and local logon through MachineSamEngine', async () => {
    const secretVault = new SecretVault(new MemorySecretVaultStorage());
    const kerberosKeyVault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage());
    const machineTrustVault = new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    let lab: LabRecord = await prepareLabRecordFromSpec(buildTestSpec(), {
      secretVault, kerberosKeyVault, machineTrustVault
    });

    const repo: Pick<LabRepository, 'getLab' | 'mutateLab'> = {
      async getLab(id) {
        if (id !== lab.metadata.id) throw new Error('Lab not found');
        return structuredClone(lab);
      },
      async mutateLab(id, mutate) {
        if (id !== lab.metadata.id) throw new Error('Lab not found');
        const draft = structuredClone(lab);
        const res = mutate(draft);
        if (res.changed) lab = LabRecordSchema.parse(draft);
        return res.value;
      }
    };

    const lsass = new LsassSessionEngine();
    const machineStateEngine = new MachineStateEngine(repo as LabRepository);
    const kernels = new Map<string, MachineKernel>();
    const machineSamEngine = new MachineSamEngine(repo as LabRepository, secretVault, lsass, {
      now: () => Date.now(), policy: () => ({}),
      machine: id => {
        if (!kernels.has(id)) kernels.set(id, new MachineKernel({
          id, kind: 'windows-workstation', osProfileId: 'windows-11-workstation',
          computerName: id.toUpperCase() }));
        return kernels.get(id);
      }
    });
    const networkEngine = new NetworkEngine(repo as LabRepository);
    const dnsServiceEngine = new DnsServiceEngine(repo as LabRepository, networkEngine);
    const dcLocatorEngine = new DcLocatorEngine(dnsServiceEngine);
    const cldapLocator = new CldapDcLocator(dcLocatorEngine, new CldapEngine(repo as LabRepository, networkEngine));
    const kerberosKdcEngine = new KerberosKdcEngine(
      repo as LabRepository, networkEngine, kerberosKeyVault, undefined, undefined, machineTrustVault
    );
    const ticketCacheService = new KerberosTicketCacheService(
      repo as LabRepository, cldapLocator, kerberosKdcEngine
    );
    const logonEngine = new InteractiveLogonEngine(
      machineStateEngine, machineSamEngine, ticketCacheService, lsass,
      new DirectoryAuthenticationEngine(repo as LabRepository, secretVault, undefined, undefined, kerberosKeyVault)
    );

    const labId = lab.metadata.id;
    const wsRuntimeId = lab.runtimeState.machineCapabilities['ws-01'].runtimeId;
    const dcRuntimeId = lab.runtimeState.machineCapabilities['dc-01'].runtimeId;

    await machineSamEngine.ensureDefaultSam(labId, 'ws-01');
    // 1. Valid domain interactive logon on joined member server (CORP\alice) -> real DNS + CLDAP + Kerberos AS-REQ
    const okDomain = await logonEngine.logon(labId, 'ws-01', wsRuntimeId, {
      username: 'CORP\\alice',
      password: 'Winter-Blue-42!x'
    });
    expect(okDomain.ok).toBe(true);
    if (!okDomain.ok) throw new Error(JSON.stringify(okDomain));
    expect(okDomain.authority).toBe('domain');
    expect(okDomain.authPackage).toBe('Kerberos');
    expect(okDomain.principal.name.toLowerCase()).toBe('alice');
    expect(okDomain.principal.domain).toBe('CORP');
    expect(okDomain.tgt).toBeDefined();
    expect(lsass.listSessions(labId, 'ws-01').some(s => s.logonId === okDomain.session.logonId)).toBe(true);
    const scope = { labId, machineId: 'ws-01' };
    const domainHandle = lsass.tokens.openTrusted(scope, okDomain.session.tokenId, TokenAccess.TOKEN_QUERY);
    const domainToken = lsass.tokens.query(scope, domainHandle);
    expect(domainToken).toMatchObject({
      authenticationId: okDomain.session.logonId, userSid: okDomain.principal.sid,
      primaryGroupSid: okDomain.principal.sid.replace(/-\d+$/, '-513'), tokenType: 'TokenPrimary'
    });
    expect(domainToken.groups.map(group => group.sid)).not.toContain('S-1-5-113');
    const member = kernels.get('ws-01')!;
    member.setDomain('corp.local');
    const verifier = new LsaAuthenticationEngine(new LsaProvider(member));
    expect(await verifier.cacheSuccessfulDomainLogon({
      accountAuthority: 'domain', domain: 'corp.local', loginName: 'CORP\\alice', principalName: 'alice',
      principalSid: okDomain.principal.sid, tokenSids: okDomain.principal.tokenSids
    }, 'Winter-Blue-42!x', 10)).toBe(true);

    // 2. Bogus domain (FAKE\alice) must fail cleanly — never peeks or fakes success
    const fakeDomain = await logonEngine.logon(labId, 'ws-01', wsRuntimeId, {
      username: 'FAKE\\alice',
      password: 'Winter-Blue-42!x'
    });
    expect(fakeDomain.ok).toBe(false);

    // 3. Stopping DC KDC service causes domain logon to fail realistically even with valid domain & password
    await machineStateEngine.setServiceState(labId, 'dc-01', 'Kdc', 'stopped');
    const kdcStopped = await logonEngine.logon(labId, 'ws-01', wsRuntimeId, {
      username: 'CORP\\alice',
      password: 'Winter-Blue-42!x'
    });
    expect(kdcStopped.ok).toBe(false);
    const cached = await cachedInteractiveLogon(member, lab, lsass, {
      username: 'CORP\\alice', password: 'Winter-Blue-42!x', tokenSids: ['S-1-5-32-544'],
      privileges: [{ name: 'SeDebugPrivilege', attributes: 2 }], integrityLevel: 'System'
    });
    expect(cached).toMatchObject({ ok: true, result: { principalSid: domainToken.userSid } });
    const offline = lsass.getCurrentInteractiveSession(labId, 'ws-01')!;
    expect(offline.logonType).toBe('CachedInteractive');
    const cachedHandle = lsass.tokens.openTrusted(scope, offline.tokenId, TokenAccess.TOKEN_QUERY);
    const cachedToken = lsass.tokens.query(scope, cachedHandle);
    expect(cachedToken).toMatchObject({
      authenticationId: offline.logonId, userSid: domainToken.userSid, integrityLevel: 'Medium'
    });
    expect(cachedToken.tokenId).not.toBe(domainToken.tokenId);
    expect(cachedToken.groups.map(group => group.sid)).not.toContain('S-1-5-32-544');
    expect(cachedToken.privileges.some(privilege => privilege.name === 'SeDebugPrivilege')).toBe(false);
    expect(JSON.stringify(cachedToken)).not.toMatch(/Winter-Blue-42|verifier|ntHash|keyVault/i);
    expect(lsass.tokens.query(scope, domainHandle)).toEqual(domainToken);
    lsass.tokens.close(scope, domainHandle);
    lsass.tokens.close(scope, cachedHandle);

    // 4. Local SAM logon (.\Administrator) on joined member succeeds offline even while KDC is stopped;
    //    local SAM logon on the active DC is rejected.
    await machineSamEngine.setUserPassword(labId, 'ws-01', 'Administrator', 'Local-Admin!2026');
    await machineSamEngine.setUserEnabled(labId, 'ws-01', 'Administrator', true); // workstation built-in Administrator ships disabled
    const okLocal = await logonEngine.logon(labId, 'ws-01', wsRuntimeId, {
      username: '.\\Administrator',
      password: 'Local-Admin!2026'
    });
    expect(okLocal.ok).toBe(true);
    if (!okLocal.ok) throw new Error(JSON.stringify(okLocal));
    expect(okLocal.authority).toBe('local');
    expect(okLocal.authPackage).toBe('NTLM');
    expect(okLocal.principal.isAdmin).toBe(true);

    const dcLocal = await logonEngine.logon(labId, 'dc-01', dcRuntimeId, {
      username: '.\\Administrator',
      password: 'Admin-Lab-Pass!2026'
    });
    expect(dcLocal).toMatchObject({ ok: false, code: 'LOCAL_SAM_UNAVAILABLE_ON_DC' });
  });
});
