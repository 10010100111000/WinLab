import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../machine/MachineKernel';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import { LsaProvider } from './LsaProvider';
import { LsaAuthenticationEngine } from './AuthenticationEngine';
import { LsaSecretStore, type LsaSealingKeyStore } from './LsaSecretStore';
import { LogonSessionManager } from './LogonSessionManager';
import { LsassSessionEngine } from '../security/LsassSessionEngine';

let next = 0;
const machine = () => new MachineKernel({
  id:'lsa-m3-'+(++next),kind:'windows-workstation',
  osProfileId:'windows-11-workstation',computerName:'WS01'
});
const principal = {
  accountAuthority:'domain' as const,domain:'corp.local',principalName:'alice',
  principalSid:'S-1-5-21-100-200-300-1101',loginName:'CORP\\alice',
  tokenSids:['S-1-5-21-100-200-300-1101','S-1-5-32-545']
};

class MemoryKeys implements LsaSealingKeyStore {
  readonly keys = new Map<string,CryptoKey>();
  async key(scope:string, provider:Crypto):Promise<CryptoKey> {
    const old = this.keys.get(scope);
    if (old) return old;
    const generated = await provider.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    this.keys.set(scope,generated);
    return generated;
  }
}

describe('M3 LSA host authority', () => {
  it('writes cached DOMAIN logons only inside the SECURITY hive, not the former extension',async()=>{
    const m=machine(),lsa=new LsaProvider(m),auth=new LsaAuthenticationEngine(lsa);
    expect(await auth.cacheSuccessfulDomainLogon(principal,'GoodPass2026!',10)).toBe(true);
    expect(m.getExtensionState('os.domainLogonCache')).toBeUndefined();
    expect(m.getExtensionState('os.lsa')).toBeUndefined();
    expect(lsa.cachedLogonCount()).toBe(1);
    const raw=JSON.stringify(m.exportConfiguration());
    expect(raw).not.toContain('GoodPass2026!');
    expect(raw).toContain('os.registry');
    const registry=new RegistryEngine(m);
    const system={subject:SYSTEM,userSid:null};
    expect(registry.listValues('HKLM\\SECURITY\\WinLab\\LSA\\CachedDomainLogons',system)).toEqual([]);
    expect(registry.getValue('HKLM\\SECURITY\\WinLab\\LSA\\CachedDomainLogons','Records',system)).toBeNull();
    expect(()=>registry.setValue('HKLM\\SECURITY\\WinLab\\LSA\\CachedDomainLogons',
      'Records','REG_SZ','tampered',system)).toThrow(/Access is denied/);
    registry.dispose();
  });

  it('checks PBKDF2 for offline domain logon, never returning a verifier or NT hash',async()=>{
    const m=machine(),lsa=new LsaProvider(m),auth=new LsaAuthenticationEngine(lsa);
    await auth.cacheSuccessfulDomainLogon(principal,'Correct2026!',10);
    expect(await auth.verifyCachedDomainLogon('corp.local','alice','wrong')).toBeNull();
    const ok=await auth.verifyCachedDomainLogon('CORP.LOCAL','CORP\\alice','Correct2026!');
    expect(ok?.principalSid).toBe(principal.principalSid);
    expect(ok).not.toHaveProperty('salt');
    expect(ok).not.toHaveProperty('verifier');
    expect(ok).not.toHaveProperty('ntHashHex');
    expect(await auth.verifyCachedDomainLogon('other.local','alice','Correct2026!')).toBeNull();
  });

  it('enforces the configured cache limit, and zero means no offline credentials',async()=>{
    const lsa=new LsaProvider(machine()),auth=new LsaAuthenticationEngine(lsa);
    await auth.cacheSuccessfulDomainLogon(principal,'Correct2026!',10);
    await auth.cacheSuccessfulDomainLogon({...principal,principalName:'bob',
      principalSid:'S-1-5-21-100-200-300-1102',loginName:'CORP\\bob'},'Other2026!',1);
    expect(lsa.cachedDomainLogons().map(x=>x.principalName)).toEqual(['bob']);
    expect(lsa.trimCachedDomainLogons(0)).toBe(0);
    expect(lsa.cachedLogonCount()).toBe(0);
  });

  it('persists a cached verifier through machine export/import without a second authority',async()=>{
    const m=machine(),provider=new LsaProvider(m);
    await new LsaAuthenticationEngine(provider).cacheSuccessfulDomainLogon(principal,'Correct2026!',10);
    const snapshot=m.exportConfiguration();
    const reloaded=new MachineKernel({id:m.id,kind:'windows-workstation',
      osProfileId:'windows-11-workstation',computerName:'WS01'});
    reloaded.loadConfiguration(snapshot);
    const second=new LsaAuthenticationEngine(new LsaProvider(reloaded));
    expect((await second.verifyCachedDomainLogon('corp.local','alice','Correct2026!'))?.principalSid)
      .toBe(principal.principalSid);
  });

  it('seals service secrets with a scoped nonexportable key; no plaintext in machine snapshots',async()=>{
    const m=machine(),keys=new MemoryKeys(),lsa=new LsaProvider(m);
    const secrets=new LsaSecretStore(lsa,'lab-1',m.id,keys);
    const plaintext=new TextEncoder().encode('service-password-2026');
    await secrets.putServiceSecret('SvcBackup',plaintext);
    expect(JSON.stringify(m.exportConfiguration())).not.toContain('service-password-2026');
    const registry=new RegistryEngine(m),caller={subject:SYSTEM,userSid:null};
    expect(registry.getValue('HKLM\\SECURITY\\WinLab\\LSA\\Secrets\\SvcBackup','Envelope',caller)).toBeNull();
    let borrowed:Uint8Array|undefined;
    const result=await secrets.withServiceSecret('SvcBackup',bytes=>{
      borrowed=bytes;
      return new TextDecoder().decode(bytes);
    });
    expect(result).toBe('service-password-2026');
    expect(borrowed?.every(x=>x===0)).toBe(true);
    expect(keys.keys.size).toBe(1);
    const key=[...keys.keys.values()][0];
    expect(key.extractable).toBe(false);
    const differentLab=new LsaSecretStore(lsa,'other-lab',m.id,keys);
    await expect(differentLab.withServiceSecret('SvcBackup',()=>1)).rejects.toThrow();
    expect(secrets.deleteServiceSecret('SvcBackup')).toBe(true);
    expect(await secrets.withServiceSecret('SvcBackup',()=>1)).toBeNull();
    registry.dispose();
  });

  it('ignores pre-release os.domainLogonCache on machine restore instead of migrating it',()=>{
    const original=machine();
    const snapshot=original.exportConfiguration();
    snapshot.extensions['os.domainLogonCache']=[{principalName:'forged',verifier:'plaintext'}];
    const reloaded=new MachineKernel({id:original.id,kind:'windows-workstation',
      osProfileId:'windows-11-workstation',computerName:'WS01'});
    reloaded.loadConfiguration(snapshot);
    expect(reloaded.getExtensionState('os.domainLogonCache')).toBeUndefined();
    expect(new LsaProvider(reloaded).cachedLogonCount()).toBe(0);
  });

  it('records the directory-verified group SID set in the existing LSASS session',()=>{
    const lsass=new LsassSessionEngine();
    const session=lsass.registerLogonSession({labId:'lab-1',machineId:'ws-1',
      username:'alice',domain:'corp.local',principalSid:principal.principalSid,
      tokenSids:principal.tokenSids,logonType:'Interactive',authPackage:'Kerberos',
      logonServer:'dc01'});
    expect(session.tokenSids).toEqual(principal.tokenSids);
    expect(lsass.getCurrentInteractiveSession('lab-1','ws-1')?.tokenSids)
      .toEqual(principal.tokenSids);
  });

  it('stores the cache-count policy in SECURITY and host trim enforces it',async()=>{
    const m=machine(),lsa=new LsaProvider(m),auth=new LsaAuthenticationEngine(lsa);
    expect(lsa.cachedLogonPolicyLimit()).toBe(10);
    await auth.cacheSuccessfulDomainLogon(principal,'Correct2026!',10);
    expect(lsa.applyCachedLogonPolicy(0)).toBe(0);
    expect(lsa.cachedLogonPolicyLimit()).toBe(0);
    expect(lsa.cachedLogonCount()).toBe(0);
    const registry=new RegistryEngine(m),system={subject:SYSTEM,userSid:null};
    expect(registry.getValue('HKLM\\SECURITY\\WinLab\\LSA\\Policy','CachedLogonsCount',system)).toBeNull();
    registry.dispose();
  });

  it('does not create a second LSASS session table',()=>{
    const m=machine(),lsass=new LsassSessionEngine(),manager=new LogonSessionManager(lsass);
    const signed=manager.cachedInteractive({labId:'lab-1',machine:m,
      principalSid:principal.principalSid,principalName:'alice',domain:'corp.local',
      tokenSids:[...principal.tokenSids,'S-1-5-4']});
    expect(signed.ok).toBe(true);
    if(!signed.ok)return;
    expect(lsass.getSession('lab-1',m.id,signed.session.logonId)?.logonType).toBe('CachedInteractive');
    const resumed=manager.cachedInteractive({labId:'lab-1',machine:m,
      principalSid:principal.principalSid,principalName:'alice',domain:'corp.local',
      tokenSids:[...principal.tokenSids,'S-1-5-4'],resumeLogonId:signed.session.logonId});
    expect(resumed.ok && resumed.session.logonId).toBe(signed.session.logonId);
    expect(lsass.listSessions('lab-1',m.id)).toHaveLength(2); // SYSTEM + cached interactive
    expect(lsass.logoffSession('lab-1',m.id,signed.session.logonId)).toBe(true);
    expect(lsass.getSession('lab-1',m.id,signed.session.logonId)).toBeNull();
  });
});
