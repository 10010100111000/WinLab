import { describe, expect, it } from 'vitest';
import { KerberosTicketCache } from '../../storage/KerberosTicketCache';
import { kerberosAesDecrypt } from './KerberosAesCrypto';
import { KerberosTicketCacheService } from './KerberosTicketCacheService';
import { decodeApReq, decodeAuthenticator } from './KerberosTgsWire';
import { decodeKerberosGssApReq } from './KerberosGssWire';

const now=1_800_000_000_000;
const realm='CORP.EXAMPLE.TEST';
const scope={labId:'lab-1',machineId:'machine-1',runtimeId:'runtime-1'};
const servicePrincipalName='LDAP/dc01.corp.example.test';
const principalSid='S-1-5-21-1-2-3-1101';

function makeTgt():Parameters<KerberosTicketCache['storeTgt']>[3] {
  return {
    realm,
    clientName:'alice',
    ticket:{
      realm,
      sname:{nameType:2,nameString:['krbtgt',realm]},
      encryptedPart:{etype:18,kvno:1,cipher:new Uint8Array(96).fill(0x33)}
    },
    sessionKey:{etype:18,value:new Uint8Array(32).fill(0x66)},
    flags:new Uint8Array(4),
    authTime:new Date(now-1000),
    startTime:new Date(now-1000),
    endTime:new Date(now+8*60*60*1000)
  };
}

function makeServiceTicket():NonNullable<ReturnType<KerberosTicketCache['getServiceTicket']>> {
  return {
    realm,
    clientName:'alice',
    servicePrincipalName,
    ticket:{
      realm,
      sname:{nameType:2,nameString:['ldap','dc01.corp.example.test']},
      encryptedPart:{etype:18,kvno:2,cipher:new Uint8Array(96).fill(0x55)}
    },
    sessionKey:{etype:18,value:new Uint8Array(32).fill(0x77)},
    flags:new Uint8Array(4),
    authTime:new Date(now-1000),
    startTime:new Date(now-1000),
    endTime:new Date(now+60*60*1000)
  };
}

describe('Kerberos RPC AP-REQ creation from a cached service ticket',()=>{
  it('sets mutual APOptions and RFC 4121 GSS checksum flags with a one-use session key copy',async()=>{
    const cache=new KerberosTicketCache();
    cache.storeTgt(scope,principalSid,'192.0.2.20',makeTgt(),now);
    cache.storeServiceTicket(scope,principalSid,makeServiceTicket(),now);
    const service=new KerberosTicketCacheService(
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[0],
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[1],
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[2],cache,()=>now
    );
    const result=await service.createRpcApRequest(
      scope.labId,scope.machineId,scope.runtimeId,{servicePrincipalName}
    );
    if(!result.ok)throw new Error(result.error.message);
    const gssApReq=decodeKerberosGssApReq(result.result.apReqToken);
    const apReq=decodeApReq(gssApReq);
    expect(Array.from(apReq.apOptions)).toEqual([0x20,0,0,0]);
    expect(apReq.authenticator.etype).toBe(18);
    const plaintext=await kerberosAesDecrypt(
      result.result.ticketSessionKey,11,apReq.authenticator.cipher
    );
    const authenticator=decodeAuthenticator(plaintext);
    expect(authenticator.crealm).toBe(realm);
    expect(authenticator.cname.nameString).toEqual(['alice']);
    expect(authenticator.checksum?.type).toBe(0x8003);
    expect(authenticator.checksum?.value.length).toBe(24);
    const checksumView=new DataView(
      authenticator.checksum!.value.buffer,
      authenticator.checksum!.value.byteOffset,
      authenticator.checksum!.value.byteLength
    );
    expect(checksumView.getUint32(0,true)).toBe(16);
    expect(checksumView.getUint32(20,true)).toBe(0x3e);
    expect(authenticator.sequenceNumber).toBe(result.result.authenticator.sequenceNumber);
    expect(authenticator.ctime.getTime()).toBe(result.result.authenticator.ctime.getTime());
    expect(authenticator.cusec).toBe(result.result.authenticator.cusec);
    expect(authenticator.subkey).toBeUndefined();
    expect(result.result.endTime).toBe(new Date(now+60*60*1000).toISOString());
    expect(result.result.ticketSessionKey).toEqual(new Uint8Array(32).fill(0x77));
    plaintext.fill(0);
    result.result.ticketSessionKey.fill(0);
  });

  it('fails closed when neither a service ticket nor a TGT is cached',async()=>{
    const service=new KerberosTicketCacheService(
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[0],
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[1],
      {} as ConstructorParameters<typeof KerberosTicketCacheService>[2],
      {getServiceTicket:()=>null,getTgt:()=>null} as unknown as KerberosTicketCache,()=>now
    );
    const result=await service.createRpcApRequest(
      scope.labId,scope.machineId,scope.runtimeId,{servicePrincipalName}
    );
    expect(result.ok).toBe(false);
    if(!result.ok)expect(result.error.code).toBe('KRB_CACHE_TGT_REQUIRED');
  });
});
