import { describe, expect, it, vi } from 'vitest';
import type { KerberosTicketCacheService } from './KerberosTicketCacheService';
import type { RpcEngine, RpcClientAssociation } from './RpcEngine';
import {
  DRSUAPI_INTERFACE,
  DRSUAPI_OPNUM,
  DRSUAPI_WERROR,
  DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS,
  DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS,
  DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,
  DRSUAPI_NTDSAPI_CLIENT_GUID,
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6,
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10,
  DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION,
  decodeDsBindRequest,
  encodeDsBindResponse,
  encodeDsUnbindResponse,
  type DrsuapiBindInfo,
  type DrsuapiPolicyHandle
} from './DrsuapiWire';
import { DrsuapiClientService } from './DrsuapiClientService';
import {
  decodeDsGetNCChangesRequest10,
  encodeDsGetNCChangesResponse6,
  type DrsuapiGetNCChangesRequest10
} from './DrsuapiGetNCChangesWire';
import { DRSUAPI_RPC_PORT } from './DrsuapiEngine';

const handle:DrsuapiPolicyHandle={type:0,uuid:'12345678-1234-4abc-8def-0123456789ab'};
const bindInfo:DrsuapiBindInfo={
  length:52,supportedExtensions:DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,siteGuid:'11111111-2222-3333-4444-555555555555',
  pid:0,replEpoch:0,supportedExtensionsExt:0,
  configDnGuid:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',supportedCapabilitiesExt:0
};
const getChangesRequest:DrsuapiGetNCChangesRequest10={
  destinationDsaGuid:'6afab99c-6e26-464a-975f-f58f105218bc',
  sourceDsaInvocationId:'00000000-0000-0000-0000-000000000000',
  namingContext:{guid:'44444444-2222-3333-4444-555555555555',sid:'S-1-5-21-1-2-3',dn:'DC=corp,DC=test'},
  highWatermark:{tmpHighestUsn:0n,reservedUsn:0n,highestUsn:0n},
  replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
};

function ticketCache() {
  const getServiceTicket=vi.fn(async()=>({ok:true as const,result:{tickets:[]}}));
  return {
    getServiceTicket,
    createRpcApRequest:async()=>({
      ok:true as const,
      result:{
        apReqToken:new Uint8Array([1,2,3,4]),
        ticketSessionKey:new Uint8Array(32).fill(0x44),
        authenticator:{ctime:new Date('2026-12-24T00:00:00.000Z'),cusec:1,sequenceNumber:7},
        servicePrincipalName:'LDAP/dc01.corp.test',
        clientName:'alice',
        endTime:'2026-12-24T01:00:00.000Z'
      }
    })
  } as unknown as KerberosTicketCacheService;
}

describe('DRSUAPI client association lifecycle',()=>{
  it('binds over Kerberos GSS Privacy and retains the RPC association for Unbind',async()=>{
    const call=vi.fn(async(opnum:number,stub?:Uint8Array)=>{
      if(opnum===DRSUAPI_OPNUM.DS_BIND) return {ok:true as const,result:encodeDsBindResponse({bindInfo,bindHandle:handle,status:0})};
      if(opnum===DRSUAPI_OPNUM.DS_GET_NC_CHANGES) {
        expect(decodeDsGetNCChangesRequest10(stub!).request).toEqual(getChangesRequest);
        return {ok:true as const,result:encodeDsGetNCChangesResponse6({
          sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
          sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
          oldHighWatermark:getChangesRequest.highWatermark,
          newHighWatermark:getChangesRequest.highWatermark,
          extendedRet:0x0f,status:DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED
        })};
      }
      return {ok:true as const,result:encodeDsUnbindResponse({
        type:0,uuid:'00000000-0000-0000-0000-000000000000'
      },0)};
    });
    const close=vi.fn();
    const association={call,close} as unknown as RpcClientAssociation;
    const connect=vi.fn(async(...args:unknown[])=>({ok:true as const,result:association}));
    const cache=ticketCache();
    const service=new DrsuapiClientService({connectKerberosProtected:connect} as unknown as RpcEngine,cache);
    const bound=await service.bind('lab-1','machine-1','runtime-1',{
      serverAddress:'192.0.2.10',servicePrincipalName:'LDAP/dc01.corp.test'
    });
    expect(bound.ok).toBe(true);
    if(!bound.ok) return;
    expect(bound.result.bindInfo).toEqual(bindInfo);
    const bindRequest=decodeDsBindRequest(call.mock.calls[0][1]!);
    expect(bindRequest.bindGuid).toBe(DRSUAPI_NTDSAPI_CLIENT_GUID);
    expect(bindRequest.bindInfo?.length).toBe(28);
    expect(bindRequest.bindInfo?.configDnGuid).toBeUndefined();
    expect(bindRequest.bindInfo?.supportedExtensions).toBe(DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS);
    expect(service.activeSessionCount).toBe(1);
    expect(cache.getServiceTicket).toHaveBeenCalledWith('lab-1','machine-1','runtime-1',{
      servicePrincipalName:'LDAP/dc01.corp.test'
    });
    expect(connect).toHaveBeenCalledWith(
      'lab-1','machine-1','192.0.2.10',DRSUAPI_RPC_PORT,DRSUAPI_INTERFACE,
      expect.any(Uint8Array),expect.any(Uint8Array),expect.objectContaining({sequenceNumber:7}),
      [DRSUAPI_OPNUM.DS_BIND,DRSUAPI_OPNUM.DS_UNBIND,DRSUAPI_OPNUM.DS_GET_NC_CHANGES],expect.any(String)
    );
    const getChanges=await service.getNCChanges('lab-1','machine-1','runtime-1',bound.result.connectionId,getChangesRequest);
    expect(getChanges).toMatchObject({ok:true,result:{status:DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED,drsError:DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED}});
    const unbound=await service.unbind('lab-1','machine-1','runtime-1',bound.result.connectionId);
    expect(unbound).toEqual({ok:true,result:{status:DRSUAPI_WERROR.OK}});
    expect(call).toHaveBeenNthCalledWith(2,DRSUAPI_OPNUM.DS_GET_NC_CHANGES,expect.any(Uint8Array),expect.any(String));
    expect(call).toHaveBeenNthCalledWith(3,DRSUAPI_OPNUM.DS_UNBIND,expect.any(Uint8Array),expect.any(String));
    expect(close).toHaveBeenCalledTimes(1);
    expect(service.activeSessionCount).toBe(0);
  });


  for(const [label,serverExtensions] of [
    ['GetNCChanges V10 request',DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6],
    ['Restore USN optimization',(DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS & ~DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION) | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6 | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10],
    ['GetNCChanges V6 reply',DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10 | DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION]
  ] as const) {
    it(`does not send GetNCChanges when the server omits ${label}`,async()=>{
      const call=vi.fn(async(opnum:number)=>{
        if(opnum===DRSUAPI_OPNUM.DS_BIND) return {ok:true as const,result:encodeDsBindResponse({
          bindInfo:{...bindInfo,supportedExtensions:serverExtensions},
          bindHandle:handle,status:DRSUAPI_WERROR.OK
        })};
        return {ok:true as const,result:encodeDsUnbindResponse({
          type:0,uuid:'00000000-0000-0000-0000-000000000000'
        },DRSUAPI_WERROR.OK)};
      });
      const close=vi.fn();
      const association={call,close} as unknown as RpcClientAssociation;
      const service=new DrsuapiClientService({
        connectKerberosProtected:async()=>({ok:true as const,result:association})
      } as unknown as RpcEngine,ticketCache());
      const bound=await service.bind('lab-1','machine-1','runtime-1',{
        serverAddress:'192.0.2.10',servicePrincipalName:'LDAP/dc01.corp.test'
      });
      if(!bound.ok) throw new Error('Bind failed.');
      const result=await service.getNCChanges('lab-1','machine-1','runtime-1',bound.result.connectionId,getChangesRequest);
      expect(result).toMatchObject({
        ok:false,
        error:{code:'DRSUAPI_VERSION_NOT_SUPPORTED'}
      });
      expect(call).toHaveBeenCalledTimes(1);
      const unbound=await service.unbind('lab-1','machine-1','runtime-1',bound.result.connectionId);
      expect(unbound).toEqual({ok:true,result:{status:DRSUAPI_WERROR.OK}});
      expect(call).toHaveBeenCalledTimes(2);
      expect(close).toHaveBeenCalledTimes(1);
    });
  }

  it('prevents a different Runtime from reusing the DRSUAPI association',async()=>{
    const association={
      call:vi.fn(async()=>({ok:true as const,result:encodeDsBindResponse({bindInfo,bindHandle:handle,status:0})})),
      close:vi.fn()
    } as unknown as RpcClientAssociation;
    const service=new DrsuapiClientService({
      connectKerberosProtected:async()=>({ok:true as const,result:association})
    } as unknown as RpcEngine,ticketCache());
    const bound=await service.bind('lab-1','machine-1','runtime-1',{
      serverAddress:'192.0.2.10',servicePrincipalName:'LDAP/dc01.corp.test'
    });
    if(!bound.ok) throw new Error('Bind failed.');
    const unbound=await service.unbind('lab-1','machine-1','runtime-2',bound.result.connectionId);
    expect(unbound.ok).toBe(false);
    expect(association.close).not.toHaveBeenCalled();
    service.dispose('lab-1','machine-1','runtime-1');
    expect(association.close).toHaveBeenCalledTimes(1);
  });

  it('closes the association when DsBind returns a non-success WERROR',async()=>{
    const association={call:async()=>({ok:true as const,result:encodeDsBindResponse({
      bindInfo:null,bindHandle:{type:0,uuid:'00000000-0000-0000-0000-000000000000'},
      status:DRSUAPI_WERROR.ACCESS_DENIED
    })}),close:vi.fn()} as unknown as RpcClientAssociation;
    const service=new DrsuapiClientService({
      connectKerberosProtected:async()=>({ok:true as const,result:association})
    } as unknown as RpcEngine,ticketCache());
    const result=await service.bind('lab-1','machine-1','runtime-1',{
      serverAddress:'192.0.2.10',servicePrincipalName:'LDAP/dc01.corp.test'
    });
    expect(result.ok).toBe(false);
    expect(association.close).toHaveBeenCalledTimes(1);
    expect(service.activeSessionCount).toBe(0);
  });
});
