import { describe, expect, it } from 'vitest';
import type { LabRepository } from '../../storage/LabRepository';
import type { DirectoryObjectRecord, LabRecord } from '../../types';
import type { KerberosApEngine } from './KerberosApEngine';
import type { RpcCallContext } from './RpcEngine';
import {
  decodeDsBindResponse,
  decodeDsUnbindResponse,
  DRSUAPI_NTDSAPI_CLIENT_GUID,
  DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS,
  DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,
  DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION,
  DRSUAPI_OPNUM,
  DRSUAPI_WERROR,
  encodeDsBindRequest,
  encodeDsUnbindRequest
} from './DrsuapiWire';
import { createDrsuapiEndpoint } from './DrsuapiEngine';
import { DirectoryAccessMask } from '../directory/access-check';
import {
  decodeDsGetNCChangesRequest10,
  decodeDsGetNCChangesResponse6,
  decodeDsReplicaObjectIdentifier3,
  decodeDrsuapiDsName,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID,
  encodeDsGetNCChangesRequest10
} from './DrsuapiGetNCChangesWire';

const dcId='dc-1';
const siteGuid='11111111-2222-3333-4444-555555555555';
const configGuid='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const domainGuid='44444444-2222-3333-4444-555555555555';
const domainSid='S-1-5-21-1-2-3';
const groupGuid='00000002-2222-3333-4444-555555555555';
const operationsGuid='01000000-2222-3333-4444-555555555555';
const aliceGuid='00000003-2222-3333-4444-555555555555';
const charlieGuid='01000000-3333-4444-5555-666666666666';
const bobGuid='bbbbbbbb-2222-3333-4444-555555555555';
const sourceInvocationId='55555555-2222-3333-4444-555555555555';
const destinationDsaGuid='66666666-2222-3333-4444-555555555555';
const identity={clientName:'alice',clientSid:'S-1-5-21-1-2-3-1101',realm:'corp.test',groupSids:['S-1-5-21-1-2-3-513'],extraSids:[]};
const rpcContext=(associationId:string,authenticated=true):RpcCallContext=>({
  labId:'lab-1',associationId,correlationId:'drsuapi-test',path:{} as RpcCallContext['path'],
  ...(authenticated?{authenticatedIdentity:identity}:{})
});

function clientBindRequest() {
  return encodeDsBindRequest({
    bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,
    bindInfo:{
      length:28,
      supportedExtensions:DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS,
      siteGuid:'00000000-0000-0000-0000-000000000000',
      pid:0,
      replEpoch:0
    }
  });
}

function testLab(): LabRecord {
  const object=(id:string,objectGuid:string,rdnValue:string,attributes:Record<string,Array<{type:'integer'|'string';value:number|string}>>={})=>({
    id,objectGuid,partitionId:'config',objectClasses:['top'],rdnAttribute:'CN',rdnValue,
    namingContextRoot:false,distinguishedName:'CN='+rdnValue+',CN=Configuration,DC=corp,DC=test',
    attributes,lifecycle:'live' as const,createdAt:1,modifiedAt:1,usnCreated:1,usnChanged:1
  });
  const site=object('site-1',siteGuid,'Default-First-Site-Name');
  const server=object('server-1','22222222-2222-3333-4444-555555555555','DC01');
  const settings=object('ntds-1','33333333-2222-3333-4444-555555555555','NTDS Settings',{
    'ms-DS-ReplicationEpoch':[{type:'integer',value:7}]
  });
  const root=object('config-root',configGuid,'Configuration');
  const destinationServer=object('server-2','77777777-2222-3333-4444-555555555555','DC02');
  const destinationSettings=object('ntds-2',destinationDsaGuid,'NTDS Settings');
  const domainRoot={
    ...object('domain-root',domainGuid,'corp',{
      description:[{type:'string',value:'Test domain'}]
    }),
    partitionId:'domain-partition',
    objectSid:domainSid,
    namingContextRoot:true,
    distinguishedName:'DC=corp,DC=test',
    usnChanged:2,
    securityDescriptorId:'domain-root-sd'
  };
  const alice={
    ...object('user-1',aliceGuid,'alice',{
      description:[{type:'string',value:'Alice record'}]
    }),
    partitionId:'domain-partition',
    objectClasses:['top','user'],
    objectSid:domainSid+'-1101',
    parentId:'domain-root',
    distinguishedName:'CN=alice,DC=corp,DC=test',
    usnChanged:3
  };
  const group={
    ...object('group-1',groupGuid,'Engineering',{
      description:[{type:'string',value:'Engineering group'}]
    }),
    partitionId:'domain-partition',
    objectClasses:['top','group'],
    objectSid:domainSid+'-1200',
    parentId:'domain-root',
    distinguishedName:'CN=Engineering,DC=corp,DC=test'
  };
  const operations={
    ...object('group-2',operationsGuid,'Operations',{
      description:[{type:'string',value:'Operations group'}]
    }),
    partitionId:'domain-partition',
    objectClasses:['top','group'],
    objectSid:domainSid+'-1201',
    parentId:'domain-root',
    distinguishedName:'CN=Operations,DC=corp,DC=test'
  };
  const charlie={
    ...object('user-3',charlieGuid,'charlie',{
      description:[{type:'string',value:'Charlie record'}]
    }),
    partitionId:'domain-partition',
    objectClasses:['top','user'],
    objectSid:domainSid+'-1103',
    parentId:'domain-root',
    distinguishedName:'CN=charlie,DC=corp,DC=test'
  };
  const bob={
    ...object('user-2',bobGuid,'bob'),
    partitionId:'domain-partition',
    objectClasses:['top','user'],
    objectSid:domainSid+'-1102',
    parentId:'domain-root',
    distinguishedName:'CN=bob,DC=corp,DC=test'
  };
  const domainRootDescriptor={
    id:'domain-root-sd',revision:1,ownerSid:'S-1-5-21-1-2-3-512',
    controlFlags:['DACL_PRESENT'],dacl:[],sacl:[]
  };
  const lab = {
    format:'ad-lab',schemaVersion:4,
    metadata:{id:'lab-1',name:'Test',createdAt:1,updatedAt:1,blueprintRevision:1,runtimeRevision:1,layoutRevision:1,tags:[]},
    blueprint:{labId:'lab-1',machines:{'machine-1':{id:'machine-1',labId:'lab-1',displayName:'DC01',kind:'windows-server',osProfileId:'ws2019',osProfileVersion:'1',hardware:{vcpu:2,memoryMB:2048},tags:[]}}},
    runtimeState:{
      machines:{
        'machine-1':{powerState:'running',bootState:'ready',domainMembership:{computerName:'DC01'}},
        'machine-2':{powerState:'running',bootState:'ready',domainMembership:{computerName:'DC02'}}
      },
      domainControllers:{
        [dcId]:{id:dcId,machineId:'machine-1',domainId:'domain-1',serverObjectId:'server-1',ntdsSettingsObjectId:'ntds-1',siteId:'site-1',dsrmSecretRef:{id:'dsrm',purpose:'dsrm-password',format:'pbkdf2-sha256'},isGlobalCatalog:true,promotionState:'active',ntdsServiceState:'running'},
        'dc-2':{id:'dc-2',machineId:'machine-2',domainId:'domain-1',serverObjectId:'server-2',ntdsSettingsObjectId:'ntds-2',siteId:'site-1',dsrmSecretRef:{id:'dsrm-2',purpose:'dsrm-password',format:'pbkdf2-sha256'},isGlobalCatalog:true,promotionState:'active',ntdsServiceState:'running'}
      },
      domains:{'domain-1':{id:'domain-1',forestId:'forest-1',namingContextPartitionId:'domain-partition',rootObjectId:'domain-root',netbiosName:'CORP',dnsName:'corp.test',domainGuid:'44444444-2222-3333-4444-555555555555',domainSid:'S-1-5-21-1-2-3',ridAllocation:{nextRid:1001}}},
      forests:{'forest-1':{id:'forest-1',rootDomainId:'domain-1',schemaPartitionId:'schema',configurationPartitionId:'config'}},
      directoryPartitions:{
        config:{id:'config',forestId:'forest-1',kind:'configuration',namingContextDn:'CN=Configuration,DC=corp,DC=test',rootObjectId:'config-root'},
        'domain-partition':{id:'domain-partition',forestId:'forest-1',kind:'domain',namingContextDn:'DC=corp,DC=test',rootObjectId:'domain-root',domainId:'domain-1'}
      },
      directoryReplicas:{
        'replica-1':{id:'replica-1',partitionId:'config',domainControllerId:dcId,mode:'writable',objects:{'site-1':site,'server-1':server,'ntds-1':settings,'config-root':root,'server-2':destinationServer,'ntds-2':destinationSettings},securityDescriptors:{},linkedValues:{},deletedLinkedValues:{},invocationId:'55555555-2222-3333-4444-555555555555',highestCommittedUsn:7,upToDatenessVector:{},objectReplicationMetadata:{},attributeReplicationMetadata:{},revision:1},
        'domain-replica':{
          id:'domain-replica',partitionId:'domain-partition',domainControllerId:dcId,mode:'writable',
          objects:{'domain-root':domainRoot,'user-1':alice,'group-1':group,'user-2':bob,'user-3':charlie,'group-2':operations},
          securityDescriptors:{'domain-root-sd':domainRootDescriptor},
          linkedValues:{
            'member-link-active':{
              id:'member-link-active',partitionId:'domain-partition',sourceObjectId:'group-1',targetObjectId:'user-1',
              kind:'member',version:1,originatingChangeTime:4000,timeCreated:3500,timeDeleted:0,
              originatingInvocationId:sourceInvocationId,originatingUsn:6,localUsn:6
            },
            'member-link-active-charlie':{
              id:'member-link-active-charlie',partitionId:'domain-partition',sourceObjectId:'group-1',targetObjectId:'user-3',
              kind:'member',version:1,originatingChangeTime:6000,timeCreated:5500,timeDeleted:0,
              originatingInvocationId:sourceInvocationId,originatingUsn:6,localUsn:6
            },
            'member-link-active-operations':{
              id:'member-link-active-operations',partitionId:'domain-partition',sourceObjectId:'group-2',targetObjectId:'user-1',
              kind:'member',version:1,originatingChangeTime:7000,timeCreated:6500,timeDeleted:0,
              originatingInvocationId:sourceInvocationId,originatingUsn:7,localUsn:6
            }
          },
          deletedLinkedValues:{
            'member-link-deleted':{
              id:'member-link-deleted',partitionId:'domain-partition',sourceObjectId:'group-1',targetObjectId:'user-2',
              kind:'member',version:2,originatingChangeTime:5000,timeCreated:2500,timeDeleted:5000,
              originatingInvocationId:sourceInvocationId,originatingUsn:5,localUsn:5
            }
          },
          invocationId:sourceInvocationId,highestCommittedUsn:7,
          upToDatenessVector:{},
          objectReplicationMetadata:{
            'domain-root':{objectId:'domain-root',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'user-1':{objectId:'user-1',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'group-1':{objectId:'group-1',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'user-2':{objectId:'user-2',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'user-3':{objectId:'user-3',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'group-2':{objectId:'group-2',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1}
          },
          attributeReplicationMetadata:{
            'domain-root:description':{objectId:'domain-root',attributeName:'description',version:1,originatingChangeTime:2000,originatingInvocationId:sourceInvocationId,originatingUsn:2,localUsn:2},
            'domain-root:nTSecurityDescriptor':{objectId:'domain-root',attributeName:'nTSecurityDescriptor',version:1,originatingChangeTime:1000,originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1},
            'user-1:description':{objectId:'user-1',attributeName:'description',version:1,originatingChangeTime:3000,originatingInvocationId:sourceInvocationId,originatingUsn:3,localUsn:3},
            'group-1:description':{objectId:'group-1',attributeName:'description',version:1,originatingChangeTime:5000,originatingInvocationId:sourceInvocationId,originatingUsn:5,localUsn:5},
            'group-2:description':{objectId:'group-2',attributeName:'description',version:1,originatingChangeTime:5000,originatingInvocationId:sourceInvocationId,originatingUsn:5,localUsn:5},
            'user-3:description':{objectId:'user-3',attributeName:'description',version:1,originatingChangeTime:6000,originatingInvocationId:sourceInvocationId,originatingUsn:6,localUsn:6}
          },
          revision:1
        }
      }
    }
  } as unknown as LabRecord;
  const replica=lab.runtimeState.directoryReplicas['domain-replica'];
  for(const object of Object.values(replica.objects)) {
    const localUsn=object.usnCreated;
    const addMetadata=(attributeName:string)=>{
      const key=object.id+':'+attributeName.toLowerCase();
      if(Object.values(replica.attributeReplicationMetadata).some(metadata=>
        metadata.objectId===object.id && metadata.attributeName.toLowerCase()===attributeName.toLowerCase())) return;
      replica.attributeReplicationMetadata[key]={
        objectId:object.id,attributeName,version:1,originatingChangeTime:object.createdAt,
        originatingInvocationId:sourceInvocationId,originatingUsn:localUsn,localUsn
      };
    };
    addMetadata('objectClass');
    addMetadata('instanceType');
    if(object.objectSid) addMetadata('objectSid');
    if(object.securityDescriptorId) addMetadata('nTSecurityDescriptor');
  }
  return lab;
}

describe('DRSUAPI DsBind and DsUnbind service state',()=>{
  it('returns DC metadata, an association-scoped handle and negotiated extension version',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const apEngine={} as KerberosApEngine;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine,servicePrincipalName:'LDAP/dc01.corp.test',now:()=>1000
    });
    const operation=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const context=rpcContext('association-1');
    const request=encodeDsBindRequest({
      bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,
      bindInfo:{length:52,supportedExtensions:DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS,siteGuid:'00000000-0000-0000-0000-000000000000',pid:123,replEpoch:0,supportedExtensionsExt:0,configDnGuid:'00000000-0000-0000-0000-000000000000',supportedCapabilitiesExt:0}
    });
    const response=decodeDsBindResponse(await operation(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.OK);
    expect(response.bindInfo).toMatchObject({
      length:52,supportedExtensions:DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,siteGuid, pid:0,replEpoch:7,
      supportedExtensionsExt:0,configDnGuid:configGuid,supportedCapabilitiesExt:0
    });
    expect(response.bindHandle.type).toBe(0);
    expect(response.bindHandle.uuid).not.toBe('00000000-0000-0000-0000-000000000000');
  });


  it('rejects a NULL client DSA GUID before creating a DRS bind handle',async()=>{
    const repository={getLab:async()=>testLab()} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    for(const bindGuid of [null,'00000000-0000-0000-0000-000000000000']) {
      const response=decodeDsBindResponse(await bind(encodeDsBindRequest({bindGuid,bindInfo:null}),rpcContext('null-client-dsa')));
      expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER);
      expect(response.bindHandle.uuid).toBe('00000000-0000-0000-0000-000000000000');
    }
  });

  it('rejects handle reuse across associations and invalidates it after DsUnbind',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const unbind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_UNBIND)!;
    const first=rpcContext('association-1');
    const second=rpcContext('association-2');
    const result=decodeDsBindResponse(await bind(encodeDsBindRequest({bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,bindInfo:null}),first));
    expect(result.status).toBe(0);
    const request=encodeDsUnbindRequest(result.bindHandle);
    expect(decodeDsUnbindResponse(await unbind(request,second)).status).toBe(DRSUAPI_WERROR.INVALID_HANDLE);
    const closed=decodeDsUnbindResponse(await unbind(request,first));
    expect(closed.status).toBe(DRSUAPI_WERROR.OK);
    expect(closed.bindHandle.uuid).toBe('00000000-0000-0000-0000-000000000000');
    expect(decodeDsUnbindResponse(await unbind(request,first)).status).toBe(DRSUAPI_WERROR.INVALID_HANDLE);
  });

  it('removes outstanding DRS handles when the RPC association closes',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const unbind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_UNBIND)!;
    const context=rpcContext('association-close');
    const result=decodeDsBindResponse(await bind(encodeDsBindRequest({bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,bindInfo:null}),context));
    endpoint.onClose?.(context.associationId);
    expect(decodeDsUnbindResponse(await unbind(encodeDsUnbindRequest(result.bindHandle),context)).status)
      .toBe(DRSUAPI_WERROR.INVALID_HANDLE);
  });

  it('checks DS-Replication-Get-Changes on the requested naming-context root before replication',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-denied');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
    expect(response.drsError).toBe(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
    expect(response.sourceDsaGuid).toBe('33333333-2222-3333-4444-555555555555');
  });

  it('requires both replication extended rights but does not claim object replication is implemented',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    },{
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-allowed');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(response.objectCount).toBe(0);
  });


  it('does not allow Get-Changes alone to reveal the all-attributes set',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-get-changes-only');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
    expect(response.drsError).toBe(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
  });


  it('allows Get-Changes-only for an explicitly selected non-secret schema attribute set',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-selected-attributes');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request={
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:1n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0,
      partialAttributeSet:['2.5.4.13','2.5.4.31']
    };
    const response=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,request),context
    ));
    expect(response.status).toBe(DRSUAPI_WERROR.OK);
    expect(response.ncLinkedAttributesCount).toBe(0);
    expect(response.objectCount).toBe(1);
    expect(response.moreData).toBe(true);
    expect(response.usnvecTo).toEqual({usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:2n});
    expect(response.namingContext).toEqual({guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'});
    expect(response.objects[0]).toMatchObject({
      identifier:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      flags:1,
      isNamingContextPrefix:true
    });
    expect(response.objects[0].attributes).toHaveLength(1);
    expect(response.objects[0].attributes[0].oid).toBe('2.5.4.13');
    expect([...response.objects[0].attributes[0].values[0]]).toEqual(
      [...'Test domain'].flatMap(character=>[character.charCodeAt(0),0]).concat([0,0])
    );
    expect(response.objects[0].attributes[0].metadata).toMatchObject({
      version:1,originatingInvocationId:sourceInvocationId,originatingUsn:2n
    });

    const nextRequest={...request,highWatermark:response.usnvecTo};
    const nextResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,nextRequest),context
    ));
    expect(nextResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(nextResponse.ncLinkedAttributesCount).toBe(0);
    expect(nextResponse.objectCount).toBe(1);
    expect(nextResponse.moreData).toBe(true);
    expect(nextResponse.usnvecTo).toEqual({usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:3n});
    expect(nextResponse.objects[0]).toMatchObject({
      identifier:{guid:aliceGuid,sid:domainSid+'-1101',dn:'CN=alice,DC=corp,DC=test'},
      flags:1,
      parentGuid:domainGuid,
      isNamingContextPrefix:false
    });
    expect(nextResponse.objects[0].attributes[0].metadata.originatingUsn).toBe(3n);

    const limitedRequest={...request,highWatermark:nextResponse.usnvecTo,maxObjectCount:1};
    const limitedResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,limitedRequest),context
    ));
    expect(limitedResponse.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);

    const linkedRequest={...request,highWatermark:nextResponse.usnvecTo};
    const linkedResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,linkedRequest),context
    ));
    expect(linkedResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(linkedResponse.ncLinkedAttributesCount).toBe(0);
    expect(linkedResponse.objectCount).toBe(2);
    expect(linkedResponse.objects[0]).toMatchObject({
      identifier:{
        guid:groupGuid,
        sid:domainSid+'-1200',
        dn:'CN=Engineering,DC=corp,DC=test'
      },
      attributes:[{
        oid:'2.5.4.13',
        metadata:{
          version:1,
          originatingInvocationId:sourceInvocationId,
          originatingUsn:5n
        }
      }]
    });
    expect(linkedResponse.objects[1]).toMatchObject({
      identifier:{
        guid:operationsGuid,
        sid:domainSid+'-1201',
        dn:'CN=Operations,DC=corp,DC=test'
      },
      attributes:[{
        oid:'2.5.4.13',
        metadata:{
          version:1,
          originatingInvocationId:sourceInvocationId,
          originatingUsn:5n
        }
      }]
    });
    expect(linkedResponse.linkedAttributeCount).toBe(1);
    expect(linkedResponse.linkedAttributes).toHaveLength(1);
    expect(linkedResponse.moreData).toBe(true);
    expect(linkedResponse.usnvecTo).toEqual({usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:5n});
    expect(linkedResponse.linkedAttributes[0]).toMatchObject({
      identifier:{
        guid:groupGuid,
        sid:domainSid+'-1200',
        dn:'CN=Engineering,DC=corp,DC=test'
      },
      oid:'2.5.4.31',
      flags:0,
      originatingAddTime:11644473602n,
      metadata:{
        version:2,
        timeChanged:11644473605n,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:5n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(linkedResponse.linkedAttributes[0].value)).toEqual({
      guid:bobGuid,
      sid:domainSid+'-1102',
      dn:'CN=bob,DC=corp,DC=test'
    });

    const sameUsnRequest={...request,highWatermark:linkedResponse.usnvecTo};
    const sameUsnResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,sameUsnRequest),context
    ));
    expect(sameUsnResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(sameUsnResponse.ncLinkedAttributesCount).toBe(0);
    expect(sameUsnResponse.objectCount).toBe(1);
    expect(sameUsnResponse.objects[0]).toMatchObject({
      identifier:{
        guid:charlieGuid,
        sid:domainSid+'-1103',
        dn:'CN=charlie,DC=corp,DC=test'
      },
      attributes:[{
        oid:'2.5.4.13',
        metadata:{
          version:1,
          originatingInvocationId:sourceInvocationId,
          originatingUsn:6n
        }
      }]
    });
    expect(sameUsnResponse.linkedAttributeCount).toBe(3);
    expect(sameUsnResponse.linkedAttributes).toHaveLength(3);
    expect(sameUsnResponse.moreData).toBe(false);
    expect(sameUsnResponse.usnvecTo).toEqual({usnHighObjUpdate:7n,usnReserved:0n,usnHighPropUpdate:7n});
    // NDR GUID byte order differs from textual GUID order for these values.
    // CompareLinks therefore places Operations first, then orders the two
    // active Engineering links by target GUID in NDR byte order.
    expect(sameUsnResponse.linkedAttributes[0]).toMatchObject({
      identifier:{
        guid:operationsGuid,
        sid:domainSid+'-1201',
        dn:'CN=Operations,DC=corp,DC=test'
      },
      oid:'2.5.4.31',
      flags:1,
      originatingAddTime:11644473606n,
      metadata:{
        version:1,
        timeChanged:11644473607n,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:7n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(sameUsnResponse.linkedAttributes[0].value)).toEqual({
      guid:aliceGuid,
      sid:domainSid+'-1101',
      dn:'CN=alice,DC=corp,DC=test'
    });
    expect(sameUsnResponse.linkedAttributes[1]).toMatchObject({
      identifier:{
        guid:groupGuid,
        sid:domainSid+'-1200',
        dn:'CN=Engineering,DC=corp,DC=test'
      },
      oid:'2.5.4.31',
      flags:1,
      originatingAddTime:11644473605n,
      metadata:{
        version:1,
        timeChanged:11644473606n,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:6n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(sameUsnResponse.linkedAttributes[1].value)).toEqual({
      guid:charlieGuid,
      sid:domainSid+'-1103',
      dn:'CN=charlie,DC=corp,DC=test'
    });
    expect(sameUsnResponse.linkedAttributes[2]).toMatchObject({
      identifier:{
        guid:groupGuid,
        sid:domainSid+'-1200',
        dn:'CN=Engineering,DC=corp,DC=test'
      },
      oid:'2.5.4.31',
      flags:1,
      originatingAddTime:11644473603n,
      metadata:{
        version:1,
        timeChanged:11644473604n,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:6n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(sameUsnResponse.linkedAttributes[2].value)).toEqual({
      guid:aliceGuid,
      sid:domainSid+'-1101',
      dn:'CN=alice,DC=corp,DC=test'
    });

    // Re-adding a deleted membership reuses its logical link identity,
    // preserves originating-add-time, increments metadata version and
    // replaces the tombstone with an ACTIVE linked value.
    const removedLink=replica.deletedLinkedValues['member-link-deleted'];
    if(!removedLink) throw new Error('The membership tombstone is missing before re-add.');
    replica.linkedValues['member-link-deleted']={
      ...removedLink,
      version:3,
      originatingChangeTime:8000,
      timeCreated:removedLink.timeCreated,
      timeDeleted:0,
      originatingUsn:8,
      localUsn:8
    };
    delete replica.deletedLinkedValues['member-link-deleted'];
    replica.highestCommittedUsn=8;
    const readdRequest={...request,highWatermark:sameUsnResponse.usnvecTo};
    const readdResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,readdRequest),context
    ));
    expect(readdResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(readdResponse.objectCount).toBe(0);
    expect(readdResponse.ncLinkedAttributesCount).toBe(0);
    expect(readdResponse.linkedAttributeCount).toBe(1);
    expect(readdResponse.moreData).toBe(false);
    expect(readdResponse.usnvecTo).toEqual({usnHighObjUpdate:8n,usnReserved:0n,usnHighPropUpdate:8n});
    expect(readdResponse.linkedAttributes[0]).toMatchObject({
      identifier:{
        guid:groupGuid,
        sid:domainSid+'-1200',
        dn:'CN=Engineering,DC=corp,DC=test'
      },
      oid:'2.5.4.31',
      flags:1,
      originatingAddTime:11644473602n,
      metadata:{
        version:3,
        timeChanged:11644473608n,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:8n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(readdResponse.linkedAttributes[0].value)).toEqual({
      guid:bobGuid,
      sid:domainSid+'-1102',
      dn:'CN=bob,DC=corp,DC=test'
    });

    // A legacy tombstone without its original add time cannot be serialized
    // accurately: the deletion timestamp must not be substituted.
    const readdedLink=replica.linkedValues['member-link-deleted'];
    if(!readdedLink) throw new Error('The re-added membership link is missing.');
    delete replica.linkedValues['member-link-deleted'];
    replica.deletedLinkedValues['member-link-deleted']={
      ...readdedLink,
      version:4,
      originatingChangeTime:9000,
      timeCreated:undefined,
      timeDeleted:9000,
      originatingUsn:9,
      localUsn:9
    };
    replica.highestCommittedUsn=9;
    const missingAddTimeRequest={...request,highWatermark:readdResponse.usnvecTo};
    const missingAddTimeResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,missingAddTimeRequest),context
    ));
    expect(missingAddTimeResponse.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(missingAddTimeResponse.linkedAttributeCount).toBe(0);

    // A corrupt replica must not emit the same logical link as both active
    // and deleted in one replication cycle.
    replica.linkedValues['member-link-deleted']={
      ...readdedLink,
      version:4,
      originatingChangeTime:9000,
      originatingUsn:9,
      localUsn:9
    };
    const overlappingRequest={...request,highWatermark:readdResponse.usnvecTo};
    const overlappingResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,overlappingRequest),context
    ));
    expect(overlappingResponse.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(overlappingResponse.linkedAttributeCount).toBe(0);

    // Classic AD deletion moves the object into Deleted Objects, preserves
    // the last-known parent, mangles the RDN and removes non-retained values.
    delete replica.deletedLinkedValues['member-link-deleted'];
    delete replica.linkedValues['member-link-deleted'];
    replica.objects['user-2'].attributes.description=[{type:'string',value:'Bob profile'}];
    replica.attributeReplicationMetadata['user-2:description']={
      objectId:'user-2',attributeName:'description',version:1,originatingChangeTime:1000,
      originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
    };
    replica.objects['user-2'].attributes.systemFlags=[{type:'integer',value:0}];
    replica.objects['user-2'].attributes.isRecycled=[{type:'boolean',value:false}];
    replica.objects['user-2'].attributes['msDS-LastKnownRDN']=[{type:'string',value:'bob'}];
    replica.attributeReplicationMetadata['user-2:systemflags']={
      objectId:'user-2',attributeName:'systemFlags',version:1,originatingChangeTime:1000,
      originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
    };
    replica.attributeReplicationMetadata['user-2:isrecycled']={
      objectId:'user-2',attributeName:'isRecycled',version:1,originatingChangeTime:1000,
      originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
    };
    replica.attributeReplicationMetadata['user-2:msds-lastknownrdn']={
      objectId:'user-2',attributeName:'msDS-LastKnownRDN',version:1,originatingChangeTime:1000,
      originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
    };
    const originalBob=structuredClone(replica.objects['user-2']);
    const originalBobMetadata=structuredClone(replica.objectReplicationMetadata['user-2']);
    const originalBobAttributeMetadata=Object.fromEntries(Object.entries(replica.attributeReplicationMetadata)
      .filter(([,metadata])=>metadata.objectId==='user-2'));
    const originalBobParent=replica.objects['domain-root'];
    const deletedObjects={
      id:'deleted-objects',
      objectGuid:'eeeeeeee-2222-3333-4444-555555555555',
      partitionId:'domain-partition',
      objectClasses:['top','container'],
      rdnAttribute:'CN',
      rdnValue:'Deleted Objects',
      namingContextRoot:false,
      distinguishedName:'CN=Deleted Objects,DC=corp,DC=test',
      parentId:'domain-root',
      attributes:{
        name:[{type:'string',value:'Deleted Objects'}],
        cn:[{type:'string',value:'Deleted Objects'}],
        isDeleted:[{type:'boolean',value:true}],
        systemFlags:[{type:'integer',value:-1946157056}]
      },
      securityDescriptorId:'deleted-objects-sd',
      lifecycle:'live',
      isDeletedObjectsContainer:true,
      createdAt:1000,
      modifiedAt:1000,
      usnCreated:1,
      usnChanged:1
    };
    replica.objects['deleted-objects']=deletedObjects as unknown as DirectoryObjectRecord;
    replica.securityDescriptors['deleted-objects-sd']={
      id:'deleted-objects-sd',revision:1,ownerSid:domainSid+'-512',groupSid:domainSid+'-512',
      controlFlags:['DACL_PRESENT'],dacl:[],sacl:[]
    };
    replica.objectReplicationMetadata['deleted-objects']={
      objectId:'deleted-objects',version:1,originatingChangeTime:1000,
      originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
    };
    for(const attributeName of ['objectClass','instanceType','name','cn','isDeleted','systemFlags','nTSecurityDescriptor']) {
      replica.attributeReplicationMetadata['deleted-objects:'+attributeName.toLowerCase()]={
        objectId:'deleted-objects',attributeName,version:1,originatingChangeTime:1000,
        originatingInvocationId:sourceInvocationId,originatingUsn:1,localUsn:1
      };
    }
    replica.securityDescriptors['user-2-sd']={
      id:'user-2-sd',revision:1,ownerSid:domainSid+'-1102',groupSid:domainSid+'-513',
      controlFlags:['DACL_PRESENT'],dacl:[],sacl:[]
    };
    const bob=replica.objects['user-2'];
    bob.securityDescriptorId='user-2-sd';
    const mangledRdn='bob\nDEL:'+bob.objectGuid.toLowerCase();
    bob.rdnValue=mangledRdn;
    bob.distinguishedName='CN=bob\\0ADEL:'+bob.objectGuid.toLowerCase()+',CN=Deleted Objects,DC=corp,DC=test';
    bob.parentId='deleted-objects';
    bob.lastKnownParentId=originalBobParent.id;
    bob.lastKnownParentDn=originalBobParent.distinguishedName;
    bob.deletedAt=10000;
    bob.lifecycle='deleted';
    bob.modifiedAt=10000;
    bob.usnChanged=10;
    bob.attributes={
      name:[{type:'string',value:mangledRdn}],
      cn:[{type:'string',value:mangledRdn}],
      isDeleted:[{type:'boolean',value:true}],
      lastKnownParent:[{type:'dn',value:originalBobParent.distinguishedName}],
      isRecycled:[{type:'boolean',value:false}],
      'msDS-LastKnownRDN':[{type:'string',value:'bob'}],
      systemFlags:[{type:'integer',value:0}]
    };
    replica.objectReplicationMetadata['user-2']={
      ...originalBobMetadata,
      version:2,
      originatingChangeTime:10000,
      originatingUsn:10,
      localUsn:10
    };
    for(const attributeName of ['name','cn','isDeleted','lastKnownParent','description','isrecycled','msds-lastknownrdn','systemFlags','nTSecurityDescriptor']) {
      replica.attributeReplicationMetadata['user-2:'+attributeName.toLowerCase()]={
        objectId:'user-2',attributeName,version:attributeName==='description'?2:1,
        originatingChangeTime:attributeName==='nTSecurityDescriptor'?1000:10000,
        originatingInvocationId:sourceInvocationId,
        originatingUsn:attributeName==='nTSecurityDescriptor'?1:10,
        localUsn:attributeName==='nTSecurityDescriptor'?1:10
      };
    }
    replica.highestCommittedUsn=10;
    const tombstonePas=[
      '2.5.4.0',
      '1.2.840.113556.1.2.1',
      '1.2.840.113556.1.4.1',
      '2.5.4.3',
      '2.5.4.13',
      '1.2.840.113556.1.4.146',
      '1.2.840.113556.1.2.281',
      '1.2.840.113556.1.2.48',
      '1.2.840.113556.1.4.781',
      '1.2.840.113556.1.4.375',
      '1.2.840.113556.1.4.2058',
      '1.2.840.113556.1.4.2067'
    ];
    const deletionRequest={
      ...request,
      highWatermark:readdResponse.usnvecTo,
      partialAttributeSet:tombstonePas
    };
    const deletionResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,deletionRequest),context
    ));
    expect(deletionResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(deletionResponse.objectCount).toBe(1);
    expect(deletionResponse.moreData).toBe(false);
    expect(deletionResponse.usnvecTo).toEqual({
      usnHighObjUpdate:10n,usnReserved:0n,usnHighPropUpdate:10n
    });
    expect(deletionResponse.objects[0]).toMatchObject({
      identifier:{
        guid:bob.objectGuid,
        sid:domainSid+'-1102',
        dn:'CN=bob\\0ADEL:'+bob.objectGuid.toLowerCase()+',CN=Deleted Objects,DC=corp,DC=test'
      },
      parentGuid:deletedObjects.objectGuid,
      flags:1,
      isNamingContextPrefix:false
    });
    const tombstoneAttributes=deletionResponse.objects[0].attributes;
    const isDeleted=tombstoneAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.2.48');
    expect([...isDeleted!.values[0]]).toEqual([1,0,0,0]);
    const lastKnownParent=tombstoneAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.4.781');
    expect(decodeDrsuapiDsName(lastKnownParent!.values[0])).toEqual({
      guid:originalBobParent.objectGuid,
      sid:domainSid,
      dn:originalBobParent.distinguishedName
    });
    const systemFlags=tombstoneAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.4.375');
    expect([...systemFlags!.values[0]]).toEqual([0,0,0,0]);
    const isRecycled=tombstoneAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.4.2058');
    expect([...isRecycled!.values[0]]).toEqual([0,0,0,0]);
    const lastKnownRdn=tombstoneAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.4.2067');
    expect([...lastKnownRdn!.values[0]]).toEqual([0x62,0,0x6f,0,0x62,0,0,0]);
    const removedDescription=tombstoneAttributes.find(attribute=>attribute.oid==='2.5.4.13');
    expect(removedDescription?.values).toHaveLength(0);

    const repeatedDeletionResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,{
        ...deletionRequest,
        highWatermark:deletionResponse.usnvecTo
      }),context
    ));
    expect(repeatedDeletionResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(repeatedDeletionResponse.objectCount).toBe(0);
    expect(repeatedDeletionResponse.moreData).toBe(false);
    expect(repeatedDeletionResponse.usnvecTo).toEqual(deletionResponse.usnvecTo);

    // Restore the fixture before the independent new-object replication case.
    replica.objects['user-2']=originalBob;
    replica.objectReplicationMetadata['user-2']=originalBobMetadata;
    for(const [key,metadata] of Object.entries(replica.attributeReplicationMetadata)) {
      if(metadata.objectId==='user-2') delete replica.attributeReplicationMetadata[key];
    }
    Object.assign(replica.attributeReplicationMetadata,originalBobAttributeMetadata);
    delete replica.securityDescriptors['user-2-sd'];
    delete replica.objects['deleted-objects'];
    delete replica.objectReplicationMetadata['deleted-objects'];
    for(const [key,metadata] of Object.entries(replica.attributeReplicationMetadata)) {
      if(metadata.objectId==='deleted-objects') delete replica.attributeReplicationMetadata[key];
    }
    delete replica.securityDescriptors['deleted-objects-sd'];
    replica.highestCommittedUsn=10;

    // New objects require a complete creation record, not just an attribute delta.
    replica.objects['user-2']={...replica.objects['user-2'],lifecycle:'live',usnChanged:1};
    replica.objects['user-4']={
      ...replica.objects['user-1'],
      id:'user-4',objectGuid:'dddddddd-2222-3333-4444-555555555555',
      objectSid:domainSid+'-1104',partitionId:'domain-partition',
      objectClasses:['top','person','organizationalPerson','user'],
      rdnAttribute:'cn',rdnValue:'dave',namingContextRoot:false,
      distinguishedName:'CN=dave,DC=corp,DC=test',parentId:'domain-root',
      securityDescriptorId:'user-4-sd',
      attributes:{
        name:[{type:'string',value:'dave'}],
        cn:[{type:'string',value:'dave'}],
        sAMAccountName:[{type:'string',value:'dave'}],
        description:[{type:'string',value:'Dave record'}]
      },
      createdAt:11000,modifiedAt:11000,usnCreated:11,usnChanged:11
    };
    replica.securityDescriptors['user-4-sd']={
      id:'user-4-sd',revision:1,ownerSid:domainSid+'-1104',groupSid:domainSid+'-513',
      controlFlags:['DACL_PRESENT'],dacl:[],sacl:[]
    };
    replica.objectReplicationMetadata['user-4']={
      objectId:'user-4',version:1,originatingChangeTime:11000,
      originatingInvocationId:sourceInvocationId,originatingUsn:11,localUsn:11
    };
    for(const attributeName of ['objectClass','instanceType','objectSid','nTSecurityDescriptor','name','cn','sAMAccountName','description']) {
      replica.attributeReplicationMetadata['user-4:'+attributeName.toLowerCase()]={
        objectId:'user-4',attributeName,version:1,originatingChangeTime:11000,
        originatingInvocationId:sourceInvocationId,originatingUsn:11,localUsn:11
      };
    }
    replica.highestCommittedUsn=11;
    const creationPas=[
      '2.5.4.0','1.2.840.113556.1.2.1','1.2.840.113556.1.4.1','2.5.4.3',
      '1.2.840.113556.1.4.221','2.5.4.13','1.2.840.113556.1.4.146','1.2.840.113556.1.2.281'
    ];
    const creationRequest={...request,highWatermark:readdResponse.usnvecTo,partialAttributeSet:creationPas};
    const creationResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,creationRequest),context
    ));
    expect(creationResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(creationResponse.objectCount).toBe(1);
    expect(creationResponse.moreData).toBe(false);
    expect(creationResponse.usnvecTo).toEqual({usnHighObjUpdate:11n,usnReserved:0n,usnHighPropUpdate:11n});
    expect(creationResponse.objects[0]).toMatchObject({
      identifier:{guid:'dddddddd-2222-3333-4444-555555555555',sid:domainSid+'-1104',dn:'CN=dave,DC=corp,DC=test'},
      parentGuid:domainGuid,flags:1,isNamingContextPrefix:false
    });
    const createdAttributes=creationResponse.objects[0].attributes;
    const classAttribute=createdAttributes.find(attribute=>attribute.oid==='2.5.4.0');
    expect(classAttribute?.oidValues).toEqual(['2.5.6.0','2.5.6.6','2.5.6.7','1.2.840.113556.1.5.9']);
    expect(classAttribute?.metadata).toMatchObject({version:1,originatingInvocationId:sourceInvocationId,originatingUsn:11n});
    const instanceType=createdAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.2.1');
    expect([...instanceType!.values[0]]).toEqual([4,0,0,0]);
    const objectSid=createdAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.4.146');
    expect(objectSid?.values[0].length).toBe(28);
    const securityDescriptor=createdAttributes.find(attribute=>attribute.oid==='1.2.840.113556.1.2.281');
    expect(securityDescriptor?.values[0][0]).toBe(1);

    const incompleteRequest={...creationRequest,partialAttributeSet:creationPas.filter(oid=>oid!=='2.5.4.0')};
    const incompleteResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,incompleteRequest),context
    ));
    expect(incompleteResponse.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(incompleteResponse.objectCount).toBe(0);
    expect(incompleteResponse.usnvecTo).toEqual(creationRequest.highWatermark);

    delete replica.attributeReplicationMetadata['user-4:objectclass'];
    const missingMetadataResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,creationRequest),context
    ));
    expect(missingMetadataResponse.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(missingMetadataResponse.objectCount).toBe(0);
    expect(missingMetadataResponse.usnvecTo).toEqual(creationRequest.highWatermark);
  });


  it('replicates nTSecurityDescriptor as a self-relative Windows security descriptor',async()=>{  });


  it('replicates nTSecurityDescriptor as a self-relative Windows security descriptor',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-security-descriptor');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request={
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0,
      partialAttributeSet:['1.2.840.113556.1.2.281']
    };
    const response=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,request),context
    ));
    expect(response.status).toBe(DRSUAPI_WERROR.OK);
    expect(response.objectCount).toBe(1);
    expect(response.objects[0].identifier).toMatchObject({guid:domainGuid,dn:'DC=corp,DC=test'});
    const attribute=response.objects[0].attributes[0];
    expect(attribute.oid).toBe('1.2.840.113556.1.2.281');
    expect(attribute.metadata).toMatchObject({version:1,originatingInvocationId:sourceInvocationId,originatingUsn:1n});
    const value=attribute.values[0];
    const view=new DataView(value.buffer,value.byteOffset,value.byteLength);
    expect(value[0]).toBe(1);
    expect(view.getUint16(2,true)&0x8004).toBe(0x8004);
    expect(view.getUint32(4,true)).toBeGreaterThan(0);
    expect(view.getUint32(16,true)).toBeGreaterThan(0);

    delete replica.attributeReplicationMetadata['domain-root:nTSecurityDescriptor'];
    const missingMetadata=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,request),context
    ));
    expect(missingMetadata.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    expect(missingMetadata.objectCount).toBe(0);
    expect(missingMetadata.usnvecTo).toEqual(request.highWatermark);
  });

  it('replicates existing-object moves and renames as object identity updates',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const people={
      ...replica.objects['group-1'],
      id:'ou-people',
      objectGuid:'88888888-2222-3333-4444-555555555555',
      objectClasses:['top','organizationalUnit'],
      rdnAttribute:'OU',
      rdnValue:'People',
      parentId:'domain-root',
      distinguishedName:'OU=People,DC=corp,DC=test',
      attributes:{
        name:[{type:'string' as const,value:'People'}],
        ou:[{type:'string' as const,value:'People'}]
      },
      usnCreated:7,
      usnChanged:7,
      createdAt:7000,
      modifiedAt:7000
    };
    delete people.objectSid;
    replica.objects[people.id]=people;
    replica.objectReplicationMetadata[people.id]={
      objectId:people.id,version:1,originatingChangeTime:7000,
      originatingInvocationId:sourceInvocationId,originatingUsn:7,localUsn:7
    };
    for(const attributeName of ['objectClass','instanceType','name','ou']) {
      replica.attributeReplicationMetadata[people.id+':'+attributeName.toLowerCase()]={
        objectId:people.id,attributeName,version:1,originatingChangeTime:7000,
        originatingInvocationId:sourceInvocationId,originatingUsn:7,localUsn:7
      };
    }

    const alice=replica.objects['user-1'];
    alice.parentId=people.id;
    alice.distinguishedName='CN=alice,OU=People,DC=corp,DC=test';
    alice.attributes.name=[{type:'string',value:'alice'}];
    alice.modifiedAt=8000;
    alice.usnChanged=8;
    replica.objectReplicationMetadata[alice.id]={
      ...replica.objectReplicationMetadata[alice.id],
      version:2,originatingChangeTime:8000,originatingUsn:8,localUsn:8
    };
    replica.attributeReplicationMetadata[alice.id+':name']={
      objectId:alice.id,attributeName:'name',version:1,originatingChangeTime:8000,
      originatingInvocationId:sourceInvocationId,originatingUsn:8,localUsn:8
    };
    replica.highestCommittedUsn=8;

    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-structural-updates');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request={
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:7n,usnReserved:0n,usnHighPropUpdate:7n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0,
      partialAttributeSet:['1.2.840.113556.1.4.1']
    };
    const moveResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,request),context
    ));
    expect(moveResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(moveResponse.objectCount).toBe(1);
    expect(moveResponse.objects[0]).toMatchObject({
      identifier:{guid:alice.objectGuid,sid:alice.objectSid,dn:'CN=alice,OU=People,DC=corp,DC=test'},
      parentGuid:people.objectGuid
    });
    expect(moveResponse.objects[0].attributes.map(attribute=>attribute.oid))
      .toEqual(['1.2.840.113556.1.4.1']);
    expect(moveResponse.usnvecTo).toEqual({usnHighObjUpdate:8n,usnReserved:0n,usnHighPropUpdate:8n});
    expect(moveResponse.moreData).toBe(false);

    alice.rdnValue='alice-renamed';
    alice.distinguishedName='CN=alice-renamed,OU=People,DC=corp,DC=test';
    alice.attributes.name=[{type:'string',value:'alice-renamed'}];
    alice.attributes.cn=[{type:'string',value:'alice-renamed'}];
    alice.modifiedAt=9000;
    alice.usnChanged=9;
    replica.objectReplicationMetadata[alice.id]={
      ...replica.objectReplicationMetadata[alice.id],
      version:3,originatingChangeTime:9000,originatingUsn:9,localUsn:9
    };
    for(const attributeName of ['name','cn']) {
      replica.attributeReplicationMetadata[alice.id+':'+attributeName.toLowerCase()]={
        objectId:alice.id,attributeName,version:1,originatingChangeTime:9000,
        originatingInvocationId:sourceInvocationId,originatingUsn:9,localUsn:9
      };
    }
    replica.highestCommittedUsn=9;

    const incompleteRename=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,{
        ...request,highWatermark:moveResponse.usnvecTo,partialAttributeSet:['1.2.840.113556.1.4.1']
      }),context
    ));
    expect(incompleteRename.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);

    const renameResponse=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,{
        ...request,highWatermark:moveResponse.usnvecTo,
        partialAttributeSet:['1.2.840.113556.1.4.1','2.5.4.3']
      }),context
    ));
    expect(renameResponse.status).toBe(DRSUAPI_WERROR.OK);
    expect(renameResponse.objectCount).toBe(1);
    expect(renameResponse.objects[0]).toMatchObject({
      identifier:{guid:alice.objectGuid,sid:alice.objectSid,dn:'CN=alice-renamed,OU=People,DC=corp,DC=test'},
      parentGuid:people.objectGuid
    });
    expect(renameResponse.objects[0].attributes.map(attribute=>attribute.oid).sort())
      .toEqual(['1.2.840.113556.1.4.1','2.5.4.3'].sort());
    expect(renameResponse.usnvecTo).toEqual({usnHighObjUpdate:9n,usnReserved:0n,usnHighPropUpdate:9n});
    expect(renameResponse.moreData).toBe(false);

    const repeated=decodeDsGetNCChangesResponse6(await getChanges(
      encodeDsGetNCChangesRequest10(bound.bindHandle,{
        ...request,highWatermark:renameResponse.usnvecTo,
        partialAttributeSet:['1.2.840.113556.1.4.1','2.5.4.3']
      }),context
    ));
    expect(repeated.status).toBe(DRSUAPI_WERROR.OK);
    expect(repeated.objectCount).toBe(0);
    expect(repeated.moreData).toBe(false);
  });

  it('rejects a partial attribute set containing an OID outside the implemented schema subset',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-unknown-attribute');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0,
      partialAttributeSet:['1.2.840.113556.1.4.999999']
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
  });


  it('rejects GetNCChanges when the client did not negotiate a V6 reply',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const bound=decodeDsBindResponse(await bind(encodeDsBindRequest({
      bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,
      bindInfo:{
        length:28,
        supportedExtensions:DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION,
        siteGuid:'00000000-0000-0000-0000-000000000000',
        pid:0,
        replEpoch:0
      }
    }),rpcContext('replication-no-v6')));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:1n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0,
      partialAttributeSet:['2.5.4.13']
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,rpcContext('replication-no-v6')));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
  });

  it('rejects unsupported replication flags before evaluating replication rights',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-unsupported-flags');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:1,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
  });


  it('rejects a NULL destination DSA GUID',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-invalid-destination');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid:'00000000-0000-0000-0000-000000000000',
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER);
  });

  it('rejects a source invocation ID or high-watermark from a different replication epoch',async()=>{
    const lab=testLab();
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-invalid-source-epoch');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:'99999999-2222-3333-4444-555555555555',
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=corp,DC=test'},
      highWatermark:{usnHighObjUpdate:8n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER);
  });

  it('rejects a GetNCChanges request for a different naming context',async()=>{
    const lab=testLab();
    const replica=lab.runtimeState.directoryReplicas['domain-replica'];
    replica.securityDescriptors['domain-root-sd'].dacl.push({
      aceType:'allow',trusteeSid:identity.clientSid,accessMask:DirectoryAccessMask.ControlAccess,
      objectTypeGuid:DRSUAPI_GET_CHANGES_RIGHT_GUID,inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const getChanges=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_GET_NC_CHANGES)!;
    const context=rpcContext('replication-wrong-nc');
    const bound=decodeDsBindResponse(await bind(clientBindRequest(),context));
    const request=encodeDsGetNCChangesRequest10(bound.bindHandle,{
      destinationDsaGuid,
      sourceDsaInvocationId:sourceInvocationId,
      namingContext:{guid:domainGuid,sid:domainSid,dn:'DC=other,DC=test'},
      highWatermark:{usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
      replicaFlags:0,maxObjectCount:100,maxNdrSize:1024*1024,extendedOp:0,fsmoInfo:0n,moreFlags:0
    });
    const response=decodeDsGetNCChangesResponse6(await getChanges(request,context));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_DRA_BAD_NC);
  });

  it('rejects a bind that has no authenticated Kerberos identity',async()=>{
    const repository={getLab:async()=>testLab()} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const response=decodeDsBindResponse(await bind(encodeDsBindRequest({bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,bindInfo:null}),{
      ...rpcContext('anonymous-association',false)
    }));
    expect(response.status).toBe(DRSUAPI_WERROR.ACCESS_DENIED);
  });

  it('fails closed when the Domain Controller or NTDS service is unavailable',async()=>{
    const lab=testLab();
    lab.runtimeState.domainControllers[dcId].ntdsServiceState='stopped';
    const repository={getLab:async()=>lab} as unknown as LabRepository;
    const endpoint=createDrsuapiEndpoint({
      endpoint:{labId:'lab-1',machineId:'machine-1',address:'192.0.2.10',port:49163,available:()=>true},
      repository,apEngine:{} as KerberosApEngine,servicePrincipalName:'LDAP/dc01.corp.test'
    });
    const bind=endpoint.interfaces[0].operations.get(DRSUAPI_OPNUM.DS_BIND)!;
    const response=decodeDsBindResponse(await bind(encodeDsBindRequest({bindGuid:DRSUAPI_NTDSAPI_CLIENT_GUID,bindInfo:null}),{
      ...rpcContext('association-1')
    }));
    expect(response.status).toBe(DRSUAPI_WERROR.DS_UNAVAILABLE);
  });
});
