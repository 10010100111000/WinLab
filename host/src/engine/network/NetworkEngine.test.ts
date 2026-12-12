import 'fake-indexeddb/auto';
import { beforeEach, describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab, LabRepository } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { NetworkEngine } from './NetworkEngine';
import { RpcEngine, RpcEndpointRegistry, RPC_FAULT } from '../protocol/RpcEngine';
import { NdrReader, NdrWriter } from '../protocol/RpcWire';
import { IDBFactory } from 'fake-indexeddb';
import { MachineTrustVault, IndexedDbMachineTrustStorage } from '../../storage/MachineTrustVault';
import { createNetlogonRpcEndpoint, negotiateNetlogonRpc, establishNetlogonSecureChannel } from '../protocol/NetlogonRpcEngine';
import { prepareNetlogonAuthenticate3, NetlogonChallengeServer, NetlogonSessionMaterial,
  NETLOGON_NEG_SUPPORTS_AES, NETLOGON_NEG_SUPPORTS_SECURE_RPC, NETLOGON_NEG_SUPPORTS_PASSWORD_SET2 } from '../protocol/NetlogonNegotiation';
import { NetlogonSecurityContexts } from '../protocol/NetlogonSecurityContexts';
import { randomClientChallenge } from '../protocol/NetlogonCrypto';
import { NETLOGON_INTERFACE, NETLOGON_OPNUM, NTSTATUS, encodeReqChallenge, decodeReqChallengeResponse,
  encodeAuthenticate3, decodeAuthenticate3Response } from '../protocol/NetlogonWire';
import { NetworkEngineRequestSchema } from './schemas';

function makeMachine(id: string, displayName: string) {
  return {
    id,
    labId: 'lab-test',
    displayName,
    kind: 'windows-server' as const,
    osProfileId: 'windows-server-2025',
    osProfileVersion: 'winlab-1',
    hardware: { vcpu: 2, memoryMB: 4096 },
    tags: []
  };
}

function makeNetwork(address: string, interfaceId: string) {
  return {
    interfaces: {
      [interfaceId]: {
        interfaceId,
        interfaceIndex: 6,
        adminState: 'up' as const,
        addresses: [{ address, prefixLength: 24, origin: 'static' as const }],
        dhcp: { enabled: false, state: 'disabled' as const },
        dnsServers: [],
        searchSuffixes: []
      }
    },
    routes: [],
    arpCache: []
  };
}

function makeLab(): LabRecord {
  const now = 1_800_000_000_000;
  return {
    format: 'ad-lab',
    schemaVersion: 4,
    metadata: {
      id: 'lab-test',
      name: 'Network Engine Test',
      createdAt: now,
      updatedAt: now,
      blueprintRevision: 1,
      runtimeRevision: 1,
      layoutRevision: 1,
      tags: []
    },
    blueprint: {
      labId: 'lab-test',
      machines: {
        'server-01': makeMachine('server-01', 'SERVER01'),
        'server-02': makeMachine('server-02', 'SERVER02')
      },
      networkInterfaces: {
        'nic-server-01': {
          id: 'nic-server-01',
          labId: 'lab-test',
          machineId: 'server-01',
          name: 'Ethernet',
          macAddress: '02-AD-00-00-00-01',
          adapterType: 'ethernet',
          enabledByDefault: true
        },
        'nic-server-02': {
          id: 'nic-server-02',
          labId: 'lab-test',
          machineId: 'server-02',
          name: 'Ethernet',
          macAddress: '02-AD-00-00-00-02',
          adapterType: 'ethernet',
          enabledByDefault: true
        }
      },
      networkSegments: {
        'segment-lan-01': { id: 'segment-lan-01', labId: 'lab-test', name: 'LAN01', kind: 'ethernet', mtu: 1500 },
        'segment-lan-02': { id: 'segment-lan-02', labId: 'lab-test', name: 'LAN02', kind: 'isolated', mtu: 1500 }
      },
      subnets: {
        'subnet-lan-01': { id: 'subnet-lan-01', labId: 'lab-test', cidr: '192.168.10.0/24', addressFamily: 'ipv4' }
      },
      networkDevices: {},
      networkAttachments: {
        'attachment-server-01': {
          id: 'attachment-server-01',
          labId: 'lab-test',
          endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
          segmentId: 'segment-lan-01',
          enabled: true
        },
        'attachment-server-02': {
          id: 'attachment-server-02',
          labId: 'lab-test',
          endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-02' },
          segmentId: 'segment-lan-01',
          enabled: true
        }
      },
      networkLinks: {}
    },
    runtimeState: {
      machines: {
        'server-01': {
          machineId: 'server-01',
          revision: 0,
          powerState: 'running',
          bootState: 'ready',
          ownershipMode: 'legacy-isolated',
          providerSnapshotRevision: 0
        },
        'server-02': {
          machineId: 'server-02',
          revision: 0,
          powerState: 'running',
          bootState: 'ready',
          ownershipMode: 'legacy-isolated',
          providerSnapshotRevision: 0
        }
      },
      machineNetworks: {
        'server-01': makeNetwork('192.168.10.10', 'nic-server-01'),
        'server-02': makeNetwork('192.168.10.11', 'nic-server-02')
      },
      networkDevices: {},
      networkRevision: 0,
      networkEvents: [],
      services: {},
      serviceRevision: 0,
      serviceEvents: [],
      machineCapabilities: {},
      forests: {},
      domains: {},
      directoryPartitions: {},
      domainControllers: {},
      directoryReplicas: {},
      sysvolReplicas: {},
      directoryRevision: 0,
      directoryEvents: [],
      directoryEventSequence: 0,
      clock: { mode: 'realtime', simulatedNow: now, speed: 1, paused: false }
    },
    layout: { nodes: {}, viewport: { x: 0, y: 0, zoom: 1 } }
  };
}

class MemoryLabRepository {
  lab = makeLab();

  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = draft;
    return result.value;
  }
}

function request(machineId: string, operation: string, args: Record<string, unknown> = {}) {
  return {
    engine: 'network',
    operation,
    target: { machineId },
    arguments: args
  };
}

describe('Network Engine v1', () => {
  let repository: MemoryLabRepository;
  let engine: NetworkEngine;
  const now = 1_800_000_000_000;

  beforeEach(() => {
    repository = new MemoryLabRepository();
    engine = new NetworkEngine(repository as unknown as LabRepository, () => now);
  });

  it('resolves ARP and exchanges ICMP Echo between two Machines on one Segment', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 2 }), 'corr-ping-1');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      sourceMachineId: 'server-01',
      destinationMachineId: 'server-02',
      sourceAddress: '192.168.10.10',
      destinationAddress: '192.168.10.11',
      sent: 2,
      received: 2,
      lossPercent: 0
    });
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type)).toContain('network.arp.reply');
    expect(result.networkRevision).toBe(1);
  });

  it('reuses a valid ARP cache entry on subsequent pings', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-1');
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-2');

    const arpRequests = repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.arp.request');
    expect(arpRequests).toHaveLength(1);
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(1);
  });

  it('keeps Host UDP delivery outside the Runtime-facing Network Engine request schema', () => {
    const parsed = NetworkEngineRequestSchema.safeParse({
      engine: 'network', operation: 'udp.deliver', target: { machineId: 'server-01' },
      arguments: { sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53, payload: new Uint8Array([1]) }
    });
    expect(parsed.success).toBe(false);
  });

  it('delivers a bounded Host UDP datagram across a directly attached Segment', async () => {
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11',
      destinationPort: 53, payload: new Uint8Array([0x12, 0x34, 0x01, 0x00]), correlationId: 'corr-udp-1'
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      sourceMachineId: 'server-01', sourceInterfaceId: 'nic-server-01', sourceAddress: '192.168.10.10', sourcePort: 53000,
      destinationMachineId: 'server-02', destinationInterfaceId: 'nic-server-02', destinationAddress: '192.168.10.11',
      destinationPort: 53, segmentId: 'segment-lan-01', payloadLength: 4
    });
    const event = repository.lab.runtimeState.networkEvents.find(item => item.type === 'network.udp.datagram.delivered');
    expect(event?.payload).toMatchObject({ sourcePort: 53000, destinationPort: 53, payloadLength: 4 });
    expect(event?.payload).not.toHaveProperty('payload');
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(1);
    expect(result.networkRevision).toBe(1);
  });

  it('binds and calls an explicit Host RPC interface over both on-link TCP PDU paths', async () => {
    const registry = new RpcEndpointRegistry();
    const syntax = { uuid: '12345678-abcd-4000-8000-123456789abc', major: 1, minor: 0 };
    let calls = 0, active = true;
    const remove = registry.register({ labId: 'lab-test', machineId: 'server-02', address: '192.168.10.11', port: 49160,
      available: () => active, interfaces: [{ syntax, operations: new Map([[0, (stub: Uint8Array) => {
        calls++; const reader = new NdrReader(stub); const n = reader.u32(); reader.finish();
        const writer = new NdrWriter(); writer.u32(n + 1); return writer.finish();
      }]]) }] });
    const rpc = new RpcEngine(engine, registry);
    const connect = (uuid = syntax.uuid) => rpc.connect('lab-test', 'server-01', '192.168.10.11', 49160, { ...syntax, uuid }, 'corr-rpc-bind');
    expect(await connect('aaaaaaaa-abcd-4000-8000-123456789abc')).toMatchObject({ ok:false,error:{code:'RPC_BIND_REJECTED'} });
    const bound = await connect(); if (!bound.ok) throw new Error(JSON.stringify(bound));
    const w = new NdrWriter(); w.u32(42);
    expect(await bound.result.call(0, w.finish(), 'corr-rpc-call')).toMatchObject({ok:true,result:Uint8Array.of(43,0,0,0)});
    expect(await bound.result.call(9, new Uint8Array(), 'corr-rpc-fault')).toMatchObject({ok:false,error:{code:'RPC_FAULT',status:RPC_FAULT.OP_RANGE}});
    const events = repository.lab.runtimeState.networkEvents.filter(e=>e.type==='network.tcp.pdu.delivered');
    expect(events).toHaveLength(8);
    expect(events.filter(e=>e.correlationId==='corr-rpc-call').map(e=>e.payload)).toEqual([
      expect.objectContaining({sourceMachineId:'server-01',destinationMachineId:'server-02',destinationPort:49160}),
      expect.objectContaining({sourceMachineId:'server-02',destinationMachineId:'server-01',sourcePort:49160})
    ]);
    expect(events.every(e=>!Object.hasOwn(e.payload,'payload'))).toBe(true);
    active=false;
    expect(await bound.result.call(0,w.finish())).toMatchObject({ok:false,error:{code:'RPC_ENDPOINT_UNAVAILABLE'}});
    expect(await bound.result.call(0,w.finish())).toMatchObject({ok:false,error:{code:'RPC_ASSOCIATION_CLOSED'}});
    expect(calls).toBe(1); remove();
    expect(await connect()).toMatchObject({ok:false,error:{code:'RPC_ENDPOINT_UNAVAILABLE'}});
  });

  it('performs NRPC mutual verification through real Network Engine paths using an enabled test-only account', async () => {
    const scope = { labId:'lab-test', domainId:'domain-fixture', domainControllerId:'dc-fixture', machineId:'server-01' };
    const peer = { ...scope, runtimeId:'fixture-member-runtime', dcRuntimeId:'fixture-dc-runtime' };
    const vault = new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    const pair = await vault.createPair(scope);
    const registry = new RpcEndpointRegistry();
    let enabled = true, available = true;
    registry.register(createNetlogonRpcEndpoint({labId:scope.labId,machineId:'server-02',address:'192.168.10.11',port:49160,
      available:()=>available}, ['SERVER02','server02.corp.example.test'], vault,
      async ctx => ctx.labId===scope.labId && ctx.path.sourceMachineId===scope.machineId ? peer : null,
      async () => ({scope,runtimeId:peer.runtimeId,dcRuntimeId:peer.dcRuntimeId,computerObjectId:'fixture-object',
        computerName:'SERVER01',accountName:'SERVER01$',accountRid:1100,enabled,reference:pair.dc}), () => now));
    const rpc = new RpcEngine(engine, registry);
    const endpoint = { address:'192.168.10.11', port:49160, primaryName:'\\\\SERVER02' };
    const negotiate = () => negotiateNetlogonRpc(rpc,vault,scope,pair.member,endpoint,'SERVER01',1100,'nrpc-full',()=>now);
    expect(await negotiate()).toMatchObject({ok:true,result:{phase:'nrpc-mutual-authentication',mutualAuthentication:true,
      accountRid:1100,secureChannel:'not-established',joined:false}});
    const events=repository.lab.runtimeState.networkEvents.filter(e=>e.type==='network.tcp.pdu.delivered'&&e.correlationId==='nrpc-full');
    expect(events).toHaveLength(6);
    expect(events.map(e=>e.payload.sourceMachineId)).toEqual(['server-01','server-02','server-01','server-02','server-01','server-02']);
    expect(JSON.stringify(events)).not.toContain(pair.member.id);

    // A valid challenge/credential from one association cannot be transferred.
    const a=await rpc.connect(scope.labId,scope.machineId,endpoint.address,endpoint.port,NETLOGON_INTERFACE);
    const b=await rpc.connect(scope.labId,scope.machineId,endpoint.address,endpoint.port,NETLOGON_INTERFACE);
    if(!a.ok||!b.ok)throw new Error('RPC fixture bind failed.');
    const cc=randomClientChallenge();
    const challenge=await a.result.call(NETLOGON_OPNUM.REQ_CHALLENGE,encodeReqChallenge({
      primaryName:endpoint.primaryName,computerName:'SERVER01',clientChallenge:cc}));
    if(!challenge.ok)throw new Error('NRPC fixture challenge failed.');
    const sc=decodeReqChallengeResponse(challenge.result);
    expect(sc.status).toBe(0);
    const prepared=await prepareNetlogonAuthenticate3(vault,scope,pair.member,'SERVER01',1100,cc,sc.serverChallenge,()=>now);
    if(!prepared.ok)throw new Error('NRPC fixture preparation failed.');
    const stub=encodeAuthenticate3({...prepared.result.request,primaryName:endpoint.primaryName});
    const cross=await b.result.call(NETLOGON_OPNUM.AUTHENTICATE3,stub);
    if(!cross.ok)throw new Error('Expected an NRPC status, not RPC fault.');
    expect(decodeAuthenticate3Response(cross.result).status).toBe(NTSTATUS.STATUS_ACCESS_DENIED);
    const response=await a.result.call(NETLOGON_OPNUM.AUTHENTICATE3,stub);
    if(!response.ok)throw new Error('NRPC fixture authentication failed.');
    const verified=prepared.result.attempt.finish(decodeAuthenticate3Response(response.result));
    expect(verified.ok).toBe(true);
    if(verified.ok)verified.result.dispose();
    const replay=await a.result.call(NETLOGON_OPNUM.AUTHENTICATE3,stub);
    if(!replay.ok)throw new Error('Expected replay rejection status.');
    expect(decodeAuthenticate3Response(replay.result).status).toBe(NTSTATUS.STATUS_ACCESS_DENIED);
    a.result.close();b.result.close();

    enabled=false;
    expect(await negotiate()).toMatchObject({ok:false,error:{code:'NRPC_CHALLENGE_REJECTED',status:NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT}});
    available=false;
    expect(await negotiate()).toMatchObject({ok:false,error:{code:'RPC_ENDPOINT_UNAVAILABLE'}});
  });

  it('requires one-use Netlogon Privacy binds and verifies protected RPC on both network paths', async () => {
    const scope={labId:'lab-test',domainId:'fixture-domain',domainControllerId:'fixture-dc',machineId:'server-01'};
    const peer={...scope,runtimeId:'member-runtime',dcRuntimeId:'dc-runtime'};
    const vault=new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    const pair=await vault.createPair(scope);
    const challengeServer=new NetlogonChallengeServer(vault,async()=>({scope,runtimeId:peer.runtimeId,dcRuntimeId:peer.dcRuntimeId,
      computerObjectId:'fixture-object',computerName:'SERVER01',accountName:'SERVER01$',accountRid:1100,enabled:true,reference:pair.dc}),()=>now);
    const binding={labId:scope.labId,memberMachineId:scope.machineId,dcMachineId:'server-02',dcAddress:'192.168.10.11',
      port:49161,netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',
      dnsHostName:'server01.corp.example.test'};
    let time=now,valid=true,calls=0;
    const contexts=new NetlogonSecurityContexts(()=>time),registry=new RpcEndpointRegistry();
    const syntax={uuid:'12345678-abcd-4000-8000-123456789abc',major:1,minor:0};
    registry.register({labId:binding.labId,machineId:binding.dcMachineId,address:binding.dcAddress,port:binding.port,
      available:()=>true,security:{supportsHeaderSigning:true,protectedOpnums:[0],unprotectedOpnums:[],accept:(ctx,id,token)=>contexts.accept(ctx,id,token),
        validate:ctx=>contexts.validate(ctx),close:id=>contexts.close(id)},
      interfaces:[{syntax,operations:new Map([[0,(stub:Uint8Array)=>{
        calls++;const reader=new NdrReader(stub);const n=reader.u32();reader.finish();
        const writer=new NdrWriter();writer.u32(n+1);return writer.finish();
      }]])}]});
    const rpc=new RpcEngine(engine,registry);
    async function negotiate(){
      // Actual independent member/DC key derivation using enabled fixture
      // account, prior to the protected network association.
      const cc=randomClientChallenge(),sc=await challengeServer.netrServerReqChallenge(peer,'SERVER01',cc);
      if(!sc.ok)throw new Error('Fixture challenge failed.');
      const flags=NETLOGON_NEG_SUPPORTS_AES|NETLOGON_NEG_SUPPORTS_SECURE_RPC;
      const a=await prepareNetlogonAuthenticate3(vault,scope,pair.member,'SERVER01',1100,cc,sc.result,()=>now,globalThis.crypto,flags);
      if(!a.ok)throw new Error('Fixture member preparation failed.');
      const b=await challengeServer.netrServerAuthenticate3(peer,a.result.request);
      if(!b.ok)throw new Error('Fixture server verification failed.');
      const client=a.result.attempt.finish(b.result.response);
      if(!client.ok)throw new Error('Fixture client verification failed.');
      expect(contexts.stage(binding,b.result.material,()=>valid,flags,b.result.response.negotiateFlags)).toBe(true);
      return client.result;
    }
    const connect=(material:NetlogonSessionMaterial,computerName='SERVER01')=>
      rpc.connectProtected(binding.labId,scope.machineId,binding.dcAddress,binding.port,syntax,
        {netbiosDomainName:'CORP',netbiosComputerName:computerName,dnsDomainName:'corp.example.test',dnsHostName:computerName.toLowerCase()+'.corp.example.test'},material,0,'secure-bind');
    expect(await rpc.connect(binding.labId,scope.machineId,binding.dcAddress,binding.port,syntax)).toMatchObject({ok:false});
    const noGrant=new NetlogonSessionMaterial(new Uint8Array(16),new Uint8Array(8));
    expect(await connect(noGrant)).toMatchObject({ok:false});
    await expect(noGrant.withMaterial(()=>true)).rejects.toThrow();
    const material=await negotiate();
    const connected=await connect(material);
    if(!connected.ok)throw new Error(JSON.stringify(connected));
    await expect(material.withMaterial(()=>true)).rejects.toThrow();
    const w=new NdrWriter();w.u32(42);
    expect(await connected.result.call(0,w.finish(),'secure-request')).toMatchObject({ok:true,result:Uint8Array.of(43,0,0,0)});
    expect(await connected.result.call(0,w.finish(),'secure-request-2')).toMatchObject({ok:true,result:Uint8Array.of(43,0,0,0)});
    expect(await connected.result.call(1,w.finish())).toMatchObject({ok:false,error:{code:'RPC_INVALID_REQUEST'}});
    expect(calls).toBe(2);
    const events=repository.lab.runtimeState.networkEvents.filter(e=>e.type==='network.tcp.pdu.delivered'&&e.correlationId==='secure-request');
    expect(events).toHaveLength(2);
    expect(events.map(e=>e.payload.sourceMachineId)).toEqual(['server-01','server-02']);
    expect(events.every(e=>Number(e.payload.payloadLength)>64)).toBe(true);
    valid=false;
    expect(await connected.result.call(0,w.finish())).toMatchObject({ok:false});
    expect(await connected.result.call(0,w.finish())).toMatchObject({ok:false,error:{code:'RPC_ASSOCIATION_CLOSED'}});
    expect(calls).toBe(2);valid=true;

    const expired=await negotiate();time+=30_001;
    expect(await connect(expired)).toMatchObject({ok:false});
    const badName=await negotiate();
    expect(await connect(badName,'OTHER')).toMatchObject({ok:false});
    time+=30_001;

    const tamperMaterial=await negotiate();
    const modifiedNetwork={deliverTcpPdu:async(labId:string,request:unknown)=>{
      const p=request as {payload:Uint8Array;sourceMachineId:string};
      if(p.sourceMachineId==='server-01'&&p.payload[2]===0)p.payload[24]^=1;
      return engine.deliverTcpPdu(labId,request);
    }};
    const corrupt=await new RpcEngine(modifiedNetwork,registry).connectProtected(binding.labId,scope.machineId,binding.dcAddress,binding.port,
      syntax,{netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},tamperMaterial,0);
    if(!corrupt.ok)throw new Error('Fixture protected bind failed.');
    expect(await corrupt.result.call(0,w.finish())).toMatchObject({ok:false});
    expect(calls).toBe(2);
    contexts.dispose();
  });

  it('establishes a Netlogon Secure Channel and rotates a machine password over protected RPC', async () => {
    const scope={labId:'lab-test',domainId:'fixture-domain',domainControllerId:'fixture-dc',machineId:'server-01'};
    const peer={...scope,runtimeId:'member-runtime',dcRuntimeId:'dc-runtime'};
    const vault=new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    const pair=await vault.createPair(scope);
    const account={scope,runtimeId:peer.runtimeId,dcRuntimeId:peer.dcRuntimeId,computerObjectId:'fixture-object',
      computerName:'SERVER01',accountName:'SERVER01$',accountRid:1100,netbiosDomainName:'CORP',
      dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test',enabled:true,reference:pair.dc};
    const passwordSetCalls:Uint8Array[]=[];
    const registry=new RpcEndpointRegistry();
    registry.register(createNetlogonRpcEndpoint({
      labId:'lab-test',machineId:'server-02',address:'192.168.10.11',port:49162,available:()=>true
    },['SERVER02','server02.corp.example.test'],vault,
      async ctx=>ctx.labId==='lab-test'&&ctx.path.sourceMachineId==='server-01'?peer:null,
      async candidate=>candidate.machineId==='server-01'?structuredClone(account):null,
      undefined,undefined,async (_peer,_account,password)=>{
        passwordSetCalls.push(password.slice());
        return passwordSetCalls.length===1?NTSTATUS.STATUS_WRONG_PASSWORD:NTSTATUS.STATUS_SUCCESS;
      }));
    const rpc=new RpcEngine(engine,registry);
    const requested=NETLOGON_NEG_SUPPORTS_AES|NETLOGON_NEG_SUPPORTS_SECURE_RPC|NETLOGON_NEG_SUPPORTS_PASSWORD_SET2;
    const established=await establishNetlogonSecureChannel(rpc,vault,scope,pair.member,
      {address:'192.168.10.11',port:49162,primaryName:'\\\\SERVER02'},
      {netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},
      'SERVER01',1100,'full-secure-channel');
    if(!established.ok)throw new Error(JSON.stringify(established));
    const channel=established.result;
    expect(channel.state).toMatchObject({negotiatedFlags:requested,requestedFlags:requested,accountRid:1100});
    expect(await channel.getCapabilities(1,'capabilities-query-1')).toBe(requested);
    expect(await channel.getCapabilities(2,'capabilities-query-2')).toBe(requested);
    const nextPassword=new Uint8Array(128);for(let i=0;i<64;i++)nextPassword[i*2]=0x62;
    await expect(channel.setMachinePassword(nextPassword,'\\\\SERVER02','password-set2-denied'))
      .rejects.toMatchObject({status:NTSTATUS.STATUS_WRONG_PASSWORD});
    expect(await channel.getCapabilities(1,'after-password-set2-error')).toBe(requested);
    const establishedAgain=await establishNetlogonSecureChannel(rpc,vault,scope,pair.member,
      {address:'192.168.10.11',port:49162,primaryName:'\\\\SERVER02'},
      {netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},
      'SERVER01',1100,'password-set2-rebind');
    if(!establishedAgain.ok)throw new Error(JSON.stringify(establishedAgain));
    await establishedAgain.result.setMachinePassword(nextPassword,'\\\\SERVER02','password-set2-success');
    expect(passwordSetCalls).toHaveLength(2);
    expect(passwordSetCalls[0]).toEqual(nextPassword);
    expect(passwordSetCalls[1]).toEqual(nextPassword);
    nextPassword.fill(0);
    const events=repository.lab.runtimeState.networkEvents.filter(e=>e.type==='network.tcp.pdu.delivered'&&
      ['full-secure-channel','capabilities-query-1','capabilities-query-2','password-set2-denied',
       'after-password-set2-error','password-set2-rebind','password-set2-success'].includes(e.correlationId));
    expect(events.filter(e=>e.correlationId==='full-secure-channel')).toHaveLength(12);
    expect(events.filter(e=>e.correlationId==='password-set2-success')).toHaveLength(2);
    expect(events.every(e=>e.payload.sourceMachineId==='server-01'||e.payload.sourceMachineId==='server-02')).toBe(true);
    expect(JSON.stringify(events)).not.toContain(pair.member.id);
    account.enabled=false;
    const denied=await establishNetlogonSecureChannel(rpc,vault,scope,pair.member,
      {address:'192.168.10.11',port:49162,primaryName:'\\\\SERVER02'},
      {netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},
      'SERVER01',1100,'disabled-account');
    expect(denied).toMatchObject({ok:false,error:{code:'NRPC_CHALLENGE_REJECTED',status:NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT}});
  });

  it('fails RPC bind when the destination is isolated and rejects oversized TCP PDUs', async () => {
    const registry = new RpcEndpointRegistry();
    const syntax = { uuid: '12345678-abcd-4000-8000-123456789abc', major:1,minor:0 };
    registry.register({ labId:'lab-test', machineId:'server-02',address:'192.168.10.11',port:49160,available:()=>true,
      interfaces:[{syntax,operations:new Map()}] });
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId='segment-lan-02';
    const result=await new RpcEngine(engine,registry).connect('lab-test','server-01','192.168.10.11',49160,syntax);
    expect(result).toMatchObject({ok:false,error:{code:'RPC_TRANSPORT_FAILURE'}});
    expect(await engine.deliverTcpPdu('lab-test',{sourceMachineId:'server-01',sourcePort:50000,destinationAddress:'192.168.10.11',
      destinationPort:49160,payload:new Uint8Array(4281),correlationId:'too-large'})).toMatchObject({ok:false,error:{code:'PayloadTooLarge'}});
    expect(NetworkEngineRequestSchema.safeParse({engine:'network',operation:'tcp.deliver',target:{machineId:'server-01'},arguments:{}}).success).toBe(false);
  });

  it('reuses the source NIC ARP cache for subsequent Host UDP datagrams', async () => {
    const request = {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1, 2, 3]), correlationId: 'corr-udp-cache-1'
    };
    await engine.deliverUdp('lab-test', request);
    await engine.deliverUdp('lab-test', { ...request, correlationId: 'corr-udp-cache-2' });
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.arp.request')).toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.udp.datagram.delivered')).toHaveLength(2);
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(1);
  });

  it('rejects Host UDP payloads larger than the RFC 003 v1 limit', async () => {
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array(513), correlationId: 'corr-udp-large'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('PayloadTooLarge');
    expect(repository.lab.runtimeState.networkEvents).toHaveLength(0);
  });

  it('rejects Host UDP delivery when no route matches the destination', async () => {
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.20.10', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-no-route'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('NoRoute');
  });

  it('delivers Host UDP over an explicit on-link static route on the same L2 Segment', async () => {
    repository.lab.blueprint.machines['server-03'] = makeMachine('server-03', 'SERVER03');
    repository.lab.blueprint.networkInterfaces['nic-server-03'] = {
      id: 'nic-server-03', labId: 'lab-test', machineId: 'server-03', name: 'Ethernet',
      macAddress: '02-AD-00-00-00-03', adapterType: 'ethernet', enabledByDefault: true
    };
    repository.lab.blueprint.networkAttachments['attachment-server-03'] = {
      id: 'attachment-server-03', labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-03' },
      segmentId: 'segment-lan-01', enabled: true
    };
    repository.lab.runtimeState.machines['server-03'] = {
      machineId: 'server-03', revision: 0, powerState: 'running', bootState: 'ready',
      ownershipMode: 'legacy-isolated', providerSnapshotRevision: 0
    };
    repository.lab.runtimeState.machineNetworks['server-03'] = makeNetwork('192.168.20.20', 'nic-server-03');

    const route = await engine.execute('lab-test', 'server-01', request('server-01', 'route.add', {
      id: 'on-link-udp-20', destination: '192.168.20.0/24',
      interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' }, metric: 10
    }), 'corr-udp-on-link-route');
    expect(route.ok).toBe(true);

    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.20.20',
      destinationPort: 53, payload: new Uint8Array([1, 2]), correlationId: 'corr-udp-on-link'
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      sourceMachineId: 'server-01', sourceAddress: '192.168.10.10',
      destinationMachineId: 'server-03', destinationAddress: '192.168.20.20',
      destinationInterfaceId: 'nic-server-03', payloadLength: 2
    });
  });
  it('does not forward Host UDP datagrams through a configured next hop', async () => {
    repository.lab.runtimeState.machineNetworks['server-01'].routes.push({
      id: 'route-udp-router', destination: '10.20.0.0/24', nextHop: '192.168.10.1',
      interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' }, metric: 10, origin: 'static'
    });
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '10.20.0.10', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-router'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('CommandNotSupported');
  });

  it('rejects Host UDP delivery to a powered-off destination Machine', async () => {
    repository.lab.runtimeState.machines['server-02'].powerState = 'stopped';
    repository.lab.runtimeState.machines['server-02'].bootState = 'off';
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-offline'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('HostUnreachable');
    expect(repository.lab.runtimeState.networkEvents.some(event => event.type === 'network.udp.datagram.delivered')).toBe(false);
  });

  it('rejects invalid Host UDP ports and non-byte payloads', async () => {
    const badPort = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 0, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-port'
    });
    expect(badPort.ok).toBe(false);
    if (!badPort.ok) expect(badPort.error.code).toBe('InvalidMessage');
    const badPayload = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: [1, 2, 3], correlationId: 'corr-udp-bytes'
    });
    expect(badPayload.ok).toBe(false);
    if (!badPayload.ok) expect(badPayload.error.code).toBe('InvalidMessage');
  });
  it('expires ARP entries against the Lab simulation clock', async () => {
    repository.lab.runtimeState.clock.mode = 'manual';
    repository.lab.runtimeState.clock.simulatedNow = now;

    const first = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-1');
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.result).toMatchObject({ cacheHit: false });

    const second = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-2');
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.result).toMatchObject({ cacheHit: true });

    repository.lab.runtimeState.clock.simulatedNow = now + 60_001;
    const listed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list'), 'corr-arp-list');
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.result).toMatchObject({ entries: [] });

    const afterExpiry = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-3');
    expect(afterExpiry.ok).toBe(true);
    if (!afterExpiry.ok) return;
    expect(afterExpiry.result).toMatchObject({ cacheHit: false });
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.arp.request')).toHaveLength(2);
  });

  it('lists and removes ARP entries only from the selected NIC cache', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-1');

    const listed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list', { interfaceId: 'nic-server-01' }), 'corr-arp-list');
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.result).toMatchObject({
      entries: [expect.objectContaining({ interfaceId: 'nic-server-01', address: '192.168.10.11' })]
    });

    const removed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.remove', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-remove');
    expect(removed.ok).toBe(true);
    const empty = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list', { interfaceId: 'nic-server-01' }), 'corr-arp-empty');
    expect(empty.ok).toBe(true);
    if (!empty.ok) return;
    expect(empty.result).toMatchObject({ entries: [] });
  });

  it('clears only the calling Machine ARP cache and records a mutation', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-server-01');
    await engine.execute('lab-test', 'server-02',
      request('server-02', 'icmp.echo', { destination: '192.168.10.10', count: 1 }), 'corr-ping-server-02');

    const cleared = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.clear'), 'corr-arp-clear');
    expect(cleared.ok).toBe(true);
    if (!cleared.ok) return;
    expect(cleared.result).toMatchObject({ removed: 1 });
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(0);
    expect(repository.lab.runtimeState.machineNetworks['server-02'].arpCache).toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type)).toContain('network.arp.cache.cleared');
    expect(cleared.networkRevision).toBe(3);
  });

  it('bounds the ARP cache independently for each NIC', async () => {
    repository.lab.runtimeState.machineNetworks['server-01'].arpCache = Array.from({ length: 256 }, (_, index) => ({
      interfaceId: 'nic-server-01',
      address: '10.0.' + Math.floor(index / 254) + '.' + ((index % 254) + 1),
      macAddress: '02-AD-00-00-' + Math.floor(index / 256).toString(16).padStart(2, '0') + '-' + (index % 256).toString(16).padStart(2, '0'),
      expiresAtSimulated: now + 120_000
    }));

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-limit');
    expect(result.ok).toBe(true);
    const cache = repository.lab.runtimeState.machineNetworks['server-01'].arpCache;
    expect(cache).toHaveLength(256);
    expect(cache.some(entry => entry.address === '10.0.0.1')).toBe(false);
    expect(cache.some(entry => entry.address === '192.168.10.11')).toBe(true);
  });

  it('rejects duplicate IPv4 addresses on the same L2 Segment', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.11',
        prefixLength: 24
      }), 'corr-address-conflict');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('AddressConflict');
    expect(repository.lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses)
      .toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type)).toContain('network.address.conflict');
    expect(result.networkRevision).toBe(1);
  });

  it('allows the same IPv4 address on a different isolated Segment', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId = 'segment-lan-02';
    const result = await engine.execute('lab-test', 'server-02',
      request('server-02', 'address.add', {
        interfaceId: 'nic-server-02',
        address: '192.168.10.10',
        prefixLength: 24
      }), 'corr-isolated-address');

    expect(result.ok).toBe(true);
    expect(repository.lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02'].addresses)
      .toHaveLength(2);
  });

  it('rejects a network or broadcast address as a static route next hop', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'bad-broadcast-gateway',
        destination: '10.20.0.0/16',
        nextHop: '192.168.10.255',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-route-broadcast-gateway');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('GatewayUnreachable');
  });

  it('rejects ambiguous multiple enabled Attachments for a NIC', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-01-extra'] = {
      id: 'attachment-server-01-extra',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
      segmentId: 'segment-lan-02',
      enabled: true
    };
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-multiple-attachments');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidReference');
    expect(result.error.details?.attachmentIds).toEqual(expect.arrayContaining([
      'attachment-server-01',
      'attachment-server-01-extra'
    ]));
  });

  it('supports an on-link static route without claiming L3 forwarding', async () => {
    repository.lab.blueprint.machines['server-03'] = makeMachine('server-03', 'SERVER03');
    repository.lab.blueprint.networkInterfaces['nic-server-03'] = {
      id: 'nic-server-03',
      labId: 'lab-test',
      machineId: 'server-03',
      name: 'Ethernet',
      macAddress: '02-AD-00-00-00-03',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    repository.lab.blueprint.networkAttachments['attachment-server-03'] = {
      id: 'attachment-server-03',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-03' },
      segmentId: 'segment-lan-01',
      enabled: true
    };
    repository.lab.runtimeState.machines['server-03'] = {
      machineId: 'server-03',
      revision: 0,
      powerState: 'running',
      bootState: 'ready',
      ownershipMode: 'legacy-isolated',
      providerSnapshotRevision: 0
    };
    repository.lab.runtimeState.machineNetworks['server-03'] = makeNetwork('192.168.20.20', 'nic-server-03');

    const added = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'on-link-20',
        destination: '192.168.20.0/24',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-on-link-route');
    expect(added.ok).toBe(true);

    const ping = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.20.20', count: 1 }), 'corr-on-link-ping');
    expect(ping.ok).toBe(true);
    if (!ping.ok) return;
    expect(ping.result).toMatchObject({
      sourceAddress: '192.168.10.10',
      destinationAddress: '192.168.20.20',
      destinationMachineId: 'server-03',
      received: 1
    });
  });

  it('does not deliver ICMP across isolated Segments without a Router', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId = 'segment-lan-02';
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-isolated-ping');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('HostUnreachable');
  });

  it('does not answer ARP or ICMP for a powered-off destination Machine', async () => {
    repository.lab.runtimeState.machines['server-02'].powerState = 'stopped';
    repository.lab.runtimeState.machines['server-02'].bootState = 'off';
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-powered-off');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('HostUnreachable');
  });

  it('returns NoRoute for an address outside connected prefixes', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.lookup', { destination: '10.20.30.40' }), 'corr-no-route');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('NoRoute');
  });

  it('validates static next hops against the selected NIC connected prefix', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'route-remote',
        destination: '10.20.30.0/24',
        nextHop: '10.20.30.1',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-bad-gateway');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('GatewayUnreachable');
  });

  it('routes through the correct NIC when a Machine has multiple interfaces', async () => {
    const lab = repository.lab;
    lab.blueprint.networkInterfaces['nic-server-01-lan02'] = {
      id: 'nic-server-01-lan02',
      labId: 'lab-test',
      machineId: 'server-01',
      name: 'Ethernet 2',
      macAddress: '02-AD-00-00-01-01',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    lab.blueprint.networkInterfaces['nic-server-02-lan02'] = {
      id: 'nic-server-02-lan02',
      labId: 'lab-test',
      machineId: 'server-02',
      name: 'Ethernet 2',
      macAddress: '02-AD-00-00-01-02',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01-lan02'] = {
      interfaceId: 'nic-server-01-lan02',
      interfaceIndex: 7,
      adminState: 'up',
      addresses: [{ address: '10.20.0.10', prefixLength: 24, origin: 'static' }],
      dhcp: { enabled: false, state: 'disabled' },
      dnsServers: [],
      searchSuffixes: []
    };
    lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02-lan02'] = {
      interfaceId: 'nic-server-02-lan02',
      interfaceIndex: 7,
      adminState: 'up',
      addresses: [{ address: '10.20.0.11', prefixLength: 24, origin: 'static' }],
      dhcp: { enabled: false, state: 'disabled' },
      dnsServers: [],
      searchSuffixes: []
    };
    lab.blueprint.networkAttachments['attachment-server-01-lan02'] = {
      id: 'attachment-server-01-lan02',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-01-lan02' },
      segmentId: 'segment-lan-02',
      enabled: true
    };
    lab.blueprint.networkAttachments['attachment-server-02-lan02'] = {
      id: 'attachment-server-02-lan02',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-02-lan02' },
      segmentId: 'segment-lan-02',
      enabled: true
    };

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '10.20.0.11', count: 1 }), 'corr-multi-nic');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      destinationMachineId: 'server-02',
      sourceAddress: '10.20.0.10',
      destinationAddress: '10.20.0.11',
      interfaceId: 'nic-server-01-lan02',
      sent: 1,
      received: 1
    });
  });

  it('selects the longest-prefix static route and uses metric as a tie-breaker', async () => {
    const addRoute = (id: string, destination: string, metric: number) => engine.execute(
      'lab-test',
      'server-01',
      request('server-01', 'route.add', {
        id,
        destination,
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric
      }),
      'corr-' + id
    );

    expect((await addRoute('route-wide', '10.0.0.0/8', 5)).ok).toBe(true);
    expect((await addRoute('route-specific-high-metric', '10.20.0.0/16', 50)).ok).toBe(true);
    expect((await addRoute('route-specific-low-metric', '10.20.0.0/16', 10)).ok).toBe(true);

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.lookup', { destination: '10.20.30.40' }), 'corr-longest-prefix');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      destination: '10.20.30.40',
      route: { id: 'route-specific-low-metric', destination: '10.20.0.0/16', metric: 10 }
    });
  });

  it('reports InterfaceDown instead of claiming a packet can leave a disabled NIC', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'interface.set-admin-state', { interfaceId: 'nic-server-01', adminState: 'down' }),
      'corr-disable-nic');

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-down-nic');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InterfaceDown');
  });

  it('rejects a duplicate MAC address on the same L2 Segment', async () => {
    repository.lab.blueprint.networkInterfaces['nic-server-02'].macAddress =
      repository.lab.blueprint.networkInterfaces['nic-server-01'].macAddress;

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.12',
        prefixLength: 24
      }), 'corr-mac-conflict');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('MacConflict');
  });

  it('binds every request to the calling Machine identity', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-02', 'interface.list'), 'corr-identity');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidReference');
  });

  it('rejects network and broadcast addresses for Ethernet host assignments', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.0',
        prefixLength: 24
      }), 'corr-network-address');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidAddress');
  });

  it('validates the default topology without reporting unsupported devices', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'topology.validate'), 'corr-topology');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toEqual({ valid: true, issues: [] });
  });
});


describe('Default Lab Package schema', () => {
  it('creates a schema-valid two-Machine LAN baseline', () => {
    const lab = createDefaultLab();
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
    expect(Object.keys(lab.blueprint.machines)).toEqual(['server-01', 'server-02']);
    expect(lab.blueprint.networkSegments['segment-lan-01'].name).toBe('LAN01');
    expect(lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses[0].address)
      .toBe('192.168.10.10');
  });
});

describe('Lab Package reference integrity', () => {
  it('rejects a NIC that references a missing Machine', () => {
    const lab = createDefaultLab();
    delete lab.blueprint.machines['server-01'];
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('networkInterfaces.nic-server-01.machineId'))).toBe(true);
  });

  it('rejects an Attachment that references a missing Segment', () => {
    const lab = createDefaultLab();
    lab.blueprint.networkAttachments['attachment-server-01'].segmentId = 'segment-missing';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('networkAttachments.attachment-server-01.segmentId'))).toBe(true);
  });

  it('rejects a Machine Network Runtime record that contains another Machine NIC', () => {
    const lab = createDefaultLab();
    lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-02'] = {
      ...lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02']
    };
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.message.includes('cannot own another Machine NIC'))).toBe(true);
  });

  it('rejects inconsistent Machine Power State and Boot State', () => {
    const lab = createDefaultLab();
    lab.runtimeState.machines['server-01'].powerState = 'running';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('machines.server-01.bootState'))).toBe(true);
  });

  it('rejects an invalid IPv4 Subnet CIDR', () => {
    const lab = createDefaultLab();
    lab.blueprint.subnets['subnet-lan-01'].cidr = '192.168.10.0/99';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('subnets.subnet-lan-01.cidr'))).toBe(true);
  });
});

describe('Lab Package persistence and migration', () => {
  async function deleteLabDatabase(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.deleteDatabase('adlab-host-v1');
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error('Could not delete test database.'));
      request.onblocked = () => reject(new Error('Test database deletion was blocked.'));
    });
  }

  it('serializes concurrent Network Engine and Machine lifecycle mutations without losing either state', async () => {
    await deleteLabDatabase();
    const repository = new LabRepository();
    const lab = await repository.loadOrCreateDefault();

    await repository.mutateLab(lab.metadata.id, current => {
      for (const machine of Object.values(current.runtimeState.machines)) {
        machine.powerState = 'running';
        machine.bootState = 'ready';
      }
      return { value: current, changed: true };
    });

    const engine = new NetworkEngine(repository);
    const [ping] = await Promise.all([
      engine.execute('ad-lab-default', 'server-01',
        request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-idb-concurrency'),
      repository.mutateLab(lab.metadata.id, current => {
        current.runtimeState.machines['server-01'].revision += 1;
        current.metadata.runtimeRevision += 1;
        return { value: current, changed: true };
      })
    ]);

    expect(ping.ok).toBe(true);
    const persisted = await repository.getLab(lab.metadata.id);
    expect(persisted.runtimeState.machines['server-01'].revision).toBeGreaterThan(0);
    expect(persisted.runtimeState.networkRevision).toBeGreaterThan(0);
    expect(persisted.runtimeState.machineNetworks['server-01'].arpCache)
      .toEqual(expect.arrayContaining([
        expect.objectContaining({ interfaceId: 'nic-server-01', address: '192.168.10.11' })
      ]));
    expect(persisted.runtimeState.networkEvents.some(event => event.type === 'network.icmp.echo.reply')).toBe(true);

    await repository.close();
    await deleteLabDatabase();
  });

  it('rolls back a transactional mutation that breaks Lab references', async () => {
    await deleteLabDatabase();
    const repository = new LabRepository();
    const initial = await repository.loadOrCreateDefault();

    await expect(repository.mutateLab(initial.metadata.id, lab => {
      delete lab.blueprint.machines['server-01'];
      return { value: true, changed: true };
    })).rejects.toThrow();

    const after = await repository.getLab(initial.metadata.id);
    expect(after.blueprint.machines['server-01']).toBeDefined();
    expect(LabRecordSchema.safeParse(after).success).toBe(true);
    await repository.close();
    await deleteLabDatabase();
  });

  it('migrates the v1 Machine list to a schema-valid Lab Package and creates a default LAN', async () => {
    await deleteLabDatabase();

    const legacyDb = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('adlab-host-v1', 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        db.createObjectStore('labs', { keyPath: 'id' });
        db.createObjectStore('snapshots', { keyPath: 'key' });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });

    await new Promise<void>((resolve, reject) => {
      const transaction = legacyDb.transaction('labs', 'readwrite');
      transaction.objectStore('labs').put({
        id: 'ad-lab-default',
        name: 'Active Directory Lab',
        schemaVersion: 1,
        activeMachineId: 'server-02',
        machines: [
          { id: 'server-01', displayName: 'SERVER01', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'stopped', ownershipMode: 'legacy-isolated' },
          { id: 'server-02', displayName: 'SERVER02', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'running', ownershipMode: 'legacy-isolated' }
        ]
      });
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
    });
    legacyDb.close();

    const repository = new LabRepository();
    const migrated = await repository.loadOrCreateDefault();
    expect(LabRecordSchema.safeParse(migrated).success).toBe(true);
    expect(Object.keys(migrated.blueprint.machines)).toEqual(['server-01', 'server-02']);
    expect(migrated.runtimeState.machines['server-02'].powerState).toBe('running');
    expect(migrated.blueprint.networkSegments['segment-lan-01'].name).toBe('LAN01');
    expect(migrated.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses[0])
      .toMatchObject({ address: '192.168.10.10', prefixLength: 24, origin: 'static' });
    expect('activeMachineId' in migrated).toBe(false);
    await repository.close();

    await deleteLabDatabase();
    const freshRepository = new LabRepository();
    const fresh = await freshRepository.loadOrCreateDefault();
    expect(LabRecordSchema.safeParse(fresh).success).toBe(true);
    expect(Object.keys(fresh.blueprint.machines)).toHaveLength(2);
    expect(fresh.blueprint.networkAttachments['attachment-server-02'].segmentId).toBe('segment-lan-01');
    await freshRepository.close();
    await deleteLabDatabase();
  });
});
,accountRid:1100,netbiosDomainName:'CORP',
      dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test',enabled:true,reference:pair.dc};
    const passwordSetCalls:Uint8Array[]=[];
    const registry=new RpcEndpointRegistry();
    registry.register(createNetlogonRpcEndpoint({
      labId:'lab-test',machineId:'server-02',address:'192.168.10.11',port:49162,available:()=>true
    },['SERVER02','server02.corp.example.test'],vault,
      async ctx=>ctx.labId==='lab-test'&&ctx.path.sourceMachineId==='server-01'?peer:null,
      async candidate=>candidate.machineId==='server-01'?structuredClone(account):null,
      undefined,undefined,async (_peer,_account,password)=>{
        passwordSetCalls.push(password.slice());
        return passwordSetCalls.length===1?NTSTATUS.STATUS_WRONG_PASSWORD:NTSTATUS.STATUS_SUCCESS;
      }));
    const rpc=new RpcEngine(engine,registry);
    const requested=NETLOGON_NEG_SUPPORTS_AES|NETLOGON_NEG_SUPPORTS_SECURE_RPC|NETLOGON_NEG_SUPPORTS_PASSWORD_SET2;
    const established=await establishNetlogonSecureChannel(rpc,vault,scope,pair.member,
      {address:'192.168.10.11',port:49162,primaryName:'\\\\SERVER02'},
      {netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},
      'SERVER01',1100,'full-secure-channel');
    if(!established.ok)throw new Error(JSON.stringify(established));
    const channel=established.result;
    expect(channel.state).toMatchObject({negotiatedFlags:requested,requestedFlags:requested,accountRid:1100});
    expect(await channel.getCapabilities(1,'capabilities-query-1')).toBe(requested);
    expect(await channel.getCapabilities(2,'capabilities-query-2')).toBe(requested);
    const nextPassword=new Uint8Array(128);for(let i=0;i<64;i++)nextPassword[i*2]=0x62;
    await expect(channel.setMachinePassword(nextPassword,'\\\\SERVER02','password-set2-denied'))
      .rejects.toMatchObject({status:NTSTATUS.STATUS_WRONG_PASSWORD});
    expect(await channel.getCapabilities(1,'after-password-set2-error')).toBe(requested);
    await channel.setMachinePassword(nextPassword,'\\\\SERVER02','password-set2-success');
    expect(passwordSetCalls).toHaveLength(2);
    expect(passwordSetCalls[0]).toEqual(nextPassword);
    expect(passwordSetCalls[1]).toEqual(nextPassword);
    nextPassword.fill(0);
    const events=repository.lab.runtimeState.networkEvents.filter(e=>e.type==='network.tcp.pdu.delivered'&&
      ['full-secure-channel','capabilities-query-1','capabilities-query-2','password-set2-denied',
       'after-password-set2-error','password-set2-success'].includes(e.correlationId));
    expect(events.filter(e=>e.correlationId==='full-secure-channel')).toHaveLength(12);
    expect(events.filter(e=>e.correlationId==='password-set2-success')).toHaveLength(2);
    expect(events.every(e=>e.payload.sourceMachineId==='server-01'||e.payload.sourceMachineId==='server-02')).toBe(true);
    expect(JSON.stringify(events)).not.toContain(pair.member.id);
    account.enabled=false;
    await expect(channel.getCapabilities(1,'after-account-disable')).rejects.toThrow();
    channel.close();
    const denied=await establishNetlogonSecureChannel(rpc,vault,scope,pair.member,
      {address:'192.168.10.11',port:49162,primaryName:'\\\\SERVER02'},
      {netbiosDomainName:'CORP',netbiosComputerName:'SERVER01',dnsDomainName:'corp.example.test',dnsHostName:'server01.corp.example.test'},
      'SERVER01',1100,'disabled-account');
    expect(denied).toMatchObject({ok:false,error:{code:'NRPC_CHALLENGE_REJECTED',status:NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT}});
  });

  it('fails RPC bind when the destination is isolated and rejects oversized TCP PDUs', async () => {
    const registry = new RpcEndpointRegistry();
    const syntax = { uuid: '12345678-abcd-4000-8000-123456789abc', major:1,minor:0 };
    registry.register({ labId:'lab-test', machineId:'server-02',address:'192.168.10.11',port:49160,available:()=>true,
      interfaces:[{syntax,operations:new Map()}] });
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId='segment-lan-02';
    const result=await new RpcEngine(engine,registry).connect('lab-test','server-01','192.168.10.11',49160,syntax);
    expect(result).toMatchObject({ok:false,error:{code:'RPC_TRANSPORT_FAILURE'}});
    expect(await engine.deliverTcpPdu('lab-test',{sourceMachineId:'server-01',sourcePort:50000,destinationAddress:'192.168.10.11',
      destinationPort:49160,payload:new Uint8Array(4281),correlationId:'too-large'})).toMatchObject({ok:false,error:{code:'PayloadTooLarge'}});
    expect(NetworkEngineRequestSchema.safeParse({engine:'network',operation:'tcp.deliver',target:{machineId:'server-01'},arguments:{}}).success).toBe(false);
  });

  it('reuses the source NIC ARP cache for subsequent Host UDP datagrams', async () => {
    const request = {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1, 2, 3]), correlationId: 'corr-udp-cache-1'
    };
    await engine.deliverUdp('lab-test', request);
    await engine.deliverUdp('lab-test', { ...request, correlationId: 'corr-udp-cache-2' });
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.arp.request')).toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.udp.datagram.delivered')).toHaveLength(2);
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(1);
  });

  it('rejects Host UDP payloads larger than the RFC 003 v1 limit', async () => {
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array(513), correlationId: 'corr-udp-large'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('PayloadTooLarge');
    expect(repository.lab.runtimeState.networkEvents).toHaveLength(0);
  });

  it('rejects Host UDP delivery when no route matches the destination', async () => {
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.20.10', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-no-route'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('NoRoute');
  });

  it('delivers Host UDP over an explicit on-link static route on the same L2 Segment', async () => {
    repository.lab.blueprint.machines['server-03'] = makeMachine('server-03', 'SERVER03');
    repository.lab.blueprint.networkInterfaces['nic-server-03'] = {
      id: 'nic-server-03', labId: 'lab-test', machineId: 'server-03', name: 'Ethernet',
      macAddress: '02-AD-00-00-00-03', adapterType: 'ethernet', enabledByDefault: true
    };
    repository.lab.blueprint.networkAttachments['attachment-server-03'] = {
      id: 'attachment-server-03', labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-03' },
      segmentId: 'segment-lan-01', enabled: true
    };
    repository.lab.runtimeState.machines['server-03'] = {
      machineId: 'server-03', revision: 0, powerState: 'running', bootState: 'ready',
      ownershipMode: 'legacy-isolated', providerSnapshotRevision: 0
    };
    repository.lab.runtimeState.machineNetworks['server-03'] = makeNetwork('192.168.20.20', 'nic-server-03');

    const route = await engine.execute('lab-test', 'server-01', request('server-01', 'route.add', {
      id: 'on-link-udp-20', destination: '192.168.20.0/24',
      interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' }, metric: 10
    }), 'corr-udp-on-link-route');
    expect(route.ok).toBe(true);

    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.20.20',
      destinationPort: 53, payload: new Uint8Array([1, 2]), correlationId: 'corr-udp-on-link'
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      sourceMachineId: 'server-01', sourceAddress: '192.168.10.10',
      destinationMachineId: 'server-03', destinationAddress: '192.168.20.20',
      destinationInterfaceId: 'nic-server-03', payloadLength: 2
    });
  });
  it('does not forward Host UDP datagrams through a configured next hop', async () => {
    repository.lab.runtimeState.machineNetworks['server-01'].routes.push({
      id: 'route-udp-router', destination: '10.20.0.0/24', nextHop: '192.168.10.1',
      interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' }, metric: 10, origin: 'static'
    });
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '10.20.0.10', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-router'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('CommandNotSupported');
  });

  it('rejects Host UDP delivery to a powered-off destination Machine', async () => {
    repository.lab.runtimeState.machines['server-02'].powerState = 'stopped';
    repository.lab.runtimeState.machines['server-02'].bootState = 'off';
    const result = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-offline'
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('HostUnreachable');
    expect(repository.lab.runtimeState.networkEvents.some(event => event.type === 'network.udp.datagram.delivered')).toBe(false);
  });

  it('rejects invalid Host UDP ports and non-byte payloads', async () => {
    const badPort = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 0, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: new Uint8Array([1]), correlationId: 'corr-udp-port'
    });
    expect(badPort.ok).toBe(false);
    if (!badPort.ok) expect(badPort.error.code).toBe('InvalidMessage');
    const badPayload = await engine.deliverUdp('lab-test', {
      sourceMachineId: 'server-01', sourcePort: 53000, destinationAddress: '192.168.10.11', destinationPort: 53,
      payload: [1, 2, 3], correlationId: 'corr-udp-bytes'
    });
    expect(badPayload.ok).toBe(false);
    if (!badPayload.ok) expect(badPayload.error.code).toBe('InvalidMessage');
  });
  it('expires ARP entries against the Lab simulation clock', async () => {
    repository.lab.runtimeState.clock.mode = 'manual';
    repository.lab.runtimeState.clock.simulatedNow = now;

    const first = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-1');
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.result).toMatchObject({ cacheHit: false });

    const second = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-2');
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.result).toMatchObject({ cacheHit: true });

    repository.lab.runtimeState.clock.simulatedNow = now + 60_001;
    const listed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list'), 'corr-arp-list');
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.result).toMatchObject({ entries: [] });

    const afterExpiry = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-3');
    expect(afterExpiry.ok).toBe(true);
    if (!afterExpiry.ok) return;
    expect(afterExpiry.result).toMatchObject({ cacheHit: false });
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.arp.request')).toHaveLength(2);
  });

  it('lists and removes ARP entries only from the selected NIC cache', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-1');

    const listed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list', { interfaceId: 'nic-server-01' }), 'corr-arp-list');
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.result).toMatchObject({
      entries: [expect.objectContaining({ interfaceId: 'nic-server-01', address: '192.168.10.11' })]
    });

    const removed = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.remove', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-remove');
    expect(removed.ok).toBe(true);
    const empty = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.list', { interfaceId: 'nic-server-01' }), 'corr-arp-empty');
    expect(empty.ok).toBe(true);
    if (!empty.ok) return;
    expect(empty.result).toMatchObject({ entries: [] });
  });

  it('clears only the calling Machine ARP cache and records a mutation', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-ping-server-01');
    await engine.execute('lab-test', 'server-02',
      request('server-02', 'icmp.echo', { destination: '192.168.10.10', count: 1 }), 'corr-ping-server-02');

    const cleared = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.clear'), 'corr-arp-clear');
    expect(cleared.ok).toBe(true);
    if (!cleared.ok) return;
    expect(cleared.result).toMatchObject({ removed: 1 });
    expect(repository.lab.runtimeState.machineNetworks['server-01'].arpCache).toHaveLength(0);
    expect(repository.lab.runtimeState.machineNetworks['server-02'].arpCache).toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type)).toContain('network.arp.cache.cleared');
    expect(cleared.networkRevision).toBe(3);
  });

  it('bounds the ARP cache independently for each NIC', async () => {
    repository.lab.runtimeState.machineNetworks['server-01'].arpCache = Array.from({ length: 256 }, (_, index) => ({
      interfaceId: 'nic-server-01',
      address: '10.0.' + Math.floor(index / 254) + '.' + ((index % 254) + 1),
      macAddress: '02-AD-00-00-' + Math.floor(index / 256).toString(16).padStart(2, '0') + '-' + (index % 256).toString(16).padStart(2, '0'),
      expiresAtSimulated: now + 120_000
    }));

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-arp-limit');
    expect(result.ok).toBe(true);
    const cache = repository.lab.runtimeState.machineNetworks['server-01'].arpCache;
    expect(cache).toHaveLength(256);
    expect(cache.some(entry => entry.address === '10.0.0.1')).toBe(false);
    expect(cache.some(entry => entry.address === '192.168.10.11')).toBe(true);
  });

  it('rejects duplicate IPv4 addresses on the same L2 Segment', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.11',
        prefixLength: 24
      }), 'corr-address-conflict');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('AddressConflict');
    expect(repository.lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses)
      .toHaveLength(1);
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type)).toContain('network.address.conflict');
    expect(result.networkRevision).toBe(1);
  });

  it('allows the same IPv4 address on a different isolated Segment', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId = 'segment-lan-02';
    const result = await engine.execute('lab-test', 'server-02',
      request('server-02', 'address.add', {
        interfaceId: 'nic-server-02',
        address: '192.168.10.10',
        prefixLength: 24
      }), 'corr-isolated-address');

    expect(result.ok).toBe(true);
    expect(repository.lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02'].addresses)
      .toHaveLength(2);
  });

  it('rejects a network or broadcast address as a static route next hop', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'bad-broadcast-gateway',
        destination: '10.20.0.0/16',
        nextHop: '192.168.10.255',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-route-broadcast-gateway');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('GatewayUnreachable');
  });

  it('rejects ambiguous multiple enabled Attachments for a NIC', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-01-extra'] = {
      id: 'attachment-server-01-extra',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
      segmentId: 'segment-lan-02',
      enabled: true
    };
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'arp.resolve', { interfaceId: 'nic-server-01', address: '192.168.10.11' }), 'corr-multiple-attachments');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidReference');
    expect(result.error.details?.attachmentIds).toEqual(expect.arrayContaining([
      'attachment-server-01',
      'attachment-server-01-extra'
    ]));
  });

  it('supports an on-link static route without claiming L3 forwarding', async () => {
    repository.lab.blueprint.machines['server-03'] = makeMachine('server-03', 'SERVER03');
    repository.lab.blueprint.networkInterfaces['nic-server-03'] = {
      id: 'nic-server-03',
      labId: 'lab-test',
      machineId: 'server-03',
      name: 'Ethernet',
      macAddress: '02-AD-00-00-00-03',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    repository.lab.blueprint.networkAttachments['attachment-server-03'] = {
      id: 'attachment-server-03',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-03' },
      segmentId: 'segment-lan-01',
      enabled: true
    };
    repository.lab.runtimeState.machines['server-03'] = {
      machineId: 'server-03',
      revision: 0,
      powerState: 'running',
      bootState: 'ready',
      ownershipMode: 'legacy-isolated',
      providerSnapshotRevision: 0
    };
    repository.lab.runtimeState.machineNetworks['server-03'] = makeNetwork('192.168.20.20', 'nic-server-03');

    const added = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'on-link-20',
        destination: '192.168.20.0/24',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-on-link-route');
    expect(added.ok).toBe(true);

    const ping = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.20.20', count: 1 }), 'corr-on-link-ping');
    expect(ping.ok).toBe(true);
    if (!ping.ok) return;
    expect(ping.result).toMatchObject({
      sourceAddress: '192.168.10.10',
      destinationAddress: '192.168.20.20',
      destinationMachineId: 'server-03',
      received: 1
    });
  });

  it('does not deliver ICMP across isolated Segments without a Router', async () => {
    repository.lab.blueprint.networkAttachments['attachment-server-02'].segmentId = 'segment-lan-02';
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-isolated-ping');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('HostUnreachable');
  });

  it('does not answer ARP or ICMP for a powered-off destination Machine', async () => {
    repository.lab.runtimeState.machines['server-02'].powerState = 'stopped';
    repository.lab.runtimeState.machines['server-02'].bootState = 'off';
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-powered-off');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('HostUnreachable');
  });

  it('returns NoRoute for an address outside connected prefixes', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.lookup', { destination: '10.20.30.40' }), 'corr-no-route');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('NoRoute');
  });

  it('validates static next hops against the selected NIC connected prefix', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.add', {
        id: 'route-remote',
        destination: '10.20.30.0/24',
        nextHop: '10.20.30.1',
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric: 10
      }), 'corr-bad-gateway');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('GatewayUnreachable');
  });

  it('routes through the correct NIC when a Machine has multiple interfaces', async () => {
    const lab = repository.lab;
    lab.blueprint.networkInterfaces['nic-server-01-lan02'] = {
      id: 'nic-server-01-lan02',
      labId: 'lab-test',
      machineId: 'server-01',
      name: 'Ethernet 2',
      macAddress: '02-AD-00-00-01-01',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    lab.blueprint.networkInterfaces['nic-server-02-lan02'] = {
      id: 'nic-server-02-lan02',
      labId: 'lab-test',
      machineId: 'server-02',
      name: 'Ethernet 2',
      macAddress: '02-AD-00-00-01-02',
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01-lan02'] = {
      interfaceId: 'nic-server-01-lan02',
      interfaceIndex: 7,
      adminState: 'up',
      addresses: [{ address: '10.20.0.10', prefixLength: 24, origin: 'static' }],
      dhcp: { enabled: false, state: 'disabled' },
      dnsServers: [],
      searchSuffixes: []
    };
    lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02-lan02'] = {
      interfaceId: 'nic-server-02-lan02',
      interfaceIndex: 7,
      adminState: 'up',
      addresses: [{ address: '10.20.0.11', prefixLength: 24, origin: 'static' }],
      dhcp: { enabled: false, state: 'disabled' },
      dnsServers: [],
      searchSuffixes: []
    };
    lab.blueprint.networkAttachments['attachment-server-01-lan02'] = {
      id: 'attachment-server-01-lan02',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-01-lan02' },
      segmentId: 'segment-lan-02',
      enabled: true
    };
    lab.blueprint.networkAttachments['attachment-server-02-lan02'] = {
      id: 'attachment-server-02-lan02',
      labId: 'lab-test',
      endpoint: { kind: 'machine-nic', interfaceId: 'nic-server-02-lan02' },
      segmentId: 'segment-lan-02',
      enabled: true
    };

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '10.20.0.11', count: 1 }), 'corr-multi-nic');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      destinationMachineId: 'server-02',
      sourceAddress: '10.20.0.10',
      destinationAddress: '10.20.0.11',
      interfaceId: 'nic-server-01-lan02',
      sent: 1,
      received: 1
    });
  });

  it('selects the longest-prefix static route and uses metric as a tie-breaker', async () => {
    const addRoute = (id: string, destination: string, metric: number) => engine.execute(
      'lab-test',
      'server-01',
      request('server-01', 'route.add', {
        id,
        destination,
        interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' },
        metric
      }),
      'corr-' + id
    );

    expect((await addRoute('route-wide', '10.0.0.0/8', 5)).ok).toBe(true);
    expect((await addRoute('route-specific-high-metric', '10.20.0.0/16', 50)).ok).toBe(true);
    expect((await addRoute('route-specific-low-metric', '10.20.0.0/16', 10)).ok).toBe(true);

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'route.lookup', { destination: '10.20.30.40' }), 'corr-longest-prefix');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      destination: '10.20.30.40',
      route: { id: 'route-specific-low-metric', destination: '10.20.0.0/16', metric: 10 }
    });
  });

  it('reports InterfaceDown instead of claiming a packet can leave a disabled NIC', async () => {
    await engine.execute('lab-test', 'server-01',
      request('server-01', 'interface.set-admin-state', { interfaceId: 'nic-server-01', adminState: 'down' }),
      'corr-disable-nic');

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-down-nic');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InterfaceDown');
  });

  it('rejects a duplicate MAC address on the same L2 Segment', async () => {
    repository.lab.blueprint.networkInterfaces['nic-server-02'].macAddress =
      repository.lab.blueprint.networkInterfaces['nic-server-01'].macAddress;

    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.12',
        prefixLength: 24
      }), 'corr-mac-conflict');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('MacConflict');
  });

  it('binds every request to the calling Machine identity', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-02', 'interface.list'), 'corr-identity');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidReference');
  });

  it('rejects network and broadcast addresses for Ethernet host assignments', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'address.add', {
        interfaceId: 'nic-server-01',
        address: '192.168.10.0',
        prefixLength: 24
      }), 'corr-network-address');

    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.code).toBe('InvalidAddress');
  });

  it('validates the default topology without reporting unsupported devices', async () => {
    const result = await engine.execute('lab-test', 'server-01',
      request('server-01', 'topology.validate'), 'corr-topology');

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toEqual({ valid: true, issues: [] });
  });
});


describe('Default Lab Package schema', () => {
  it('creates a schema-valid two-Machine LAN baseline', () => {
    const lab = createDefaultLab();
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
    expect(Object.keys(lab.blueprint.machines)).toEqual(['server-01', 'server-02']);
    expect(lab.blueprint.networkSegments['segment-lan-01'].name).toBe('LAN01');
    expect(lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses[0].address)
      .toBe('192.168.10.10');
  });
});

describe('Lab Package reference integrity', () => {
  it('rejects a NIC that references a missing Machine', () => {
    const lab = createDefaultLab();
    delete lab.blueprint.machines['server-01'];
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('networkInterfaces.nic-server-01.machineId'))).toBe(true);
  });

  it('rejects an Attachment that references a missing Segment', () => {
    const lab = createDefaultLab();
    lab.blueprint.networkAttachments['attachment-server-01'].segmentId = 'segment-missing';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('networkAttachments.attachment-server-01.segmentId'))).toBe(true);
  });

  it('rejects a Machine Network Runtime record that contains another Machine NIC', () => {
    const lab = createDefaultLab();
    lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-02'] = {
      ...lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02']
    };
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.message.includes('cannot own another Machine NIC'))).toBe(true);
  });

  it('rejects inconsistent Machine Power State and Boot State', () => {
    const lab = createDefaultLab();
    lab.runtimeState.machines['server-01'].powerState = 'running';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('machines.server-01.bootState'))).toBe(true);
  });

  it('rejects an invalid IPv4 Subnet CIDR', () => {
    const lab = createDefaultLab();
    lab.blueprint.subnets['subnet-lan-01'].cidr = '192.168.10.0/99';
    const parsed = LabRecordSchema.safeParse(lab);
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    expect(parsed.error.issues.some(issue => issue.path.join('.').includes('subnets.subnet-lan-01.cidr'))).toBe(true);
  });
});

describe('Lab Package persistence and migration', () => {
  async function deleteLabDatabase(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.deleteDatabase('adlab-host-v1');
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error('Could not delete test database.'));
      request.onblocked = () => reject(new Error('Test database deletion was blocked.'));
    });
  }

  it('serializes concurrent Network Engine and Machine lifecycle mutations without losing either state', async () => {
    await deleteLabDatabase();
    const repository = new LabRepository();
    const lab = await repository.loadOrCreateDefault();

    await repository.mutateLab(lab.metadata.id, current => {
      for (const machine of Object.values(current.runtimeState.machines)) {
        machine.powerState = 'running';
        machine.bootState = 'ready';
      }
      return { value: current, changed: true };
    });

    const engine = new NetworkEngine(repository);
    const [ping] = await Promise.all([
      engine.execute('ad-lab-default', 'server-01',
        request('server-01', 'icmp.echo', { destination: '192.168.10.11', count: 1 }), 'corr-idb-concurrency'),
      repository.mutateLab(lab.metadata.id, current => {
        current.runtimeState.machines['server-01'].revision += 1;
        current.metadata.runtimeRevision += 1;
        return { value: current, changed: true };
      })
    ]);

    expect(ping.ok).toBe(true);
    const persisted = await repository.getLab(lab.metadata.id);
    expect(persisted.runtimeState.machines['server-01'].revision).toBeGreaterThan(0);
    expect(persisted.runtimeState.networkRevision).toBeGreaterThan(0);
    expect(persisted.runtimeState.machineNetworks['server-01'].arpCache)
      .toEqual(expect.arrayContaining([
        expect.objectContaining({ interfaceId: 'nic-server-01', address: '192.168.10.11' })
      ]));
    expect(persisted.runtimeState.networkEvents.some(event => event.type === 'network.icmp.echo.reply')).toBe(true);

    await repository.close();
    await deleteLabDatabase();
  });

  it('rolls back a transactional mutation that breaks Lab references', async () => {
    await deleteLabDatabase();
    const repository = new LabRepository();
    const initial = await repository.loadOrCreateDefault();

    await expect(repository.mutateLab(initial.metadata.id, lab => {
      delete lab.blueprint.machines['server-01'];
      return { value: true, changed: true };
    })).rejects.toThrow();

    const after = await repository.getLab(initial.metadata.id);
    expect(after.blueprint.machines['server-01']).toBeDefined();
    expect(LabRecordSchema.safeParse(after).success).toBe(true);
    await repository.close();
    await deleteLabDatabase();
  });

  it('migrates the v1 Machine list to a schema-valid Lab Package and creates a default LAN', async () => {
    await deleteLabDatabase();

    const legacyDb = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('adlab-host-v1', 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        db.createObjectStore('labs', { keyPath: 'id' });
        db.createObjectStore('snapshots', { keyPath: 'key' });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });

    await new Promise<void>((resolve, reject) => {
      const transaction = legacyDb.transaction('labs', 'readwrite');
      transaction.objectStore('labs').put({
        id: 'ad-lab-default',
        name: 'Active Directory Lab',
        schemaVersion: 1,
        activeMachineId: 'server-02',
        machines: [
          { id: 'server-01', displayName: 'SERVER01', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'stopped', ownershipMode: 'legacy-isolated' },
          { id: 'server-02', displayName: 'SERVER02', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'running', ownershipMode: 'legacy-isolated' }
        ]
      });
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
    });
    legacyDb.close();

    const repository = new LabRepository();
    const migrated = await repository.loadOrCreateDefault();
    expect(LabRecordSchema.safeParse(migrated).success).toBe(true);
    expect(Object.keys(migrated.blueprint.machines)).toEqual(['server-01', 'server-02']);
    expect(migrated.runtimeState.machines['server-02'].powerState).toBe('running');
    expect(migrated.blueprint.networkSegments['segment-lan-01'].name).toBe('LAN01');
    expect(migrated.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].addresses[0])
      .toMatchObject({ address: '192.168.10.10', prefixLength: 24, origin: 'static' });
    expect('activeMachineId' in migrated).toBe(false);
    await repository.close();

    await deleteLabDatabase();
    const freshRepository = new LabRepository();
    const fresh = await freshRepository.loadOrCreateDefault();
    expect(LabRecordSchema.safeParse(fresh).success).toBe(true);
    expect(Object.keys(fresh.blueprint.machines)).toHaveLength(2);
    expect(fresh.blueprint.networkAttachments['attachment-server-02'].segmentId).toBe('segment-lan-01');
    await freshRepository.close();
    await deleteLabDatabase();
  });
});
