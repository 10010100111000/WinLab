import { decodeRpc, encodeRpc, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';
import { RPC_C_AUTHN_NETLOGON, RPC_AUTH_LEVEL } from './RpcProtectedWire';

// MS-NRPC 2.2.1.3.1. Outgoing requests use the A, B, C and E name
// forms (0x17), matching the specification's published NTDEV/NASKO
// wire example. DNS names are RFC 1035 label-encoded UTF-8, not NDR strings.
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
const view=(b:Uint8Array)=>new DataView(b.buffer,b.byteOffset,b.byteLength);
const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
const FLAGS={NETBIOS_DOMAIN:0x01,NETBIOS_COMPUTER:0x02,DNS_DOMAIN:0x04,DNS_HOST:0x08,UTF8_COMPUTER:0x10} as const;
export interface NetlogonBindNames {
  netbiosDomainName:string;
  netbiosComputerName:string;
  dnsDomainName:string;
  dnsHostName?:string;
}
function oem(value:string):Uint8Array{
  check(value.length>0&&value.length<=15&&/^[\x20-\x7e]+$/.test(value)&&!value.includes('\0'),'Invalid bounded OEM NetBIOS name.');
  return encoder.encode(value+'\0');
}
function dnsName(value:string):Uint8Array{
  check(value.length>0&&value.length<=253&&!value.startsWith('.')&&!value.endsWith('.'),'Invalid DNS name.');
  const parts=value.split('.');
  const chunks=parts.map(label=>{
    const bytes=encoder.encode(label);
    check(bytes.length>0&&bytes.length<=63&&!label.includes('\0'),'Invalid DNS label.');
    return Uint8Array.of(bytes.length,...bytes);
  });
  const size=chunks.reduce((n,p)=>n+p.length,1);
  check(size<=255,'DNS name exceeds 255 wire bytes.');
  const result=new Uint8Array(size);let offset=0;
  for(const chunk of chunks){result.set(chunk,offset);offset+=chunk.length;}
  result[offset]=0;return result;
}
function readOem(data:Uint8Array,offset:number):{value:string;next:number}{
  const end=data.indexOf(0,offset);
  check(end>offset&&end-offset<=15,'Invalid OEM string in NL_AUTH_MESSAGE.');
  const bytes=data.slice(offset,end);
  check(bytes.every(b=>b>=0x20&&b<=0x7e),'Unsupported OEM character.');
  return {value:String.fromCharCode(...bytes),next:end+1};
}
function readDns(data:Uint8Array,offset:number):{value:string;next:number}{
  const labels:string[]=[];let cursor=offset,next=-1,total=1;const visited=new Set<number>();
  while(true){
    check(cursor>=8&&cursor<data.length&&!visited.has(cursor),'Invalid compressed DNS name.');
    visited.add(cursor);const length=data[cursor++];
    if(length===0)return {value:labels.join('.'),next:next<0?cursor:next};
    if((length&0xc0)===0xc0){
      check(cursor<data.length,'Truncated DNS compression pointer.');
      const pointer=((length&0x3f)<<8)|data[cursor++];
      check(pointer>=8&&pointer<cursor-2,'DNS compression pointer must reference prior token data.');
      if(next<0)next=cursor;cursor=pointer;continue;
    }
    check((length&0xc0)===0&&length<=63&&cursor+length<=data.length,'Invalid DNS label length.');
    const label=decoder.decode(data.slice(cursor,cursor+length));
    check(label.length>0&&!label.includes('.')&&!label.includes('\0'),'Invalid DNS label text.');
    labels.push(label);cursor+=length;total+=length+1;check(total<=255,'DNS name exceeds 255 bytes.');
  }
}
export function encodeNlAuthRequest(names:NetlogonBindNames):Uint8Array{
  if(names.dnsHostName){
    check(names.dnsHostName.split('.')[0].toLowerCase()===names.netbiosComputerName.toLowerCase(),
      'DNS host and NetBIOS computer names disagree.');
    check(names.dnsHostName.toLowerCase().endsWith('.'+names.dnsDomainName.toLowerCase()),
      'DNS host name is outside the requested domain.');
  }
  const parts=[oem(names.netbiosDomainName),oem(names.netbiosComputerName),dnsName(names.dnsDomainName)];
  let flags=FLAGS.NETBIOS_DOMAIN|FLAGS.NETBIOS_COMPUTER|FLAGS.DNS_DOMAIN|FLAGS.UTF8_COMPUTER;
  if(names.dnsHostName){parts.push(dnsName(names.dnsHostName));flags|=FLAGS.DNS_HOST;}
  parts.push(dnsName(names.netbiosComputerName));
  const size=parts.reduce((n,p)=>n+p.length,8);
  check(size<=512,'NL_AUTH_MESSAGE exceeds bounded token size.');
  const token=new Uint8Array(size);view(token).setUint32(0,0,true);view(token).setUint32(4,flags,true);
  let offset=8;for(const part of parts){token.set(part,offset);offset+=part.length;}return token;
}
export function decodeNlAuthRequest(token:Uint8Array):NetlogonBindNames{
  check(token.length>=12&&token.length<=512&&view(token).getUint32(0,true)===0,'Unsupported NL_AUTH_MESSAGE request.');
  const flags=view(token).getUint32(4,true),known=flags&0x1f;
  const hasDomain=(known&(FLAGS.NETBIOS_DOMAIN|FLAGS.DNS_DOMAIN))!==0;
  const hasComputer=(known&(FLAGS.NETBIOS_COMPUTER|FLAGS.DNS_HOST|FLAGS.UTF8_COMPUTER))!==0;
  check(hasDomain&&hasComputer,'NL_AUTH_MESSAGE must contain a domain and computer name.');
  let cursor=8,netbiosDomainName='',netbiosComputerName='',dnsDomainName='',dnsHostName='';
  if(known&FLAGS.NETBIOS_DOMAIN){const x=readOem(token,cursor);netbiosDomainName=x.value;cursor=x.next;}
  if(known&FLAGS.NETBIOS_COMPUTER){const x=readOem(token,cursor);netbiosComputerName=x.value;cursor=x.next;}
  if(known&FLAGS.DNS_DOMAIN){const x=readDns(token,cursor);dnsDomainName=x.value;cursor=x.next;}
  if(known&FLAGS.DNS_HOST){const x=readDns(token,cursor);dnsHostName=x.value;cursor=x.next;}
  if(known&FLAGS.UTF8_COMPUTER){
    const x=readDns(token,cursor);
    if(netbiosComputerName)check(x.value.toLowerCase()===netbiosComputerName.toLowerCase(),'NetBIOS and UTF-8 computer names disagree.');
    else netbiosComputerName=x.value;
    cursor=x.next;
  }
  // Unknown flag bits are ignored on receipt as required by MS-NRPC; the
  // corresponding unknown buffer layout cannot be interpreted by this subset.
  if((flags&~0x1f)===0)check(cursor===token.length,'Unexpected trailing NL_AUTH_MESSAGE data.');
  check(netbiosDomainName||dnsDomainName,'Missing domain name.');
  check(netbiosComputerName||dnsHostName,'Missing computer name.');
  if(dnsHostName&&netbiosComputerName)check(dnsHostName.split('.')[0].toLowerCase()===netbiosComputerName.toLowerCase(),
    'DNS host and NetBIOS computer names disagree.');
  if(dnsHostName&&dnsDomainName)check(dnsHostName.toLowerCase().endsWith('.'+dnsDomainName.toLowerCase()),
    'DNS host name is outside the NetBIOS domain DNS suffix.');
  return {netbiosDomainName,netbiosComputerName,dnsDomainName,...(dnsHostName?{dnsHostName}:{})};
}
export function encodeNlAuthResponse():Uint8Array{
  // MessageType=1, Flags=0, one NUL byte, padded to 12 bytes.
  return Uint8Array.of(1,0,0,0,0,0,0,0,0,0,0,0);
}
export function verifyNlAuthResponse(token:Uint8Array):void{
  check(token.length===12&&view(token).getUint32(0,true)===1&&view(token).getUint32(4,true)===0&&
    token.subarray(8).every(b=>b===0),'Invalid NL_AUTH_MESSAGE response.');
}
export type BindPdu=Extract<RpcPdu,{type:'bind'|'bind_ack'}>;
export interface SecureBind {pdu:BindPdu;authContextId:number;token:Uint8Array}
export function hasRpcAuthTrailer(packet:Uint8Array):boolean{
  return packet.length>=16&&view(packet).getUint16(10,true)>0;
}
export function encodeSecureBind(pdu:BindPdu,authContextId:number,token:Uint8Array):Uint8Array{
  check(Number.isInteger(authContextId)&&authContextId>=0&&authContextId<=0xffffffff&&token.length>0&&token.length<=512,'Invalid secure bind context.');
  const plain=encodeRpc(pdu),pad=(16-(plain.length%16))%16,offset=plain.length+pad;
  const out=new Uint8Array(offset+8+token.length);
  check(out.length<=RPC_MAX_FRAGMENT,'Secure bind exceeds fragment limit.');
  out.set(plain);const v=view(out);v.setUint16(8,out.length,true);v.setUint16(10,token.length,true);
  out.set([RPC_C_AUTHN_NETLOGON,RPC_AUTH_LEVEL.privacy,pad,0],offset);v.setUint32(offset+4,authContextId,true);
  out.set(token,offset+8);return out;
}
export function decodeSecureBind(packet:Uint8Array):SecureBind{
  check(packet.length>=40&&packet.length<=RPC_MAX_FRAGMENT,'Invalid secure bind length.');
  const v=view(packet),authLength=v.getUint16(10,true),offset=packet.length-authLength-8;
  check((packet[2]===11||packet[2]===12)&&v.getUint16(8,true)===packet.length&&
    authLength>0&&authLength<=512&&offset>=16&&offset%16===0,'Invalid bind authentication trailer bounds.');
  const pad=packet[offset+2];
  check(packet[offset]===RPC_C_AUTHN_NETLOGON&&packet[offset+1]===RPC_AUTH_LEVEL.privacy&&pad<=15&&offset-pad>=16,'Expected Netlogon RPC Privacy.');
  const plain=packet.slice(0,offset-pad);const h=view(plain);h.setUint16(8,plain.length,true);h.setUint16(10,0,true);
  const pdu=decodeRpc(plain);check(pdu.type==='bind'||pdu.type==='bind_ack','Invalid authenticated bind PDU.');
  return {pdu,authContextId:v.getUint32(offset+4,true),token:packet.slice(offset+8)};
}
