import { RegistryEngine, type RegistryCaller } from './RegistryEngine';
import type { RegistryValue } from './RegistryValue';
const HIVE_LONG: Record<string,string> = {
  HKLM:'HKEY_LOCAL_MACHINE', HKCU:'HKEY_CURRENT_USER', HKU:'HKEY_USERS',
  HKCR:'HKEY_CLASSES_ROOT', HKCC:'HKEY_CURRENT_CONFIG'
};
const escape = (s:string) => s.replace(/\\/g,'\\\\').replace(/"/g,'\\"');
function utf16(s:string):number[] {
  const bytes:number[]=[];
  for (let i=0;i<s.length;i++) { const n=s.charCodeAt(i); bytes.push(n&255,n>>8); }
  return [...bytes,0,0];
}
const hex=(a:number[])=>a.map(n=>n.toString(16).padStart(2,'0')).join(',');
function encode(v:{name:string;type:string;data:unknown}):string {
  const name=v.name?'"'+escape(v.name)+'"':'@';
  switch(v.type){
    case 'REG_SZ':return name+'="'+escape(String(v.data))+'"';
    case 'REG_DWORD':return name+'=dword:'+Number(v.data).toString(16).padStart(8,'0');
    case 'REG_EXPAND_SZ':return name+'=hex(2):'+hex(utf16(String(v.data)));
    case 'REG_MULTI_SZ':return name+'=hex(7):'+hex(utf16((v.data as string[]).join('\0')+'\0'));
    case 'REG_QWORD':{
      let n=BigInt(v.data as string),bytes:number[]=[];
      for(let i=0;i<8;i++){bytes.push(Number(n&255n));n>>=8n;}
      return name+'=hex(b):'+hex(bytes);
    }
    case 'REG_BINARY':return name+'=hex:'+hex(v.data as number[]);
    default: return name+'=hex(0):';
  }
}
export function exportReg(engine:RegistryEngine,path:string,caller:RegistryCaller):string {
  const ref=engine.resolve(path,caller);
  const lines=['Windows Registry Editor Version 5.00',''];
  const visit=(display:string,p:string)=>{
    lines.push('['+display+']');
    for(const v of engine.listValues(p,caller))lines.push(encode(v));
    lines.push('');
    for(const name of engine.listSubKeys(p,caller))visit(display+'\\'+name,p+'\\'+name);
  };
  // HKU includes a SID under its predefined root. The namespace removes
  // it for hive lookup, but the .reg header must preserve the full path.
  const segments = path.trim().replace(/^\\+|\\+$/g,'').split('\\');
  const tail = segments.slice(1).join('\\');
  visit(HIVE_LONG[ref.hive]+(tail?'\\'+tail:''),path);
  return lines.join('\r\n');
}
const unescape=(s:string)=>s.replace(/\\(.)/g,'$1');
export function importReg(engine:RegistryEngine,text:string,caller:RegistryCaller):number {
  let key:string|null=null,count=0;
  for(const raw of text.replace(/\\\r?\n\s*/g,'').split(/\r?\n/)){
    const line=raw.trim();
    if(!line||line.startsWith(';')||/^(Windows Registry Editor|REGEDIT4)/i.test(line))continue;
    const section=/^\[(.+)\]$/.exec(line);
    if(section){key=section[1];engine.createKey(key,caller);continue;}
    if(!key)continue;
    const match=/^(@|"(?:\\.|[^"\\])*")\s*=\s*(.*)$/.exec(line);
    if(!match)throw new TypeError('Malformed registry file entry: '+line);
    const name=match[1]==='@'?'':unescape(match[1].slice(1,-1));
    const rhs=match[2].trim();
    let type:RegistryValue['type'],data:RegistryValue['data'];
    if(rhs.startsWith('"')){
      type='REG_SZ';const last=rhs.lastIndexOf('"');
      if(last===0)throw new TypeError('Invalid registry string');
      data=unescape(rhs.slice(1,last));
    }else if(/^dword:[0-9a-f]{1,8}$/i.test(rhs)){
      type='REG_DWORD';data=parseInt(rhs.slice(6),16);
    }else{
      const found=/^hex(?:\(([0-9a-f]+)\))?:(.*)$/i.exec(rhs);
      if(!found)throw new TypeError('Unsupported .reg value');
      const bytes=found[2]?found[2].split(',').map(s=>{
        if(!/^[0-9a-f]{2}$/i.test(s.trim()))throw new TypeError('Invalid registry hex byte');
        return parseInt(s.trim(),16);
      }):[];
      const kind=(found[1]||'').toLowerCase();
      const u16=()=>{
        if(bytes.length%2)throw new TypeError('Invalid UTF-16 registry data');
        let s='';for(let i=0;i<bytes.length;i+=2)s+=String.fromCharCode(bytes[i]|(bytes[i+1]<<8));
        return s.replace(/\0+$/,'');
      };
      if(kind==='2'){type='REG_EXPAND_SZ';data=u16();}
      else if(kind==='7'){type='REG_MULTI_SZ';data=u16().split('\0').filter(Boolean);}
      else if(kind==='b'){
        if(bytes.length!==8)throw new TypeError('Invalid QWORD length');
        let n=0n;bytes.forEach((b,i)=>{n|=BigInt(b)<<BigInt(8*i);});
        type='REG_QWORD';data=n.toString();
      }else if(kind===''||kind==='0'){type=kind==='0'?'REG_NONE':'REG_BINARY';data=bytes;}
      else throw new TypeError('Unsupported .reg hex type');
    }
    engine.setValue(key,name,type,data,caller);count++;
  }
  return count;
}
