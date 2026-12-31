import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../../machine/MachineKernel';
import { RegistryEngine, type RegistryCaller } from './RegistryEngine';
import { RIGHTS, SYSTEM, SYSTEM_SID, type RegistrySubject } from './RegistryAccess';
import { exportReg, importReg } from './RegistryRegFile';
const alice='S-1-5-21-100-200-300-1101';
const bob='S-1-5-21-100-200-300-1102';
const regular:RegistrySubject={principalSid:alice,tokenSids:[alice,'S-1-5-32-545','S-1-1-0','S-1-5-11']};
const user=(sid=alice):RegistryCaller=>({subject:{...regular,principalSid:sid,tokenSids:[sid,'S-1-5-32-545']},userSid:sid});
const admin=(denyOnly=false):RegistryCaller=>({
  subject:{principalSid:alice,tokenSids:[alice,'S-1-5-32-544','S-1-5-32-545'],
    denyOnlySids:denyOnly?['S-1-5-32-544']:[]},userSid:alice
});
const sys:RegistryCaller={subject:SYSTEM,userSid:null};
let seq=0;
function machine():MachineKernel{return new MachineKernel({
  id:'registry-m1-'+(++seq),kind:'windows-workstation',osProfileId:'windows-11-workstation',
  computerName:'WINLAB'
});}
describe('M1 RegistryEngine authority and handles',()=>{
  it('uses one machine-owned JSON state and survives a save/load cycle',()=>{
    const m=machine(),r=new RegistryEngine(m);
    r.setValue('HKLM\\Software\\Example','Count','REG_DWORD',7,sys);
    const persisted=m.exportConfiguration();
    expect(persisted.extensions['os.registry']).toBeDefined();
    expect(persisted.extensions['os.registry']).toMatchObject({version:2});
    r.dispose();
    const m2=machine();
    m2.loadConfiguration({...persisted,id:m2.id});
    const loaded=new RegistryEngine(m2);
    expect(loaded.getValue('HKLM\\Software\\Example','Count',sys)?.data).toBe(7);
    loaded.dispose();
  });
  it('treats names and value names case insensitively without reusing deleted key IDs',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKLM\\SOFTWARE\\Example','Name','REG_SZ','one',sys);
    expect(r.getValue('hklm\\software\\example','name',sys)?.data).toBe('one');
    const old=r.open('HKLM\\Software\\Example',RIGHTS.QueryValues,sys);
    r.deleteKey('HKLM\\Software\\Example',false,sys);
    r.setValue('HKLM\\Software\\Example','Name','REG_SZ','two',sys);
    expect(()=>r.queryHandle(old,'Name')).toThrow(/Invalid registry handle/);
    expect(r.getValue('HKLM\\Software\\Example','Name',sys)?.data).toBe('two');
    r.dispose();
  });
  it('enforces granted handle access independently of later DACL changes',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKLM\\SOFTWARE\\Demo','v','REG_SZ','x',sys);
    const readOnly=r.open('HKLM\\SOFTWARE\\Demo',RIGHTS.QueryValues,sys);
    expect(r.queryHandle(readOnly,'v')?.data).toBe('x');
    expect(()=>r.setHandle(readOnly,'v',{type:'REG_SZ',data:'bad'})).toThrow(/Access is denied/);
    r.setSecurity('HKLM\\SOFTWARE\\Demo',{aces:[]},sys);
    expect(r.queryHandle(readOnly,'v')?.data).toBe('x');
    r.close(readOnly);
    expect(()=>r.queryHandle(readOnly,'v')).toThrow(/Invalid registry handle/);
    r.dispose();
  });
  it('closes every handle on machine shutdown',async()=>{
    const m=machine(),r=new RegistryEngine(m);
    r.createKey('HKLM\\SOFTWARE\\Test',sys);
    const handle=r.open('HKLM\\SOFTWARE\\Test',RIGHTS.QueryValues,sys);
    await m.boot();await m.shutdown();
    expect(()=>r.queryHandle(handle)).toThrow(/Invalid registry handle/);
    r.dispose();
  });
  it('rejects a user write to machine keys until a DACL explicitly grants SetValue',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKLM\\SOFTWARE\\Test','Value','REG_SZ','old',sys);
    expect(r.getValue('HKLM\\SOFTWARE\\Test','Value',user())?.data).toBe('old');
    expect(()=>r.setValue('HKLM\\SOFTWARE\\Test','Value','REG_SZ','bad',user())).toThrow(/Access is denied/);
    r.setSecurity('HKLM\\SOFTWARE\\Test',{aces:[{sid:alice,type:'allow',rights:['SetValue']},{sid:SYSTEM_SID,type:'allow',rights:['FullControl']}]},sys);
    r.setValue('HKLM\\SOFTWARE\\Test','Value','REG_SZ','new',user());
    expect(r.getValue('HKLM\\SOFTWARE\\Test','Value',sys)?.data).toBe('new');
    expect(()=>r.createKey('HKLM\\SOFTWARE\\Test\\DeniedChild',user())).toThrow(/Access is denied/);
    const denied=r.getAudit().filter(a=>a.action==='setValue' && !a.ok);
    expect(denied).toHaveLength(1);
    r.dispose();
  });
  it('honors deny-only group attributes during DACL authorization',()=>{
    const r=new RegistryEngine(machine());
    r.createKey('HKLM\\SOFTWARE\\AdminOnly',sys);
    r.setSecurity('HKLM\\SOFTWARE\\AdminOnly',{protected:true,aces:[{
      sid:'S-1-5-32-544',type:'allow',rights:['SetValue']}]},sys);
    expect(r.accessAllowed('HKLM\\SOFTWARE\\AdminOnly','SetValue',admin())).toBe(true);
    expect(r.accessAllowed('HKLM\\SOFTWARE\\AdminOnly','SetValue',admin(true))).toBe(false);
    r.dispose();
  });
  it('stops ACE inheritance at a protected ancestor',()=>{
    const r=new RegistryEngine(machine());
    const p='HKLM\\SOFTWARE\\Inheritance',c=p+'\\Protected',g=c+'\\Child';
    r.createKey(g,sys);
    r.setSecurity(p,{aces:[{sid:alice,type:'allow',rights:['SetValue']},{sid:SYSTEM_SID,type:'allow',rights:['FullControl']}]},sys);
    expect(r.accessAllowed(g,'SetValue',user())).toBe(true);
    r.setSecurity(c,{protected:true,aces:[]},sys);
    expect(r.accessAllowed(g,'SetValue',user())).toBe(false);
    r.dispose();
  });
  it('rejects malformed data before creating any ancestor',()=>{
    const r=new RegistryEngine(machine());
    const p='HKLM\\SOFTWARE\\NeverCreated\\Child';
    expect(()=>r.setValue(p,'Bad','REG_DWORD',-1,sys)).toThrow(/Invalid DWORD/);
    expect(r.keyExists(p,sys)).toBe(false);
    expect(()=>r.setValue(p,'Big','REG_QWORD','18446744073709551616',sys)).toThrow(/Invalid QWORD/);
    expect(r.keyExists('HKLM\\SOFTWARE\\NeverCreated',sys)).toBe(false);
    r.dispose();
  });
  it('keeps per-user HKCU hives separate from the machine hive',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKCU\\Software\\Theme','Color','REG_SZ','blue',user(alice));
    r.setValue('HKCU\\Software\\Theme','Color','REG_SZ','red',user(bob));
    expect(r.getValue('HKU\\'+alice+'\\Software\\Theme','Color',sys)?.data).toBe('blue');
    expect(r.getValue('HKCU\\Software\\Theme','Color',user(bob))?.data).toBe('red');
    expect(r.listSubKeys('HKU',sys)).toEqual([alice,bob]);
    r.dispose();
  });
  it('provides a merged HKCR view with per-user values winning',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKLM\\SOFTWARE\\Classes\\WinLab.Demo','Value','REG_SZ','machine',sys);
    r.setValue('HKU\\'+alice+'\\SOFTWARE\\Classes\\WinLab.Demo','Value','REG_SZ','user',sys);
    expect(r.getValue('HKCR\\WinLab.Demo','Value',user(alice))?.data).toBe('user');
    expect(r.listValues('HKCR\\WinLab.Demo',user(alice))[0].data).toBe('user');
    r.dispose();
  });
  it('resolves the 32-bit SOFTWARE view without overwriting the native view',()=>{
    const r=new RegistryEngine(machine());
    r.setValue('HKLM\\SOFTWARE\\View','Name','REG_SZ','native',sys);
    r.setValue('HKLM\\SOFTWARE\\View','Name','REG_SZ','wow',{...sys,view:32});
    expect(r.getValue('HKLM\\SOFTWARE\\View','Name',sys)?.data).toBe('native');
    expect(r.getValue('HKLM\\SOFTWARE\\WOW6432Node\\View','Name',sys)?.data).toBe('wow');
    r.dispose();
  });
  it('migrates the old flat map once and never keeps a second state',()=>{
    const m=machine();
    m.setExtensionState('os.registry',{
      machine:{'software\\old':{path:'SOFTWARE\\Old',values:{a:{name:'A',type:'REG_DWORD',data:8}}}},
      users:{},audit:[],seeded:true
    });
    const r=new RegistryEngine(m);
    expect(r.getValue('HKLM\\SOFTWARE\\Old','A',sys)?.data).toBe(8);
    expect(m.getExtensionState<{version:number}>('os.registry')?.version).toBe(2);
    r.deleteValue('HKLM\\SOFTWARE\\Old','A',sys);
    r.dispose();
    const again=new RegistryEngine(m);
    expect(again.getValue('HKLM\\SOFTWARE\\Old','A',sys)).toBe(null);
    again.dispose();
  });
  it('initializes only once and does not re-create deleted protected keys or values',()=>{
    const r=new RegistryEngine(machine());
    r.initialize();
    expect(r.getValue('HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa','RunAsPPL',sys)?.data).toBe(0);
    r.deleteValue('HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa','RunAsPPL',sys);
    r.deleteKey('HKLM\\SAM',true,sys);
    r.initialize();
    expect(r.getValue('HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa','RunAsPPL',sys)).toBe(null);
    expect(r.keyExists('HKLM\\SAM',sys)).toBe(false);
    r.dispose();
  });
  it('supports .reg export/import as merge, preserving unrelated values',()=>{
    const r=new RegistryEngine(machine());
    const p='HKU\\'+alice+'\\Software\\Fixture';
    r.setValue(p,'Name','REG_SZ','Blue',sys);
    r.setValue(p,'Count','REG_DWORD',10,sys);
    r.setValue(p,'Env','REG_EXPAND_SZ','%TEMP%\\log',sys);
    const file=exportReg(r,p,sys);
    r.setValue(p,'Name','REG_SZ','Orange',sys);
    r.setValue(p,'Extra','REG_SZ','keep',sys);
    expect(importReg(r,file,sys)).toBe(3);
    expect(r.getValue(p,'Name',sys)?.data).toBe('Blue');
    expect(r.getValue(p,'Extra',sys)?.data).toBe('keep');
    r.dispose();
  });
  it('does not interpret a key path as an implicit SYSTEM bypass',()=>{
    const r=new RegistryEngine(machine());
    r.initialize();
    const p='HKLM\\SAM';
    expect(()=>r.open(p,RIGHTS.QueryValues,user())).toThrow(/Access is denied/);
    expect(r.open(p,RIGHTS.QueryValues,sys)).toBeGreaterThan(0);
    r.dispose();
  });
});
