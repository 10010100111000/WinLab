import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../js/model/registry.js', import.meta.url), 'utf8');
const alice = 'S-1-5-21-100-200-300-1101';
function loadRegistry() {
  const calls = [], events = [];
  const engine = new Proxy({}, { get(_target,method) {
    if (method === 'initialize') return (...args) => { calls.push({method,args}); };
    if (method === 'listHives') return () => ['HKEY_LOCAL_MACHINE','HKEY_USERS'];
    return (...args) => { calls.push({method,args}); return method==='getValue'
      ? {name:'Value',type:'REG_SZ',data:'real-engine-result'} : true; };
  }});
  const WS = {
    context: { registryEngine: engine, labId:'windows-registry', registryFile:{
      exportReg: (...args)=>{ calls.push({method:'exportReg',args});return 'REGFILE'; },
      importReg: (...args)=>{ calls.push({method:'importReg',args});return 3; }
    } },
    session: { user: { sid:alice } },
    // The desktop only forwards the host-issued token view; it never
    // synthesizes token SIDs itself (M4 TokenManager authority).
    sec: { accessToken: identity => identity?.uac?.currentToken ?? null },
    fs: { currentIdentity: () => ({
      principalSid:alice,
      uac:{ currentToken:{ principalSid:alice,tokenSids:[alice,'S-1-5-32-545'],denyOnlySids:[] } }
    }) },
    sam: { user: name => name === 'alice' ? {sid:alice}
      : name === 'bob' ? {sid:'S-1-5-21-100-200-300-1102'} : null },
    store: { emit:(...a)=>events.push(a) }
  };
  vm.runInNewContext(source, { window:{WS} }, {filename:'registry.js'});
  return {WS,engine,calls,events,registry:WS.registry};
}

test('desktop registry is only an adapter; typed values come from the injected machine engine',()=>{
  const {registry,calls}=loadRegistry();
  assert.deepEqual(registry.getValue('HKLM\\Software\\Example','Value',{system:true}),{
    name:'Value',type:'REG_SZ',data:'real-engine-result'
  });
  assert.equal(calls.at(-1).method,'getValue');
  assert.equal(calls.at(-1).args[2].subject.principalSid,'S-1-5-18');
});
test('interactive callers use their existing token and never synthesize elevated groups',()=>{
  const {registry,calls}=loadRegistry();
  registry.getValue('HKLM\\SOFTWARE\\Example','Value',{user:true});
  const ctx=calls.at(-1).args[2];
  assert.equal(ctx.subject.principalSid,alice);
  assert.deepEqual(Array.from(ctx.subject.tokenSids),[alice,'S-1-5-32-545']);
  assert.ok(!ctx.subject.tokenSids.includes('S-1-5-32-544'));
});
test('missing interactive tokens are rejected rather than silently running as SYSTEM',()=>{
  const {WS,registry,calls}=loadRegistry();
  WS.fs.currentIdentity=()=>({principalSid:alice});
  assert.throws(()=>registry.getValue('HKLM\\SOFTWARE\\Example','Value',{user:true}),/authenticated process access token/);
  assert.equal(calls.filter(c=>c.method==='getValue').length,0);
});
test('registry mutations go to the engine once, and notify the desktop without a second write',()=>{
  const {registry,calls,events}=loadRegistry();
  registry.setValue('HKLM\\SOFTWARE\\Example','Value','REG_SZ','data',{user:true});
  assert.equal(calls.filter(c=>c.method==='setValue').length,1);
  assert.equal(events.filter(e=>e[0]==='change:registry').length,1);
});
test('boot initialization passes the Lab 08 SIDs to machine-owned fixtures',()=>{
  const {registry,calls}=loadRegistry();
  registry.initialize();
  const {method,args}=calls.find(c=>c.method==='initialize');
  assert.equal(method,'initialize');
  assert.equal(args[0],'windows-registry');
  assert.equal(args[1].aliceSid,alice);
});
test('registry file import and export call the injected file serializer, never a JS database',()=>{
  const {registry,calls}=loadRegistry();
  assert.equal(registry.exportReg('HKLM\\SOFTWARE',{user:true}),'REGFILE');
  assert.equal(registry.importReg('REGFILE',{user:true}),3);
  assert.equal(calls.filter(c=>c.method==='exportReg').length,1);
  assert.equal(calls.filter(c=>c.method==='importReg').length,1);
});
test('HKCU resolves from the active process identity, not an invented SYSTEM account',()=>{
  const {registry,WS}=loadRegistry();
  assert.equal(registry.currentUserSid(),alice);
  WS.session.user={sid:'S-1-5-21-100-200-300-1102'};
  WS.fs.currentIdentity=()=>({principalSid:'S-1-5-21-100-200-300-1102',tokenSids:[]});
  assert.equal(registry.currentUserSid(),'S-1-5-21-100-200-300-1102');
});

test('calls without an explicit caller context are rejected, never defaulted to SYSTEM',()=>{
  const {registry,calls}=loadRegistry();
  assert.throws(()=>registry.getValue('HKLM\\SOFTWARE\\Example','Value'),/explicit caller context/);
  assert.throws(()=>registry.setValue('HKLM\\SOFTWARE\\Example','Value','REG_SZ','x'),/explicit caller context/);
  assert.throws(()=>registry.getValue('HKLM\\SOFTWARE\\Example','Value',{user:true,system:true}),/explicit caller context/);
  assert.throws(()=>registry.snapshotValue('HKLM\\SOFTWARE\\Example','Value'),/explicit caller context/);
  assert.equal(calls.length,0);
});
