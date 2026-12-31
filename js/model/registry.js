/* Thin desktop adapter to the machine-owned TypeScript RegistryEngine.
 * No registry state, DACL computation, or persistence exists in this file. */
(function () {
  'use strict';
  const WS = window.WS;
  const engine = WS.context.registryEngine;
  if (!engine) throw new Error('RegistryEngine is not attached to this machine desktop.');
  const SID = /^S-\d-(?:\d+-)+\d+$/i;
  const SYSTEM = 'S-1-5-18';
  const RIGHTS = ['QueryValues','SetValue','CreateSubKey','EnumerateSubKeys','Notify','CreateLink',
    'Delete','ReadControl','WriteDac','WriteOwner'];
  const rightSets = {
    FullControl: RIGHTS,
    ReadKey: ['QueryValues','EnumerateSubKeys','Notify','ReadControl'],
    WriteKey: ['SetValue','CreateSubKey','ReadControl']
  };
  function currentUserSid() {
    const identity = WS.fs?.currentIdentity?.();
    if (identity && SID.test(identity.principalSid || '')) return identity.principalSid;
    const session = WS.session || {};
    const sid = session.interactiveSid || session.interactivePrincipalSid ||
      session.interactiveIdentity?.sid || session.user?.sid;
    if (SID.test(sid || '')) return sid;
    const name = typeof session.user === 'string' ? session.user :
      (session.user?.name || session.user?.username || session.user?.samAccountName);
    if (!name) throw new Error('Cannot resolve the current interactive user SID for HKCU.');
    const sep = name.lastIndexOf('\\');
    const qualifier = sep >= 0 ? name.slice(0,sep) : '';
    const local = sep >= 0 ? name.slice(sep+1) : name;
    const computer = WS.sys?.name || WS.kvm?.machine?.()?.identity?.computerName || '';
    if (qualifier && qualifier !== '.' && qualifier.toUpperCase() !== computer.toUpperCase())
      throw new Error('The qualified interactive identity is not a local account.');
    const user = WS.sam?.user?.(local);
    if (user?.sid && SID.test(user.sid)) return user.sid;
    throw new Error('Cannot resolve the current interactive user SID for HKCU.');
  }
  function caller(opts) {
    // No implicit SYSTEM: every caller declares {user:true} (interactive
    // token) or {system:true} (explicit system context), never both/neither.
    if (!!opts?.user === !!opts?.system)
      throw new Error('Registry access requires an explicit caller context: {user:true} or {system:true}.');
    let userSid = null;
    try { userSid = currentUserSid(); } catch (e) {
      if (opts?.user) throw e;
    }
    if (opts?.system) return { subject: {principalSid:SYSTEM,tokenSids:[SYSTEM],
      groups:[{sid:SYSTEM,attributes:0x7}],integrityRid:16384}, userSid, view:opts?.view };
    const identity = WS.fs?.currentIdentity?.() || WS.session || {};
    const token = WS.sec.accessToken(identity);
    const principalSid = token?.principalSid;
    if (!principalSid || !Array.isArray(token.tokenSids))
      throw new Error('Registry access requires an authenticated process access token.');
    // Group attributes + integrity from the issued projection: the
    // host SRM decides deny-only/disabled/MIC from these facts.
    return { subject: {principalSid,tokenSids:token.tokenSids,denyOnlySids:token.denyOnlySids,
        groups:token.groups,integrityRid:token.integrityRid},
      userSid, view:opts?.view };
  }
  function changed() {
    WS.store?.emit?.('change:registry','registry');
    WS.store?.emit?.('change',['registry']);
  }
  function write(method, args) {
    const value = engine[method](...args);
    changed();
    return value;
  }
  const api = {
    types: Object.freeze(['REG_NONE','REG_SZ','REG_EXPAND_SZ','REG_BINARY','REG_DWORD',
      'REG_DWORD_BIG_ENDIAN','REG_LINK','REG_MULTI_SZ','REG_QWORD']),
    rights: Object.freeze(RIGHTS),rightSets,
    currentUserSid,
    initialize() {
      const alice = WS.sam?.user?.('alice'), bob = WS.sam?.user?.('bob');
      engine.initialize(WS.context.labId,{aliceSid:alice?.sid,bobSid:bob?.sid});
      changed();
    },
    resolve: (path,opts) => engine.resolve(path,caller(opts)),
    listHives: () => engine.listHives(),
    keyExists: (path,opts) => engine.keyExists(path,caller(opts)),
    getValue: (path,name='',opts) => engine.getValue(path,name,caller(opts)),
    listValues: (path,opts) => engine.listValues(path,caller(opts)),
    listSubKeys: (path,opts) => engine.listSubKeys(path,caller(opts)),
    createKey: (path,opts) => write('createKey',[path,caller(opts)]),
    setValue: (path,name,type,data,opts) => write('setValue',[path,name,type,
      type==='REG_QWORD' && typeof data==='number' ? String(data) : data,caller(opts)]),
    deleteValue: (path,name='',opts) => write('deleteValue',[path,name,caller(opts)]),
    deleteKey: (path,recursive=false,opts) => write('deleteKey',[path,recursive,caller(opts)]),
    getSecurity: (path,opts) => engine.getSecurity(path,caller(opts)),
    setSecurity: (path,security,opts) => write('setSecurity',[path,security,caller(opts)]),
    accessAllowed: (path,right,opts) => engine.accessAllowed(path,right,caller(opts)),
    snapshotValue: (path,name='',opts) => engine.snapshotValue(path,name,caller(opts)),
    restoreValue: (path,name,value,opts) => write('restoreValue',[path,name,value,caller(opts)]),
    exportReg: (path,opts) => WS.context.registryFile.exportReg(engine,path,caller(opts))
  };
  api.importReg = (text,opts) => {
    const result = WS.context.registryFile.importReg(engine,text,caller(opts));
    changed();return result;
  };
  WS.registry = Object.freeze(api);
})();
