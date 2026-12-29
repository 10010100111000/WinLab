/* ADSI Edit (adsiedit.msc) — read-only directory browser for WinLab.
 * Uses the existing MMC shell and the authoritative Hosted Directory snapshot.
 * Standalone mode reads the existing WS.ad model. No parallel directory model is created.
 */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, I = WS.icons, F = WS.ui.f;
  const D = WS.directory, A = WS.ad;
  const title = 'ADSI Edit';
  const labels = {
    domainDNS: 'Domain-DNS', builtinDomain: 'Builtin-Domain', organizationalUnit: 'Organizational-Unit',
    container: 'Container', user: 'User', group: 'Group', computer: 'Computer',
    foreignSecurityPrincipal: 'Foreign-Security-Principal'
  };
  const kind = o => D && D.hosted() ? D.structuralClass(o) : o.type;
  const isContainer = o => ['domainDNS', 'builtinDomain', 'organizationalUnit', 'container'].includes(kind(o));
  const icon = o => ({
    domainDNS: I.domain, builtinDomain: I.builtin, organizationalUnit: I.ou, container: I.container,
    user: I.adUser, group: I.adGroup, computer: I.adComputer
  })[kind(o)] || I.folder;
  const text = value => value == null ? '' : String(value);
  const attrRows = o => {
    if (D && D.hosted()) {
      const rows = Object.entries(o.attributes || {}).map(([name, values]) => ({
        name, value: values.map(v => v && typeof v === 'object' && 'value' in v ? text(v.value) : text(v)).join('; ')
      }));
      rows.push({ name: 'objectClass', value: (o.objectClasses || []).join('; ') });
      const structural = D.structuralClass(o);
      const category = ({ user: 'Person', computer: 'Computer', group: 'Group',
        organizationalUnit: 'Organizational-Unit', container: 'Container' })[structural]
        || ((o.objectClasses || []).includes('domainDNS') ? 'Domain-DNS' : null);
      const marker = String(o.distinguishedName || '').search(/,DC=/i);
      const domainDn = marker >= 0 ? o.distinguishedName.slice(marker + 1)
        : /^DC=/i.test(o.distinguishedName || '') ? o.distinguishedName : '';
      if (category && domainDn) rows.push({ name: 'objectCategory',
        value: 'CN=' + category + ',CN=Schema,CN=Configuration,' + domainDn });
      rows.push({ name: 'distinguishedName', value: o.distinguishedName || '' });
      rows.push({ name: 'objectGUID', value: o.objectGuid || '' });
      if (o.objectSid) rows.push({ name: 'objectSid', value: o.objectSid });
      return rows.sort((a, b) => a.name.localeCompare(b.name));
    }
    const skip = new Set(['id', 'parentId', 'created', 'modified', 'password']);
    return Object.entries(o).filter(([name, value]) => !skip.has(name) && value != null && typeof value !== 'object')
      .map(([name, value]) => ({ name, value: text(value) }))
      .concat([{ name: 'distinguishedName', value: A.dn(o) }, { name: 'objectClass', value: kind(o) }])
      .sort((a, b) => a.name.localeCompare(b.name));
  };

  function properties(o) {
    const rows = attrRows(o);
    const list = WS.ui.listView({
      columns: [{ key: 'name', label: 'Attribute', width: 210 }, { key: 'value', label: 'Value', width: 470 }],
      rows: () => rows, getId: row => row.name, multi: false, sortKey: 'name',
      emptyText: 'No readable attributes.'
    });
    const frame = WS.ui.modal({ title: (o.rdnValue || o.name || 'Directory Object') + ' Properties', width: 760,
      className: 'w32-dlg adsiedit-properties', closeValue: null });
    frame.body.appendChild(h('div.w32.adsiedit-props',
      F.row('Name:', F.value(o.rdnValue || o.name || '')),
      F.row('Object class:', F.value((o.objectClasses || [kind(o)]).join(', '))),
      F.row('Distinguished name:', F.value(o.distinguishedName || A.dn(o))),
      o.objectGuid || o.id ? F.row('Object GUID / ID:', F.value(o.objectGuid || o.id)) : null,
      o.objectSid || o.sid ? F.row('Object SID:', F.value(o.objectSid || o.sid)) : null,
      list.el));
    frame.footer.append(F.button('Close', () => frame.close()));
    return frame.promise;
  }

  function launchHosted(opts = {}) {
    let mmc, snapshot = null, generation = 0, closed = false, loading = false;
    let message = 'Sign in with a domain account to browse the directory.';
    const rootId = 'adsiedit-root';
    const get = id => snapshot && snapshot.byId.get(id);
    const children = id => snapshot && snapshot.children.get(id) || [];
    const status = rows => snapshot
      ? (rows && rows.length ? rows.length + ' selected • ' : '') + 'Directory Revision ' + snapshot.revision + (loading ? ' • Refreshing…' : '')
      : message;
    const report = cause => WS.ui.msgbox({ title, icon: 'error', message: cause.message || String(cause), detail: cause.code || '' });
    function nodeFor(o) {
      return {
        id: o.id, label: o.rdnValue, icon: icon(o),
        expanded: kind(o) === 'domainDNS',
        children: () => children(o.id).filter(isContainer).map(nodeFor),
        properties: () => properties(o),
        view: () => viewFor(o)
      };
    }
    function viewFor(parent) {
      return {
        columns: [
          { key: 'rdnValue', label: 'Name', width: 230 },
          { key: 'class', label: 'Class', width: 190, value: o => (o.objectClasses || [kind(o)]).join(', ') },
          { key: 'distinguishedName', label: 'Distinguished Name', width: 430 }
        ],
        rows: () => children(parent.id),
        getId: o => o.id, icon, multi: false, sortKey: 'rdnValue',
        emptyText: 'This container has no visible child objects.',
        status, properties,
        onActivate: o => isContainer(o) ? mmc.select(o.id) : properties(o),
        itemLabel: o => o.rdnValue,
        menu: rows => rows.length ? [{ label: 'Properties', action: () => properties(rows[0]) }] : []
      };
    }
    function signIn() {
      const username = F.text({ value: 'Administrator' });
      const password = F.text({ password: true });
      WS.ui.dialog({ title: 'Connect to Active Directory', width: 420,
        content: h('div.w32', F.row('User name:', username), F.row('Password:', password)),
        buttons: [{ label: 'Connect', primary: true }, { label: 'Cancel', cancel: true }]
      }).then(async answer => {
        try { if (!closed && answer === 'Connect') await D.signIn(username.value, password.value); }
        catch (cause) { if (!closed) await report(cause); }
        finally { password.value = ''; }
        if (!closed) await refresh();
      });
    }
    async function refresh() {
      if (closed || loading) return;
      const run = ++generation;
      loading = true;
      mmc.refresh();
      try {
        const guard = D.captureIdentityGuard();
        const session = await D.session();
        guard();
        if (!session.authenticated) {
          snapshot = null;
          message = 'Sign in with a domain account to browse the directory.';
          return;
        }
        const forest = await D.forest();
        guard();
        const partitions = await D.partitions({ forestId: forest.result.id });
        guard();
        const loaded = await Promise.all(partitions.result.map(async partition => {
          const query = await D.searchAll({ partitionId: partition.id, scope: 'subtree', pageSize: 200 });
          guard();
          return { partition, query };
        }));
        guard();
        const revision = loaded[0]?.query.directoryRevision ?? partitions.directoryRevision;
        if (loaded.some(item => item.query.directoryRevision !== revision) || partitions.directoryRevision !== revision) {
          throw Object.assign(new Error('The directory changed while loading. Refresh again.'), { code: 'DIRECTORY_REVISION_CONFLICT' });
        }
        const ncs = [], byId = new Map(), childMap = new Map();
        for (const item of loaded) {
          const objects = item.query.objects;
          for (const object of objects) byId.set(object.id, object);
          const root = byId.get(item.partition.rootObjectId) || objects.find(o => !o.parentId);
          if (!root) continue;
          ncs.push({ id: item.partition.id, label: item.partition.namingContextDn, kind: item.partition.kind, rootId: root.id });
          for (const object of objects) {
            if (!object.parentId) continue;
            if (!childMap.has(object.parentId)) childMap.set(object.parentId, []);
            childMap.get(object.parentId).push(object);
          }
        }
        for (const rows of childMap.values()) rows.sort((a, b) => a.rdnValue.localeCompare(b.rdnValue));
        snapshot = { ncs, byId, children: childMap, revision, guard };
        message = ncs.length + ' naming context(s) loaded.';
      } catch (cause) {
        if (run === generation && !closed) { snapshot = null; message = (cause.code ? cause.code + ': ' : '') + cause.message; }
      } finally {
        if (run === generation && !closed) {
          loading = false;
          mmc.refresh();
          mmc.setStatus(status([]));
        }
      }
    }
    const ncNode = nc => ({
      id: 'nc:' + nc.id, label: nc.label, icon: I.domain, expanded: true,
      children: () => { const root = get(nc.rootId); return root ? children(root.id).filter(isContainer).map(nodeFor) : []; },
      properties: () => { const root = get(nc.rootId); if (root) return properties(root); },
      view: () => { const root = get(nc.rootId); return root ? viewFor(root) : { render: host => host.appendChild(F.note('Naming context is unavailable.')) }; }
    });
    mmc = WS.mmc.create({
      app: 'adsiedit', title, icon: I.adRoot, width: 1120, height: 700,
      select: rootId,
      nodes: () => [{
        id: rootId, label: title, icon: I.adRoot, expanded: true,
        children: () => snapshot ? snapshot.ncs.map(ncNode) : [],
        view: () => ({
          render: host => {
            const note = F.note(message);
            host.appendChild(h('div.w32.adsiedit-empty', h('h3', 'ADSI Edit'), note,
              F.button('Connect…', signIn), F.button('Refresh', refresh)));
            return { refresh: () => { note.textContent = message; } };
          }, status
        }),
        menu: () => [{ label: 'Connect…', action: signIn }, { label: 'Refresh', action: refresh }]
      }],
      fileMenu: () => [{ label: 'Connect…', action: signIn }, { label: 'Disconnect', action: () => D.signOut() }],
      onRefresh: refresh,
      onClose: () => { closed = true; ++generation; snapshot = null; unsubscribe(); }
    });
    mmc.win.body.classList.add('hosted-adsiedit');
    const unsubscribe = D.subscribe(() => { if (!loading) void refresh(); });
    mmc.win.adsiedit = { mmc, refresh };
    if (opts.onCreate) opts.onCreate(mmc.win.adsiedit);
    void refresh();
    return mmc.win;
  }

  function launchStandalone(opts = {}) {
    let mmc;
    const root = A.root();
    if (!root) {
      return WS.ui.msgbox({ title, icon: 'info', message: 'Install Active Directory Domain Services and promote this server before opening ADSI Edit.' });
    }
    const nodeFor = o => ({
      id: o.id, label: o.name, icon: icon(o), expanded: o.type === 'domainDNS',
      children: () => A.children(o.id, { advanced: true }).filter(A.isContainer).map(nodeFor),
      properties: () => properties(o), view: () => viewFor(o)
    });
    const viewFor = parent => ({
      columns: [
        { key: 'name', label: 'Name', width: 230 },
        { key: 'type', label: 'Class', width: 190, value: o => labels[o.type] || o.type },
        { key: 'dn', label: 'Distinguished Name', width: 430, value: o => A.dn(o) }
      ],
      rows: () => A.children(parent.id, { advanced: true }),
      getId: o => o.id, icon, multi: false, sortKey: 'name', properties,
      onActivate: o => A.isContainer(o) ? mmc.select(o.id) : properties(o),
      itemLabel: o => o.name, status: rows => rows.length + ' selected'
    });
    mmc = WS.mmc.create({
      app: 'adsiedit', title, icon: I.adRoot, width: 1120, height: 700,
      select: root.id, nodes: () => [nodeFor(root)],
      topics: ['ad'], onRefresh: () => mmc.refresh()
    });
    mmc.win.adsiedit = { mmc, refresh: () => mmc.refresh() };
    if (opts.onCreate) opts.onCreate(mmc.win.adsiedit);
    return mmc.win;
  }

  function launch(opts = {}) {
    return D && D.hosted() ? launchHosted(opts) : launchStandalone(opts);
  }
  WS.adsiedit = { launch };
  WS.apps.register({ id: 'adsiedit', name: title, icon: I.adRoot, launch,
    keywords: ['adsiedit', 'adsiedit.msc', 'ldap', 'directory', 'naming context'] });
})();
