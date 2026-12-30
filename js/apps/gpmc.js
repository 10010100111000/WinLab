/* Group Policy Management console (gpmc.msc), backed by Directory and SYSVOL.
 * Presentation follows the real console: scope tree on the left
 * (Forest -> Domains -> domain -> OUs, plus the Group Policy Objects
 * container), tabbed result pane on the right, operations on context
 * menus / the Actions pane. All data comes from WS.directory. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, U = WS.util, I = WS.icons, F = WS.ui.f, G = WS.gpo;
  const TITLE = 'Group Policy Management';
  /* Scoped presentation fixes for this console window only (MMC density,
     light-blue selection, real checkbox, tab/action-pane overflow). */
  if (!document.getElementById('gpmc-scoped-style')) {
    const style = document.createElement('style');
    style.id = 'gpmc-scoped-style';
    style.textContent = [
      '.gpmc-domain-window{color-scheme:light}',
      '.gpmc-domain-window .mmc{font-size:12px;line-height:1.3}',
      '.gpmc-domain-window .tv-row{height:19px;min-width:0}',
      '.gpmc-domain-window .lv-row{height:20px}',
      '.gpmc-domain-window .tv-row.sel,.gpmc-domain-window .lv-row.sel{background:#cce8ff;border-color:#99d1ff}',
      '.gpmc-domain-window .gpmc-head{padding:6px 10px 4px;font-size:15px}',
      '.gpmc-domain-window .gpmc-tabs{overflow-x:auto;overflow-y:hidden;flex-wrap:nowrap;scrollbar-width:thin;padding:0 6px}',
      '.gpmc-domain-window .gpmc-tab{flex:none;white-space:nowrap;padding:3px 9px}',
      '.gpmc-domain-window .gpmc-tabbody{padding:8px 10px}',
      '.gpmc-domain-window .gpmc-list .lv-hc.fill{display:none}',
      '.gpmc-domain-window .act-item{height:auto;min-height:22px}',
      '.gpmc-domain-window .act-lbl,.gpmc-domain-window .act-title{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
      '.gpmc-domain-window .chk{gap:5px;margin:3px 0}',
      '.gpmc-domain-window .chk input[type=checkbox]{appearance:none;-webkit-appearance:none;width:13px;height:13px;flex:none;margin:0;border:1px solid #6b6b6b;border-radius:2px;background:#fff;cursor:default}',
      '.gpmc-domain-window .chk input[type=checkbox]:checked{background-color:#0067c0;border-color:#0067c0;background-image:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 10 10%27%3E%3Cpath d=%27M1.5 5.5L4 8L8.5 2%27 fill=%27none%27 stroke=%27white%27 stroke-width=%271.8%27/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:center;background-size:10px}',
      '.gpmc-domain-window .gpmc-namecell{display:flex;align-items:center;gap:5px;min-width:0}',
      '.gpmc-domain-window .gpmc-namecell svg{width:16px;height:16px;flex:none}',
      '.gpmc-domain-window .gpmc-namecell span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '.gpmc-domain-window .gpmc-delbtns{display:flex;gap:6px;margin:8px 0 2px}'
    ].join('\n');
    document.head.appendChild(style);
  }
  const ICON = { gpmc: I.gpmc, gpo: I.gpo };
  const field = (name, control) => {
    const el = control.input || control;
    el.dataset.field = name;
    el.setAttribute('aria-label', name);
    return control;
  };
  const error = result => WS.ui.msgbox({ title: TITLE, icon: 'error', message: result.error || result.message, detail: result.detail });
  const ask = (message, o = {}) => WS.ui.msgbox({ title: o.title || TITLE, icon: o.icon || 'question',
    message, detail: o.detail, buttons: o.buttons || ['OK', 'Cancel'] });

  function formDialog(o) {
    const frame = WS.ui.modal({ title: o.title, width: o.width || 420, className: 'w32-dlg gpmc-dlg', closeValue: null });
    frame.body.appendChild(h('div.w32', o.content));
    let busy = false;
    const submit = async () => {
      if (busy) return;
      busy = true;
      try {
        const r = await o.submit();
        if (r && r.ok === false) await error(r);
        else if (r !== false) frame.close(r || true);
      } catch (cause) { await error(cause); }
      finally { busy = false; }
    };
    frame.footer.append(h('button.btn.primary', { onClick: submit }, o.okLabel || 'OK'), h('button.btn', { onClick: () => frame.close(null) }, 'Cancel'));
    if (!o.explicitConfirm) frame.onEnter = e => { if (!(e && e.target && e.target.tagName === 'TEXTAREA')) submit(); };
    frame.onEscape = () => frame.close(null);
    if (o.onCreate) o.onCreate(frame);
    WS.ui.focusFirst(frame);
    return frame.promise;
  }

  /* Tabbed result pane, like the real GPMC right-hand side. */
  function tabPane(title, icon, tabs) {
    const body = h('div.gpmc-tabbody');
    const bar = h('div.gpmc-tabs');
    let current = -1;
    const show = i => {
      if (i === current) return;
      current = i;
      [...bar.children].forEach((b, j) => b.classList.toggle('sel', j === i));
      U.clear(body);
      const node = tabs[i].render();
      if (node) body.appendChild(node);
    };
    tabs.forEach((t, i) => bar.appendChild(h('div.gpmc-tab', { onClick: () => show(i) }, t.label)));
    const root = h('div.gpmc-pane',
      h('div.gpmc-head', h('span.gpmc-hicon', { html: icon }), h('span', title)),
      bar, body);
    show(0);
    return { el: root, refresh: () => { const i = current; current = -1; show(i); } };
  }

  const nameCell = (icon, text) => h('span.gpmc-namecell', h('span', { html: icon }), h('span', text));

  async function launch(opts = {}) {
    const D = WS.directory;
    if (!D || !D.available()) {
      WS.ui.msgbox({ title: TITLE, icon: 'warning', message: 'The Directory connection is not ready. Sign in to the Domain Controller Runtime and try again.' });
      return null;
    }
    let closed = false;
    let unsubscribe = () => {};
    const state = { domain: null, scopes: [], objects: [], byId: new Map(), inventory: [], busy: false, revision: null };

    const gpoName = entry => D.attribute(entry.object, 'displayName')[0] || entry.object.rdnValue;
    const gpoFlags = entry => D.attribute(entry.object, 'flags')[0] ?? 0;
    const gpoStatus = entry => {
      const f = gpoFlags(entry);
      if ((f & 3) === 3) return 'All settings disabled';
      if (f & 1) return 'User configuration settings disabled';
      if (f & 2) return 'Computer configuration settings disabled';
      return 'Enabled';
    };
    const isDomain = scope => (scope.objectClasses || []).some(name => name.toLowerCase() === 'domaindns');
    const scopeName = scope => isDomain(scope) ? state.domain.dnsName : (scope.rdnValue || scope.distinguishedName);
    /* Single source of truth for Block Inheritance: refresh() replaces
       state.objects with fresh directory reads, but the tree node, the
       result-pane tab and the Actions pane keep closures over the scope
       object they were built with. Always resolve the scope by id against
       the latest read before reading gPOptions, so the tree label, the
       checkbox and the menu check mark cannot disagree (or toggle from a
       stale value and never turn back off). */
    const freshScope = scope => state.byId.get(scope.id) || scope;
    const blockInheritance = scope => ((D.attribute(freshScope(scope), 'gPOptions')[0] ?? 0) & 1) !== 0;
    const entryById = id => state.inventory.find(entry => entry.object.id === id) || null;
    const linksForScope = scopeId => state.inventory.flatMap(entry =>
      entry.links.filter(link => link.sourceObject.id === scopeId)
        .map(link => ({ entry, link, order: link.order || 1,
          enabled: ((link.options || 0) & 1) === 0, enforced: ((link.options || 0) & 2) !== 0 })))
      .sort((a, b) => a.order - b.order);

    const refresh = async () => {
      if (closed || state.busy) return;
      state.busy = true;
      try {
        const [domainResponse, inventory, objects] = await Promise.all([
          D.domain(), D.gpos(), D.searchAll({ pageSize: 500 })
        ]);
        state.domain = domainResponse.result;
        state.revision = domainResponse.directoryRevision;
        state.inventory = inventory.result || [];
        state.objects = objects.objects || [];
        state.byId = new Map(state.objects.map(object => [object.id, object]));
        const root = state.byId.get(state.domain.rootObjectId);
        state.scopes = state.objects.filter(object =>
          object.lifecycle === 'live' && (object.objectClasses || []).some(name =>
            ['domaindns', 'organizationalunit'].includes(name.toLowerCase())));
        if (root && !state.scopes.some(scope => scope.id === root.id)) state.scopes.unshift(root);
      } catch (cause) {
        if (mmc) mmc.setStatus(cause.message || 'Unable to read GPO data from Host Directory.');
      } finally {
        state.busy = false;
        if (!closed && mmc) {
          mmc.refresh();
          if (state.domain) mmc.setStatus(state.domain.dnsName + ' · ' + state.inventory.length + ' GPO(s) · Directory Revision ' + state.revision);
        }
      }
    };

    const action = async callback => {
      if (state.busy) return;
      state.busy = true;
      try {
        const result = await callback();
        if (result && result.ok === false) await error(result);
      } catch (cause) {
        await WS.ui.msgbox({ title: TITLE, icon: 'error', message: cause.message || 'The Host rejected the GPO operation.' });
      } finally {
        state.busy = false;
        await refresh();
      }
    };
    const mutate = fn => action(async () => {
      const domain = await D.domain();
      return fn(domain.directoryRevision);
    });

    /* ---------------- operations (same directory calls as before) ---------------- */
    const create = async () => {
      const name = field('name', F.text({ value: 'New Group Policy Object', width: 330 }));
      const result = await formDialog({ title: 'New GPO', width: 430,
        content: h('div', F.stack('Name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.createGpo({ displayName: name.value }, domain.directoryRevision);
        } });
      if (result) await refresh();
    };
    const copyGpo = async entry => {
      if (!entry) return;
      const name = field('name', F.text({ value: 'Copy of ' + gpoName(entry), width: 330 }));
      const result = await formDialog({
        title: 'Copy Group Policy Object', width: 430,
        content: h('div', F.note('Copies the GPO settings and SYSVOL files into a new, unlinked GPO.'), F.stack('New GPO name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.copyGpo({ sourceGpoObjectId: entry.object.id, displayName: name.value }, domain.directoryRevision);
        }
      });
      if (result) await refresh();
    };
    const renameGpo = async entry => {
      if (!entry) return;
      const name = field('name', F.text({ value: gpoName(entry), width: 330 }));
      const result = await formDialog({ title: 'Rename Group Policy Object', width: 430,
        content: h('div', F.stack('Name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.update(entry.object.id, { displayName: [{ type: 'string', value: name.value.trim() }] }, domain.directoryRevision);
        } });
      if (result) await refresh();
    };
    const deleteGpo = async entry => {
      if (!entry) return;
      if (await ask('Do you want to delete this GPO and all the links to it?', { icon: 'warning' }) !== 'OK') return;
      await mutate(revision => D.deleteGpo(entry.object.id, revision));
    };
    const editGpo = entry => { if (entry) return WS.gpme.openDirectoryGpo(entry.object.id, { onChanged: refresh }); };
    const setStatus = (entry, userDisabled, computerDisabled) =>
      mutate(revision => D.updateGpoStatus({ gpoObjectId: entry.object.id, userDisabled, computerDisabled }, revision));
    const linkExisting = async scope => {
      const candidates = state.inventory.filter(entry => !entry.links.some(link => link.sourceObject.id === scope.id));
      if (!candidates.length) {
        await WS.ui.msgbox({ title: TITLE, icon: 'info', message: 'All Group Policy Objects are already linked to ' + scopeName(scope) + '.' });
        return;
      }
      const pick = field('gpo', F.select(candidates.map(entry => ({ value: entry.object.id, label: gpoName(entry) })), candidates[0].object.id, { width: 330 }));
      pick.size = Math.min(10, Math.max(4, candidates.length));
      pick.style.height = 'auto';
      const selectedId = await formDialog({ title: 'Select GPO', width: 430, explicitConfirm: true,
        content: h('div', F.note('Look in: ' + state.domain.dnsName), F.stack('Group Policy Objects:', pick)),
        submit: () => pick.value || false });
      if (!selectedId || closed) return;
      await mutate(revision => D.mutateGpoLink({ action: 'link', scopeObjectId: scope.id,
        gpoObjectId: selectedId, expectedRevision: revision }, revision));
    };
    const createAndLink = async scope => {
      const name = field('name', F.text({ value: 'New Group Policy Object', width: 330 }));
      const result = await formDialog({ title: 'New GPO', width: 430,
        content: h('div', F.stack('Name:', name)),
        submit: async () => {
          const domain = await D.domain();
          const created = await D.createGpo({ displayName: name.value }, domain.directoryRevision);
          if (!created || created.ok === false) return created;
          const after = await D.domain();
          const inventory = await D.gpos();
          const entry = (inventory.result || []).find(item => gpoName(item) === name.value.trim());
          if (!entry) return { ok: false, error: 'The GPO was created but could not be found for linking.' };
          return D.mutateGpoLink({ action: 'link', scopeObjectId: scope.id, gpoObjectId: entry.object.id,
            expectedRevision: after.directoryRevision }, after.directoryRevision);
        } });
      if (result) await refresh();
    };
    const updateLink = (scope, row, changes) => mutate(revision => D.mutateGpoLink({
      action: 'update', scopeObjectId: scope.id, gpoObjectId: row.entry.object.id,
      ...changes, expectedRevision: revision }, revision));
    const removeLink = async (scope, row) => {
      if (await ask('Do you want to delete this link?', { icon: 'warning' }) !== 'OK') return;
      await mutate(revision => D.mutateGpoLink({ action: 'unlink', scopeObjectId: scope.id,
        gpoObjectId: row.entry.object.id, expectedRevision: revision }, revision));
    };
    /* desired is the state the user just asked for (checkbox value, or the
       negation of the freshly-read state for the menu item); the write is
       followed by action()'s refresh, which re-reads gPOptions and
       re-renders tree, checkbox and Actions pane from that one read. */
    const toggleBlock = (scope, desired) => mutate(revision =>
      D.setGpoBlockInheritance(scope.id, desired ?? !blockInheritance(scope), revision));
    const showResults = () => {
      const results = G.loggedRsop();
      if (!results.computer && !results.user) {
        return WS.ui.msgbox({ title: TITLE, icon: 'info', message: 'No Group Policy processing has completed for this machine or user.' });
      }
      return WS.ui.msgbox({ title: TITLE, icon: 'info', message: 'Last Group Policy processing',
        detail: ['computer', 'user'].map(side => {
          const result = results[side];
          if (!result) return side + ': no result';
          return [side + ': ' + result.time,
            ...result.applied.map(gpo => gpo.name + ' (link order ' + gpo.linkOrder + (gpo.enforced ? ', enforced' : '') + ')'),
            ...result.filtered.map(gpo => gpo.name + ': ' + gpo.reason)].join('\n');
        }).join('\n\n') });
    };

    /* ---------------- menus ---------------- */
    const gpoMenu = entry => entry ? [
      { label: '&Edit...', icon: I.properties, action: () => editGpo(entry) },
      { separator: true },
      { label: '&Copy', action: () => copyGpo(entry) },
      { label: 'Rena&me', action: () => renameGpo(entry) },
      { label: '&Delete', icon: I.delete, action: () => deleteGpo(entry) },
      { separator: true },
      { label: 'GPO &Status', items: () => [
        { label: 'Enabled', radio: true, checked: gpoFlags(entry) === 0, action: () => setStatus(entry, false, false) },
        { label: 'All settings disabled', radio: true, checked: (gpoFlags(entry) & 3) === 3, action: () => setStatus(entry, true, true) },
        { label: 'User configuration settings disabled', radio: true, checked: (gpoFlags(entry) & 3) === 1, action: () => setStatus(entry, true, false) },
        { label: 'Computer configuration settings disabled', radio: true, checked: (gpoFlags(entry) & 3) === 2, action: () => setStatus(entry, false, true) }
      ] }
    ] : [];
    const scopeMenu = scope => [
      { label: '&Link an Existing GPO...', icon: I.link, action: () => linkExisting(scope) },
      { label: 'Create a GPO in this domain, and Link it here...', action: () => createAndLink(scope) },
      { separator: true },
      { label: '&Block Inheritance', checked: blockInheritance(scope), action: () => toggleBlock(scope) },
      { label: 'Group Policy &Results...', action: showResults }
    ];
    const linkMenu = (scope, rows) => {
      const row = rows[0];
      if (!row) return scopeMenu(scope);
      return [
        { label: '&Edit...', icon: I.properties, action: () => editGpo(row.entry) },
        { separator: true },
        { label: 'Link &Enabled', checked: row.enabled, action: () => updateLink(scope, row, { enabled: !row.enabled }) },
        { label: 'En&forced', checked: row.enforced, action: () => updateLink(scope, row, { enforced: !row.enforced }) },
        { separator: true },
        { label: '&Delete', icon: I.delete, action: () => removeLink(scope, row) }
      ];
    };

    /* ---------------- result-pane views ---------------- */
    const delegationTab = objectId => ({
      label: 'Delegation',
      render() {
        const host = h('div');
        host.appendChild(F.note('Loading delegation…'));
        D.securityDescriptor(objectId).then(response => {
          if (closed || !host.isConnected) return;
          const dacl = (response.result && response.result.dacl) || [];
          const nameOf = sid => {
            const object = state.objects.find(item => item.objectSid === sid);
            if (object) return object.rdnValue;
            return ({ 'S-1-5-11': 'Authenticated Users', 'S-1-1-0': 'Everyone', 'S-1-5-18': 'SYSTEM',
              'S-1-5-32-544': 'Administrators', 'S-1-3-0': 'CREATOR OWNER' })[sid] || sid;
          };
          const permissionOf = ace => {
            let mask = ace.accessMask >>> 0;
            if (mask & 0x10000000) mask |= 0x000f01ff;              // GenericAll
            if (mask & 0x80000000) mask |= 0x00020094;              // GenericRead
            if (mask & 0x40000000) mask |= 0x00020028;              // GenericWrite
            const write = mask & 0x0000006b;                        // create/delete child, self, write property, delete tree
            const modifySecurity = mask & 0x000d0000;               // delete, write DACL, write owner
            const read = mask & 0x00020094;                         // read control, list children/object, read property
            if (write && modifySecurity) return 'Edit settings, delete, modify security';
            if (write) return 'Edit settings';
            if ((mask & 0x00000100) && String(ace.objectTypeGuid || '').replace(/[{}]/g, '').toLowerCase() === 'edacfd8f-ffb3-11d1-b41d-00a0c968f939') return 'Apply Group Policy';
            if (read && !(mask & ~0x00020194)) return 'Read';
            return 'Special permissions';
          };
          const lv = WS.ui.listView({
            columns: [
              { key: 'name', label: 'Name', width: 260 },
              { key: 'type', label: 'Type', width: 90 },
              { key: 'permission', label: 'Permission', width: 280 },
              { key: 'inherited', label: 'Inherited', width: 90 }
            ],
            rows: () => dacl.map((ace, i) => ({ id: i, name: nameOf(ace.trusteeSid),
              type: ace.aceType === 'deny' ? 'Deny' : 'Allow',
              permission: permissionOf(ace), inherited: ace.inherited ? 'Yes' : 'No' })),
            getId: row => row.id, multi: false, emptyText: 'No delegation entries are readable.'
          });
          lv.el.classList.add('gpmc-list');
          U.clear(host);
          host.append(F.note('The following groups and users have permission for this object:'), lv.el,
            h('div.gpmc-delbtns',
              F.button('Add...', () => {}, { disabled: true }),
              F.button('Remove', () => {}, { disabled: true }),
              F.button('Properties', () => {}, { disabled: true })),
            F.note('Delegation is read-only in the lab simulator; permissions cannot be changed here.'));
        }).catch(cause => {
          if (!host.isConnected) return;
          U.clear(host);
          host.appendChild(F.note(cause.message || 'Delegation is not readable.'));
        });
        return host;
      }
    });

    const scopeView = scope => ({
      render(host) {
        const pane = tabPane(scopeName(scope), isDomain(scope) ? I.domain : I.ou, [
          { label: 'Linked Group Policy Objects', render() {
            const block = F.checkbox('Block Inheritance', blockInheritance(scope), { onChange: checked => {
              /* No optimistic flip: put the box back to the directory
                 state until the write + refresh re-render it, so a busy
                 or failed write cannot leave it showing the opposite. */
              block.checked = blockInheritance(scope);
              toggleBlock(scope, checked);
            } });
            const lv = WS.ui.listView({
              columns: [
                { key: 'order', label: 'Link Order', width: 75, type: 'num' },
                { key: 'name', label: 'GPO', width: 300, value: row => gpoName(row.entry),
                  render: row => nameCell(I.gpo, gpoName(row.entry)) },
                { key: 'enforced', label: 'Enforced', width: 80, value: row => row.enforced ? 'Yes' : 'No' },
                { key: 'enabled', label: 'Link Enabled', width: 90, value: row => row.enabled ? 'Yes' : 'No' },
                { key: 'status', label: 'GPO Status', width: 200, value: row => gpoStatus(row.entry) }
              ],
              rows: () => linksForScope(scope.id),
              getId: row => row.entry.object.id, multi: false, sortKey: 'order',
              emptyText: 'There are no Group Policy Objects linked to this ' + (isDomain(scope) ? 'domain' : 'organizational unit') + '.',
              menu: rows => linkMenu(scope, rows),
              onActivate: row => editGpo(row.entry),
              delete: rows => rows.length && removeLink(scope, rows[0])
            });
            lv.el.classList.add('gpmc-list');
            return h('div', h('div.gpmc-btns', block), lv.el);
          } },
          { label: 'Group Policy Inheritance', render() {
            const chain = [];
            for (let cur = scope; cur; cur = state.byId.get(cur.parentId)) {
              chain.unshift(cur);
              if (isDomain(cur)) break;
            }
            const rows = [];
            let precedence = 0;
            for (const item of [...chain].reverse()) {
              for (const row of linksForScope(item.id)) {
                rows.push({ id: item.id + ':' + row.entry.object.id, entry: row.entry, precedence: ++precedence,
                  name: gpoName(row.entry), location: scopeName(item),
                  enforced: row.enforced ? 'Yes' : 'No', enabled: row.enabled ? 'Yes' : 'No' });
              }
              if (item !== scope && blockInheritance(scope)) break;
            }
            const lv = WS.ui.listView({
              columns: [
                { key: 'precedence', label: 'Precedence', width: 90, type: 'num' },
                { key: 'name', label: 'GPO', width: 300, render: row => nameCell(I.gpo, row.name) },
                { key: 'location', label: 'Location', width: 200 },
                { key: 'enforced', label: 'Enforced', width: 80 },
                { key: 'enabled', label: 'Link Enabled', width: 90 }
              ],
              rows: () => rows, getId: row => row.id, multi: false, sortKey: 'precedence',
              menu: rows => rows.length ? gpoMenu(rows[0].entry) : scopeMenu(scope),
              emptyText: 'No Group Policy Objects apply to this scope.'
            });
            lv.el.classList.add('gpmc-list');
            return h('div', F.note('Group Policy Objects that apply to ' + scopeName(scope) + ', in order of precedence:'), lv.el);
          } },
          delegationTab(scope.id)
        ]);
        host.appendChild(pane.el);
        return { refresh: pane.refresh };
      },
      menu: () => scopeMenu(scope),
      status: () => linksForScope(scope.id).length + ' linked GPO(s)'
    });

    const gpoView = entry => ({
      render(host) {
        const pane = tabPane(gpoName(entry), I.gpo, [
          { label: 'Scope', render() {
            const lv = WS.ui.listView({
              columns: [
                { key: 'location', label: 'Location', width: 320 },
                { key: 'enforced', label: 'Enforced', width: 80 },
                { key: 'enabled', label: 'Link Enabled', width: 90 },
                { key: 'path', label: 'Path', width: 340 }
              ],
              rows: () => entry.links.map(link => ({
                id: link.sourceObject.id,
                location: isDomain(link.sourceObject) ? state.domain.dnsName : link.sourceObject.rdnValue,
                enforced: ((link.options || 0) & 2) !== 0 ? 'Yes' : 'No',
                enabled: ((link.options || 0) & 1) === 0 ? 'Yes' : 'No',
                path: link.sourceObject.distinguishedName
              })),
              getId: row => row.id, icon: () => I.ou, multi: false,
              menu: rows => {
                if (!rows.length) return gpoMenu(entry);
                const scope = state.byId.get(rows[0].id);
                const link = linksForScope(rows[0].id).find(row => row.entry.object.id === entry.object.id);
                return scope && link ? linkMenu(scope, [link]) : gpoMenu(entry);
              },
              emptyText: 'This GPO is not linked to any domain or organizational unit.'
            });
            lv.el.classList.add('gpmc-list');
            return h('div', h('div.gpmc-sec', h('div.gpmc-sh', 'Links'), lv.el),
              h('div.gpmc-sec', h('div.gpmc-sh', 'Security Filtering'),
                F.note('Authenticated Users')));
          } },
          { label: 'Details', render() {
            const version = D.attribute(entry.object, 'versionNumber')[0] ?? 0;
            const kv = h('table.gpmc-kv');
            const row = (k, v) => kv.appendChild(h('tr', h('td', k), h('td', v)));
            row('Domain:', state.domain.dnsName);
            row('Owner:', state.domain.netbiosName ? state.domain.netbiosName + '\\Domain Admins' : 'Domain Admins');
            row('Created:', D.attribute(entry.object, 'whenCreated')[0] || '—');
            row('Modified:', D.attribute(entry.object, 'whenChanged')[0] || '—');
            row('User version:', String(version & 0xffff) + ' (AD), ' + String(version & 0xffff) + ' (SYSVOL)');
            row('Computer version:', String(version >>> 16) + ' (AD), ' + String(version >>> 16) + ' (SYSVOL)');
            row('Unique ID:', '{' + String(entry.object.objectGuid || '').toUpperCase() + '}');
            row('GPO Status:', gpoStatus(entry));
            row('Distinguished name:', entry.object.distinguishedName);
            return h('div.gpmc-details', kv);
          } },
          { label: 'Settings', render() {
            const files = entry.sysvolFiles || [];
            const host = h('div',
              h('div.gpmc-sec', h('div.gpmc-sh', 'Computer Configuration'),
                F.note(files.some(f => /Machine/i.test(f.path)) ? 'Policies are defined. Use Edit to view or change them.' : 'No settings defined.')),
              h('div.gpmc-sec', h('div.gpmc-sh', 'User Configuration'),
                F.note(files.some(f => /User/i.test(f.path)) ? 'Policies are defined. Use Edit to view or change them.' : 'No settings defined.')),
              h('div.gpmc-sec', h('div.gpmc-sh', 'SYSVOL'),
                F.note(files.length + ' file(s) under Policies\\{' + String(entry.object.objectGuid || '').toUpperCase() + '}')));
            if (files.length) {
              const lv = WS.ui.listView({
                columns: [
                  { key: 'path', label: 'File', width: 420 },
                  { key: 'version', label: 'Version', width: 90 }
                ],
                rows: () => files.map((f, i) => ({ id: i, path: f.path, version: f.version ?? '' })),
                getId: row => row.id, icon: () => I.file, multi: false
              });
              lv.el.classList.add('gpmc-list');
              host.appendChild(lv.el);
            }
            return host;
          } },
          delegationTab(entry.object.id)
        ]);
        host.appendChild(pane.el);
        return { refresh: pane.refresh };
      },
      menu: () => gpoMenu(entry),
      status: () => gpoStatus(entry)
    });

    const containerView = {
      render(host) {
        const lv = WS.ui.listView({
          columns: [
            { key: 'name', label: 'Name', width: 300, value: entry => gpoName(entry) },
            { key: 'status', label: 'GPO Status', width: 220, value: entry => gpoStatus(entry) },
            { key: 'links', label: 'Links', width: 70, type: 'num', value: entry => entry.links.length },
            { key: 'guid', label: 'Unique ID', width: 300, value: entry => '{' + String(entry.object.objectGuid || '').toUpperCase() + '}' }
          ],
          rows: () => state.inventory, getId: entry => entry.object.id, icon: () => I.gpo, multi: false,
          menu: rows => rows.length ? gpoMenu(rows[0]) : [{ label: '&New', icon: I.newItem, action: create }],
          onActivate: entry => mmc.select('gpo:' + entry.object.id),
          delete: rows => rows.length && deleteGpo(rows[0]),
          rename: entry => renameGpo(entry)
        });
        lv.el.classList.add('gpmc-list');
        const pane = h('div.gpmc-pane',
          h('div.gpmc-head', h('span.gpmc-hicon', { html: I.folder }), h('span', 'Group Policy Objects')),
          h('div.gpmc-tabbody', lv.el));
        host.appendChild(pane);
        return { refresh: () => lv.refresh() };
      },
      menu: () => [{ label: '&New', icon: I.newItem, action: create }],
      status: () => state.inventory.length + ' Group Policy Object(s)'
    };

    const emptyView = text => ({ render(host) {
      host.appendChild(h('div.gpmc-pane', h('div.gpmc-tabbody', F.note(text))));
      return {};
    } });

    /* Containers with no backing data in the simulator: honest empty lists. */
    const emptyContainerView = (title, icon, columns, emptyText) => ({
      render(host) {
        const lv = WS.ui.listView({ columns, rows: () => [], getId: row => row.id, multi: false, emptyText });
        lv.el.classList.add('gpmc-list');
        host.appendChild(h('div.gpmc-pane',
          h('div.gpmc-head', h('span.gpmc-hicon', { html: icon }), h('span', title)),
          h('div.gpmc-tabbody', lv.el)));
        return { refresh: () => lv.refresh() };
      },
      status: () => '0 item(s)'
    });

    const resultsView = {
      render(host) {
        const build = () => {
          U.clear(host);
          const results = G.loggedRsop();
          const pane = h('div.gpmc-pane',
            h('div.gpmc-head', h('span.gpmc-hicon', { html: I.gpResults }), h('span', 'Group Policy Results')));
          const body = h('div.gpmc-tabbody');
          pane.appendChild(body);
          host.appendChild(pane);
          if (!results.computer && !results.user) {
            body.appendChild(F.note('No Group Policy processing has completed for this machine or user.'));
            return;
          }
          for (const side of ['computer', 'user']) {
            const result = results[side];
            body.appendChild(h('div.gpmc-sec', h('div.gpmc-sh',
              (side === 'computer' ? 'Computer Configuration' : 'User Configuration') + (result ? ' — ' + result.time : ''))));
            if (!result) { body.appendChild(F.note('No result.')); continue; }
            const lv = WS.ui.listView({
              columns: [
                { key: 'name', label: 'GPO', width: 300, render: row => nameCell(I.gpo, row.name) },
                { key: 'state', label: 'State', width: 140 },
                { key: 'detail', label: 'Detail', width: 320 }
              ],
              rows: () => [
                ...result.applied.map(gpo => ({ id: 'a:' + gpo.name, name: gpo.name, state: 'Applied',
                  detail: 'Link order ' + gpo.linkOrder + (gpo.enforced ? ', enforced' : '') })),
                ...result.filtered.map(gpo => ({ id: 'f:' + gpo.name, name: gpo.name, state: 'Not applied', detail: gpo.reason || '' }))
              ],
              getId: row => row.id, multi: false, emptyText: 'No Group Policy Objects were processed.'
            });
            lv.el.classList.add('gpmc-list');
            body.appendChild(lv.el);
          }
        };
        build();
        return { refresh: build };
      },
      menu: () => [{ label: 'Group Policy &Results Wizard...', disabled: true }],
      status: () => 'Last Group Policy processing on this machine'
    };

    /* ---------------- scope tree ---------------- */
    const ouChildren = parentId => state.scopes
      .filter(scope => scope.parentId === parentId && !isDomain(scope))
      .sort((a, b) => scopeName(a).localeCompare(scopeName(b)))
      .map(scopeNode);
    function scopeNode(scope) {
      return {
        id: 'scope:' + scope.id,
        label: scopeName(scope) + (blockInheritance(scope) ? ' (Block Inheritance)' : ''),
        icon: isDomain(scope) ? I.domain : I.ou,
        expanded: isDomain(scope),
        children: () => [
          ...ouChildren(scope.id),
          ...(isDomain(scope) ? [{
            id: 'gpos', label: 'Group Policy Objects', icon: I.folder, expanded: true,
            children: () => state.inventory.slice()
              .sort((a, b) => gpoName(a).localeCompare(gpoName(b)))
              .map(entry => ({
                id: 'gpo:' + entry.object.id, label: gpoName(entry), icon: I.gpo,
                menu: () => gpoMenu(entryById(entry.object.id)),
                view: () => gpoView(entryById(entry.object.id) || entry)
              })),
            menu: () => [{ label: '&New', icon: I.newItem, action: create }],
            view: () => containerView
          }, {
            id: 'wmi-filters', label: 'WMI Filters', icon: I.wmiFilter,
            menu: () => [{ label: '&New...', disabled: true }],
            view: () => emptyContainerView('WMI Filters', I.wmiFilter, [
              { key: 'name', label: 'Name', width: 300 },
              { key: 'description', label: 'Description', width: 360 }
            ], 'There are no WMI filters in this domain.')
          }, {
            id: 'starter-gpos', label: 'Starter GPOs', icon: I.starterGpo,
            menu: () => [{ label: '&New...', disabled: true }],
            view: () => emptyContainerView('Starter GPOs', I.starterGpo, [
              { key: 'name', label: 'Name', width: 300 },
              { key: 'comment', label: 'Comment', width: 360 }
            ], 'There are no Starter GPOs in this domain.')
          }] : [])
        ],
        menu: () => scopeMenu(scope),
        view: () => scopeView(scope)
      };
    }
    const nodes = () => {
      const dnsName = state.domain ? state.domain.dnsName : '…';
      const root = state.domain && state.byId.get(state.domain.rootObjectId);
      return [{
        id: 'gpmc-root', label: TITLE, icon: I.gpmc, expanded: true,
        menu: () => [{ label: 'Group Policy &Results...', action: showResults }],
        view: () => emptyView('Group Policy Management\n\nExpand the forest to manage Group Policy Objects for ' + dnsName + '.'),
        children: () => [{
          id: 'forest', label: 'Forest: ' + dnsName, icon: I.forest, expanded: true,
          view: () => emptyView('Forest: ' + dnsName),
          children: () => [{
            id: 'domains', label: 'Domains', icon: I.folder, expanded: true,
            view: () => emptyView('Domains'),
            children: () => root ? [scopeNode(root)] : []
          }, {
            id: 'sites', label: 'Sites', icon: I.sites, expanded: true,
            view: () => emptyContainerView('Sites', I.sites, [
              { key: 'name', label: 'Name', width: 300 },
              { key: 'description', label: 'Description', width: 360 }
            ], 'No sites are modeled in the lab simulator.')
          }, {
            id: 'gp-modeling', label: 'Group Policy Modeling', icon: I.gpModeling,
            menu: () => [{ label: 'Group Policy &Modeling Wizard...', disabled: true }],
            view: () => emptyContainerView('Group Policy Modeling', I.gpModeling, [
              { key: 'name', label: 'Name', width: 300 },
              { key: 'description', label: 'Description', width: 360 }
            ], 'There are no Group Policy Modeling queries. Modeling is not available in the lab simulator.')
          }, {
            id: 'gp-results', label: 'Group Policy Results', icon: I.gpResults,
            menu: () => [{ label: 'Group Policy &Results Wizard...', disabled: true }],
            view: () => resultsView
          }]
        }]
      }];
    };

    const mmc = WS.mmc.create({
      app: 'gpmc', title: TITLE, icon: ICON.gpmc, width: 1180, height: 700,
      showTree: true, showActions: true, actionsPane: 'full', treeWidth: 365, actionsWidth: 235,
      nodes, select: 'gpmc-root',
      onRefresh: refresh,
      onClose: () => { closed = true; unsubscribe(); }
    });
    mmc.win.body.classList.add('gpmc-domain-window');
    unsubscribe = D.subscribe(() => { if (!closed && mmc.win.el.isConnected) refresh(); });
    await refresh();
    const root = state.domain && state.byId.get(state.domain.rootObjectId);
    if (root) mmc.selectPath(['gpmc-root', 'forest', 'domains', 'scope:' + root.id]);
    if (opts.onCreate) opts.onCreate({ hosted: true, frame: mmc.win, mmc, refresh });
    return mmc.win;
  }

  WS.gpmc = { launch, icons: ICON };
  WS.apps.register({ id: 'gpmc', name: TITLE, icon: ICON.gpmc, launch,
    keywords: ['gpmc', 'gpmc.msc', 'group policy management'] });
})();
