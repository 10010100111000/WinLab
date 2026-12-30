/* Active Directory Users and Computers (dsa.msc). Standalone uses WS.ad; Hosted uses WS.directory.
 * WS.aduc exposes the dialogs for callers/tests; launch returns a window with win.aduc.mmc. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, U = WS.util, I = WS.icons, F = WS.ui.f, A = WS.ad;
  const title = 'Active Directory Users and Computers';
  const labels = { domainDNS: 'Domain', builtinDomain: 'Builtin', container: 'Container', organizationalUnit: 'Organizational Unit',
    user: 'User', group: 'Group', computer: 'Computer', foreignSecurityPrincipal: 'Foreign Security Principal' };
  const icon = o => ({ domainDNS: I.domain, builtinDomain: I.builtin, container: I.container, organizationalUnit: I.ou,
    user: o.enabled === false ? I.adUserDisabled : I.adUser, group: I.adGroup,
    computer: o.enabled === false ? I.adComputerDisabled : I.adComputer, foreignSecurityPrincipal: I.fsp })[o.type] || I.folder;
  const field = (name, control) => {
    const input = control.input || control;
    input.dataset.field = name; input.setAttribute('aria-label', name);
    return control;
  };
  const columns = [
    { key: 'name', label: 'Name', width: 220 },
    { key: 'type', label: 'Type', width: 180, value: o => labels[o.type] || o.type },
    { key: 'description', label: 'Description', width: 310 }
  ];
  const canCreate = p => p && A.isContainer(p) && p.type !== 'builtinDomain';
  const destination = p => F.note('Create in: ' + A.canonical(p));
  const error = r => WS.ui.msgbox({ title, icon: 'error', message: r.error, detail: r.detail });

  function formDialog(o) {
    const frame = WS.ui.modal({ title: o.title, width: o.width || 440, className: 'w32-dlg aduc-dlg', closeValue: null });
    frame.body.appendChild(h('div.w32.aduc-form', o.content));
    let busy = false;
    const submit = async () => {
      if (busy) return;
      busy = true; ok.disabled = true;
      try {
        const r = await o.submit();
        if (r && r.ok === false) await WS.ui.msgbox({ title: o.title, icon: 'error', message: r.error, detail: r.detail });
        else if (r !== false) frame.close(r);
      } finally { busy = false; ok.disabled = false; }
    };
    const ok = h('button.btn.primary', { onClick: submit }, o.okLabel || 'OK');
    frame.footer.append(ok, h('button.btn', { onClick: () => { if (!busy) frame.close(null); } }, 'Cancel'));
    frame.onEnter = submit;
    frame.onEscape = () => { if (!busy) frame.close(null); };
    if (o.onCreate) o.onCreate(frame);
    WS.ui.focusFirst(frame);
    return frame.promise;
  }

  function newOU(parent, opts = {}) {
    const p = A.get(parent); if (!canCreate(p)) return null;
    const name = field('name', F.text()), protect = field('protect', F.checkbox('Protect container from accidental deletion', true));
    return formDialog({ title: 'New Object - Organizational Unit', onCreate: opts.onCreate,
      content: h('div', destination(p), F.row('Name:', name), protect),
      submit: () => A.createOU({ name: name.value, parent: p, protect: protect.checked }) });
  }

  function newGroup(parent, opts = {}) {
    const p = A.get(parent); if (!canCreate(p)) return null;
    const name = field('name', F.text()), sam = field('sam', F.text({ maxLength: 256 }));
    let lastName = '';
    name.addEventListener('input', () => { if (!sam.value || sam.value === lastName) sam.value = name.value; lastName = name.value; });
    const scope = field('scope', F.select([{ value: 'DomainLocal', label: 'Domain local' }, 'Global', 'Universal'], 'Global'));
    const category = field('category', F.select(['Security', 'Distribution'], 'Security'));
    return formDialog({ title: 'New Object - Group', onCreate: opts.onCreate,
      content: h('div', destination(p), F.row('Group name:', name), F.row('Group name (pre-Windows 2000):', sam, { labelWidth: 175 }),
        F.row('Group scope:', scope), F.row('Group type:', category)),
      submit: () => A.createGroup({ name: name.value, sam: sam.value, parent: p, scope: scope.value, category: category.value }) });
  }

  function newComputer(parent, opts = {}) {
    const p = A.get(parent); if (!canCreate(p)) return null;
    const name = field('name', F.text({ maxLength: 15 }));
    return formDialog({ title: 'New Object - Computer', onCreate: opts.onCreate,
      content: h('div', destination(p), F.row('Computer name:', name), F.note('A computer account will be created in the selected container.')),
      submit: () => A.createComputer({ name: name.value, parent: p }) });
  }

  function newUser(parent, opts = {}) {
    const p = A.get(parent); if (!canCreate(p)) return null;
    const c = {}, text = (key, o) => (c[key] = field(key, F.text(o)));
    const check = (key, label, value) => (c[key] = field(key, F.checkbox(label, value)));
    let generated = '', generatedSam = '';
    const userData = () => ({ name: c.name.value.trim(), givenName: c.givenName.value.trim(), sn: c.sn.value.trim(), initials: c.initials.value.trim(),
      sam: c.sam.value.trim(), upn: c.logon.value.trim() ? c.logon.value.trim() + '@' + A.domain() : null,
      password: c.password.value, enabled: !c.disabled.checked, mustChange: c.mustChange.checked,
      cannotChange: c.cannotChange.checked, neverExpires: c.neverExpires.checked, parent: p });
    return WS.ui.wizard({ title: 'New Object - User', icon: I.adUser, width: 480, height: 460,
      onCreate: opts.onCreate,
      pages: [
        { id: 'identity', title: 'New Object - User', subtitle: 'Create in: ' + A.canonical(p), render: () => {
          const content = h('div.aduc-form', F.row('First name:', text('givenName')), F.row('Initials:', text('initials', { maxLength: 6 })),
            F.row('Last name:', text('sn')), F.row('Full name:', text('name')), F.sep(),
            F.row('User logon name:', h('div.aduc-inline', text('logon'), F.value('@' + A.domain()))),
            F.row('User logon name (pre-Windows 2000):', h('div.aduc-inline', F.value(A.netbios() + '\\'), text('sam', { maxLength: 20 })), { labelWidth: 170 }));
          const updateName = () => {
            const next = [c.givenName.value.trim(), c.initials.value.trim() && c.initials.value.trim() + '.', c.sn.value.trim()].filter(Boolean).join(' ');
            if (!c.name.value || c.name.value === generated) c.name.value = next;
            generated = next;
          };
          ['givenName', 'initials', 'sn'].forEach(k => c[k].addEventListener('input', updateName));
          c.logon.addEventListener('input', () => { if (!c.sam.value || c.sam.value === generatedSam) c.sam.value = c.logon.value.slice(0, 20); generatedSam = c.logon.value.slice(0, 20); });
          return content;
        }, validate: () => !c.name.value.trim() ? 'Enter a full name.' : !c.logon.value.trim() || !c.sam.value.trim() ? 'Enter a user logon name.' : /[@\\\s]/.test(c.logon.value.trim()) ? 'Enter the logon name without a domain suffix or spaces.' : null },
        { id: 'password', title: 'New Object - User', subtitle: 'Set the password and account options.', render: () => {
          const content = h('div.aduc-form', F.row('Password:', text('password', { password: true })), F.row('Confirm password:', text('confirm', { password: true })), F.sep(),
            check('mustChange', 'User must change password at next logon', true), check('cannotChange', 'User cannot change password', false),
            check('neverExpires', 'Password never expires', false), check('disabled', 'Account is disabled', false));
          c.mustChange.input.addEventListener('change', () => { if (c.mustChange.checked) { c.cannotChange.checked = false; c.neverExpires.checked = false; } });
          for (const k of ['cannotChange', 'neverExpires']) c[k].input.addEventListener('change', () => { if (c[k].checked) c.mustChange.checked = false; });
          return content;
        }, validate: () => c.password.value !== c.confirm.value ? 'The passwords do not match.' : U.checkPassword(c.password.value, { ...A.policy(), sam: c.sam.value, displayName: c.name.value }) },
        { id: 'summary', title: 'New Object - User', subtitle: 'Click Finish to create the user.', rerender: true,
          render: () => h('div.aduc-form', F.note('The following user account will be created:'), F.row('Full name:', F.value(c.name.value)),
            F.row('Logon name:', F.value(c.logon.value + '@' + A.domain())), F.row('Account:', F.value(c.disabled.checked ? 'Disabled' : 'Enabled')),
            c.mustChange.checked ? F.note('User must change password at next logon.') : null, c.neverExpires.checked ? F.note('Password never expires.') : null) }
      ], onFinish: w => {
        const r = A.createUser(userData());
        if (r.ok) w.data.object = r.object;
        return r;
      } });
  }

  function resetPassword(identity, opts = {}) {
    const u = A.get(identity, 'user'); if (!u) return null;
    const pw = field('password', F.text({ password: true })), confirm = field('confirm', F.text({ password: true }));
    const mustChange = field('mustChange', F.checkbox('User must change password at next logon', true));
    const unlock = field('unlock', F.checkbox('Unlock the user\'s account', !!u.lockedOut));
    return formDialog({ title: 'Reset Password', onCreate: opts.onCreate,
      content: h('div', F.note('Reset the password for ' + u.name + '.'), F.row('New password:', pw), F.row('Confirm password:', confirm), mustChange, unlock),
      submit: () => pw.value !== confirm.value ? { ok: false, error: 'The passwords do not match.' } : A.setPassword(u.id, pw.value, { mustChange: mustChange.checked, unlock: unlock.checked }) });
  }

  async function setEnabled(rows, enabled) {
    for (const o of rows) { const r = A.setEnabled(o.id, enabled); if (!r.ok) { await error(r); return r; } }
    return { ok: true };
  }
  async function addToGroup(rows) {
    const picked = await WS.ui.objectPicker({ title: 'Select Groups', source: 'ad', types: ['group'], multi: true });
    if (!picked) return;
    for (const g of picked) for (const o of rows) {
      const r = A.addMember(g.id, o.id); if (!r.ok) { await error(r); return r; }
    }
    return { ok: true };
  }
  async function rename(identity) {
    const o = A.get(identity); if (!o) return;
    let value = o.name;
    for (;;) {
      const next = await WS.ui.inputBox({ title: 'Rename', prompt: 'New name:', value });
      if (next === null) return;
      const r = A.rename(o.id, next);
      if (r.ok) return r;
      await error(r); value = next;
    }
  }

  function move(rows, opts = {}) {
    const gone = new Set(rows.flatMap(o => [o.id, ...A.descendants(o.id).map(d => d.id)]));
    let selected = null;
    const node = o => ({ id: o.id, label: o.type === 'domainDNS' ? A.domain() : o.name, icon: icon(o), expanded: o.type === 'domainDNS',
      children: () => A.children(o.id).filter(x => A.isContainer(x) && x.type !== 'builtinDomain' && !gone.has(x.id)).sort((a, b) => a.name.localeCompare(b.name)).map(node) });
    const tree = WS.ui.tree({ nodes: () => [node(A.root())], onSelect: n => { selected = A.get(n.id); } });
    tree.el.classList.add('aduc-destination');
    tree.select(A.root().id);
    return formDialog({ title: 'Move', onCreate: opts.onCreate,
      content: h('div', F.note('Select the container to which you want to move the selected objects.'), tree.el),
      submit: () => {
        if (!selected) return { ok: false, error: 'Select a destination container.' };
        for (const o of rows) { const r = A.move(o.id, selected); if (!r.ok) return r; }
        return { ok: true };
      } });
  }

  async function remove(rows) {
    // If a parent and child are both selected, delete the parent only once.
    const selected = new Set(rows.map(o => o.id));
    rows = rows.filter(o => { for (let p = A.get(o.parentId); p; p = A.get(p.parentId)) if (selected.has(p.id)) return false; return true; });
    for (const o of rows) {
      const sub = A.descendants(o.id);
      const recursive = F.checkbox('Delete this container and all of its objects', false);
      const answer = await WS.ui.dialog({ title: 'Confirm Deletion', width: 440,
        content: h('div.w32', F.note(`Are you sure you want to delete ${labels[o.type].toLowerCase()} "${o.name}"?`), sub.length ? recursive : null),
        buttons: [{ label: 'Yes', primary: true }, { label: 'No', cancel: true }] });
      if (answer !== 'Yes') return { ok: false, cancelled: true };
      if (sub.length && !recursive.checked) { await error({ error: 'This container is not empty. Select the option to delete its objects, or move them first.' }); return { ok: false }; }
      const r = A.remove(o.id, { recursive: !!sub.length });
      if (!r.ok) { await error(r); return r; }
    }
    return { ok: true };
  }

  function find(parent, opts = {}) {
    const base = A.get(parent) || A.root(); if (!base) return null;
    const name = field('name', F.text()), description = field('description', F.text());
    const type = field('type', F.select([{ value: 'accounts', label: 'Users and Groups' }, { value: 'user', label: 'Users' },
      { value: 'group', label: 'Groups' }, { value: 'computer', label: 'Computers' }, { value: 'organizationalUnit', label: 'Organizational Units' }, { value: 'all', label: 'All Objects' }], 'accounts'));
    const location = field('location', F.select([{ value: base.id, label: A.canonical(base) }, ...(base.id === A.root().id ? [] : [{ value: A.root().id, label: 'Entire Directory' }])], base.id));
    let results = [];
    const frame = WS.ui.modal({ title: 'Find Users and Groups', width: 730, className: 'w32-dlg aduc-find', closeValue: null });
    const count = F.note('Enter search criteria, then click Find Now.');
    const list = WS.ui.listView({ columns: [...columns.slice(0, 2), { key: 'folder', label: 'In Folder', width: 250, value: o => A.canonical(A.get(o.parentId) || o) }],
      rows: () => results, icon, getId: o => o.id, multi: true, emptyText: 'No objects found.',
      onActivate: o => WS.aduc.properties(o.id, { advanced: opts.advanced }),
      onContext: (rows, x, y) => WS.ui.contextMenu(x, y, rowMenu(rows, opts.console)) });
    list.el.classList.add('aduc-find-results');
    const run = () => {
      const q = name.value.trim(), d = description.value.trim().toLowerCase();
      results = A.search({ under: A.get(location.value), advanced: !!opts.advanced,
        type: type.value === 'all' ? undefined : type.value === 'accounts' ? ['user', 'group'] : type.value,
        name: q ? (/[?*]/.test(q) ? q : q + '*') : undefined,
        filter: o => !d || (o.description || '').toLowerCase().includes(d) });
      list.refresh(); count.textContent = results.length + ' object(s) found.';
    };
    frame.body.appendChild(h('div.w32.aduc-form', F.row('Find:', type), F.row('In:', location), F.row('Name:', name), F.row('Description:', description),
      h('div.aduc-buttons', F.button('Find Now', run), F.button('Clear', () => { name.value = ''; description.value = ''; results = []; list.refresh(); count.textContent = 'Enter search criteria, then click Find Now.'; })), count, list.el));
    frame.footer.append(F.button('Properties', () => { const rows = list.selected(); if (rows.length === 1) WS.aduc.properties(rows[0].id, { advanced: opts.advanced }); }),
      F.button('Go to Object', () => { const o = list.selected()[0]; if (o && opts.console) { frame.close(); opts.console.locate(o); } }), F.button('Close', () => frame.close()));
    frame.onEnter = run; frame.onEscape = () => frame.close();
    if (opts.onCreate) opts.onCreate(frame, { list, run });
    WS.ui.focusFirst(frame, name);
    return frame.promise;
  }

  function rowMenu(rows, controller) {
    if (!rows.length) return [];
    const one = rows.length === 1, o = rows[0];
    const accounts = rows.every(x => ['user', 'computer'].includes(x.type));
    const principals = rows.every(x => ['user', 'computer', 'group'].includes(x.type));
    return [
      one && o.type === 'user' ? { label: 'Reset &Password...', icon: I.key, action: () => resetPassword(o.id) } : null,
      accounts ? { label: '&Enable Account', disabled: rows.every(x => x.enabled), icon: I.enable, action: () => setEnabled(rows, true) } : null,
      accounts ? { label: '&Disable Account', disabled: rows.every(x => !x.enabled), icon: I.disable, action: () => setEnabled(rows, false) } : null,
      principals ? { label: 'Add to a &group...', icon: I.newGroup, action: () => addToGroup(rows) } : null,
      { separator: true },
      { label: '&Move...', icon: I.move, disabled: rows.some(x => x.type === 'domainDNS' || x.type === 'builtinDomain'), action: () => move(rows) },
      { label: '&Delete', icon: I.delete, shortcut: 'Del', disabled: rows.some(x => x.critical || x.type === 'domainDNS'), action: () => remove(rows) },
      one ? { label: 'Rena&me', icon: I.rename, shortcut: 'F2', disabled: o.critical || o.type === 'domainDNS', action: () => rename(o.id) } : null,
      one && A.isContainer(o) && controller ? { label: '&Find...', icon: I.find, action: () => find(o.id, { advanced: controller.advanced, console: controller }) } : null
    ].filter(Boolean);
  }

  // Hosted ADUC uses the same MMC frame and Win32 controls as Standalone.
  // The snapshot is a disposable, authorized view, never a directory store.
  function launchHosted(opts = {}) {
    const D = WS.directory;
    const rootId = 'hosted-aduc-root';
    const dialogs = new Map();
    let mmc, snapshot = null, generation = 0, closed = false, loading = false;
    let message = 'Sign in with a domain account to read the directory.';
    const kinds = ['domainDNS', 'builtinDomain', 'organizationalUnit', 'container'];
    const type = o => D.structuralClass(o);
    const isContainer = o => !!o && kinds.includes(type(o));
    const canNew = o => isContainer(o) && type(o) !== 'builtinDomain';
    const principal = o => ['user', 'computer', 'group'].includes(type(o));
    const account = o => ['user', 'computer'].includes(type(o));
    const get = id => snapshot?.byId.get(id);
    const children = id => snapshot?.children.get(id) || [];
    const val = (o, name) => D.attribute(o, name);
    const accountControl = o => {
      if (!account(o)) return undefined;
      const values = val(o, 'userAccountControl');
      return values.length === 1 && Number.isSafeInteger(values[0]) ? values[0] : undefined;
    };
    const accountEnabled = o => {
      const control = accountControl(o);
      return control === undefined ? undefined : (control & 2) === 0;
    };
    const rowIcon = o => icon({ type: type(o), enabled: accountEnabled(o) });
    const cols = [
      { key: 'rdnValue', label: 'Name', width: 200 },
      { key: 'type', label: 'Type', width: 160, value: o => labels[type(o)] || type(o) },
      { key: 'description', label: 'Description', width: 230, value: o => val(o, 'description').join('; ') }
    ];
    const str = value => [{ type: 'string', value }];
    const int = value => [{ type: 'integer', value }];
    const isLocked = o => { const value = val(o, 'lockoutTime')[0]; return Number.isFinite(value) && value > 0 && Date.now() - value < 15 * 60 * 1000; };
    const fail = (code, message) => Object.assign(new Error(message), { code });
    const errorText = cause => (cause.code ? cause.code + ': ' : '') + (cause.message || 'Host Directory operation failed.');
    const report = cause => WS.ui.msgbox({ title, icon: 'error', message: errorText(cause) });
    function status(rows = []) {
      return snapshot ? (rows.length ? rows.length + ' selected • ' : '') + 'Directory Revision ' + snapshot.revision + (loading ? ' • Refreshing…' : '') : message;
    }
    function currentGuard() {
      if (closed || loading || !snapshot) throw fail('DIRECTORY_REVISION_REQUIRED', 'Refresh and select an object before editing.');
      const state = snapshot;
      const identityGuard = state.guard;
      identityGuard();
      return {
        state, revision: state.revision, guard: () => {
          if (closed) throw fail('RuntimeNotReady', 'This console is closed.');
          identityGuard();
          // Never silently replace the revision captured when the dialog opened.
          if (!snapshot || snapshot.revision !== state.revision) throw fail('DIRECTORY_REVISION_CONFLICT', 'The directory changed. Close this dialog and reopen it after refreshing.');
        },
        identityGuard
      };
    }
    function useObject(o, context) {
      if (!o || context.state.byId.get(o.id) !== o) throw fail('DIRECTORY_REVISION_CONFLICT', 'Select the object again in the current directory view.');
      return o;
    }
    function closeDialogs(invalidOnly = false) {
      for (const [frame, guard] of dialogs) {
        if (invalidOnly) {
          try { guard(); continue; } catch (_) {}
        }
        frame.close(null);
        dialogs.delete(frame);
      }
    }
    async function edit(o, context, { title: dialogTitle, content, submit, okLabel, width, authOperation = false }) {
      let frame;
      const result = await formDialog({
        title: dialogTitle, width, content, okLabel,
        onCreate: f => { frame = f; dialogs.set(f, context.identityGuard); },
        submit: async () => {
          try {
            context.guard();
            await submit(context.revision);
            // Directory mutations notify subscribers, but notification-driven
            // refresh is asynchronous. Complete an authoritative refresh before
            // closing the dialog so the tree, list and toolbar cannot retain a
            // pre-write snapshot after a successful ADUC operation.
            await refresh();
            return { ok: true };
          } catch (cause) {
            try { context.identityGuard(); } catch (_) {
              frame.close(null);
              if (authOperation && !closed) await WS.ui.msgbox({ title: dialogTitle, icon: 'error',
                message: 'The credential operation did not complete successfully (' + (cause.code || 'Error') + '). Refresh before retrying.' });
              return false;
            }
            return { ok: false, error: errorText(cause) };
          }
        }
      });
      if (frame) dialogs.delete(frame);
      return result;
    }
    function action(fn) {
      return async (...args) => {
        try { await fn(...args); }
        catch (cause) { if (!closed) await report(cause); }
      };
    }
    function selectOptions(objects) {
      return [{ value: '', label: 'Select an object' }, ...objects.slice().sort((a, b) => a.distinguishedName.localeCompare(b.distinguishedName))
        .map(o => ({ value: o.id, label: o.distinguishedName }))];
    }

    const createObject = action(async (parent, kind) => {
      const ctx = currentGuard();
      useObject(parent, ctx);
      if (!canNew(parent) || (kind === 'organizationalUnit' && !['domainDNS', 'organizationalUnit'].includes(type(parent)))) return;
      const name = field('name', F.text({ maxLength: 64 }));
      const sam = field('sam', F.text({ maxLength: 20 }));
      const description = field('description', F.text({ maxLength: 1024 }));
      const given = field('givenName', F.text({ maxLength: 64 }));
      const surname = field('sn', F.text({ maxLength: 64 }));
      const upn = field('upn', F.text({ maxLength: 256 }));
      const scope = field('scope', F.select(['Global', 'DomainLocal', 'Universal'], 'Global'));
      const category = field('category', F.select(['Security', 'Distribution'], 'Security'));
      let generated = '';
      name.addEventListener('input', () => {
        if (!sam.value || sam.value === generated) sam.value = (name.value + (kind === 'computer' ? '$' : '')).slice(0, 20);
        generated = sam.value;
      });
      await edit(parent, ctx, {
        title: 'New Object - ' + labels[kind],
        content: h('div', F.note('Create in: ' + parent.distinguishedName), F.row('Name:', name),
          kind !== 'organizationalUnit' ? F.row('Account name:', sam) : null,
          kind === 'user' ? F.row('First name:', given) : null, kind === 'user' ? F.row('Last name:', surname) : null,
          kind === 'user' ? F.row('User logon name:', upn) : null,
          F.row('Description:', description), kind === 'group' ? F.row('Group scope:', scope) : null,
          kind === 'group' ? F.row('Group type:', category) : null,
          kind === 'user' ? F.note('The user is created disabled. Set a password and enable the account separately.') : null,
          kind === 'organizationalUnit' ? F.note('Accidental deletion protection is not yet supported in Hosted mode.') : null),
        submit: revision => {
          if (!name.value.trim() || (kind !== 'organizationalUnit' && !sam.value.trim())) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Enter the required name and account name.');
          const attributes = {};
          if (description.value) attributes.description = str(description.value);
          if (kind !== 'organizationalUnit') attributes.sAMAccountName = str(sam.value);
          if (kind === 'user') {
            attributes.userAccountControl = int(514);
            if (given.value) attributes.givenName = str(given.value);
            if (surname.value) attributes.sn = str(surname.value);
            if (upn.value) attributes.userPrincipalName = str(upn.value);
          }
          if (kind === 'computer') attributes.userAccountControl = int(4096);
          if (kind === 'group') {
            const scopeBits = ({ Global: 2, DomainLocal: 4, Universal: 8 })[scope.value];
            attributes.groupType = int(category.value === 'Security' ? scopeBits | 0x80000000 : scopeBits);
          }
          return D.create({ partitionId: parent.partitionId, parentObjectId: parent.id, objectClass: kind,
            rdnValue: name.value.trim(), attributes }, revision);
        }
      });
    });
    const properties = action(async o => {
      const ctx = currentGuard();
      useObject(o, ctx);
      const description = val(o, 'description');
      const display = val(o, 'displayName');
      const enabled = accountEnabled(o);
      // An absent attribute could be ACL-redacted. Explicit editing is allowed
      // only via Host authorization; unchanged or unread values are never sent.
      const fields = [{ name: 'description', label: 'Description', values: description }];
      if (['user', 'computer'].includes(type(o))) fields.push({ name: 'displayName', label: 'Display name', values: display });
      const mutable = ['user', 'computer', 'group', 'organizationalUnit', 'container'].includes(type(o));
      const inputs = mutable ? fields.map(f => ({ ...f, input: field(f.name, F.text({ value: f.values[0] || '' })) })) : [];
      const info = Object.entries(o.attributes || {}).map(([name, values]) => name + ': ' + values.map(v => String(v.value)).join('; '));
      await edit(o, ctx, {
        title: o.rdnValue + ' Properties', width: 580,
        content: h('div', F.row('Name:', F.value(o.rdnValue)), F.row('Object class:', F.value(type(o))),
          F.row('Distinguished name:', F.value(o.distinguishedName)), F.row('Object GUID:', F.value(o.objectGuid)),
          o.objectSid ? F.row('SID:', F.value(o.objectSid)) : null,
          type(o) === 'domainDNS' && ctx.state.domain.functionalLevel
            ? F.row('Domain functional level:', F.value(ctx.state.domain.functionalLevel)) : null,
          account(o) ? F.row('Account status:', F.value(enabled === undefined ? 'Not readable' : enabled ? 'Enabled' : 'Disabled')) : null,
          ...inputs.map(f => F.row(f.label + ':', f.input)), F.sep(),
          F.note('Readable attributes (Host projection):'), F.textarea({ value: info.join('\n'), rows: 8, readOnly: true }),
          F.button('Security…', () => security(o))),
        submit: revision => {
          const changes = {};
          for (const f of inputs) if (f.input.value !== (f.values[0] || '')) changes[f.name] = f.input.value ? str(f.input.value) : [];
          if (Object.keys(changes).length) return D.update(o.id, changes, revision);
        }
      });
    });
    const renameObject = action(async o => {
      const ctx = currentGuard(); useObject(o, ctx);
      const name = field('name', F.text({ value: o.rdnValue, maxLength: 64 }));
      await edit(o, ctx, { title: 'Rename', content: F.row('New name:', name), submit: r => D.rename(o.id, name.value.trim(), r) });
    });
    const moveObject = action(async o => {
      const ctx = currentGuard(); useObject(o, ctx);
      const eligible = parent => canNew(parent) && parent.partitionId === o.partitionId && parent.id !== o.id;
      const root = ctx.state.byId.get(ctx.state.domain.rootObjectId);
      const toNode = parent => ({
        id: parent.id, data: parent, icon: rowIcon(parent),
        label: parent.id === root.id ? ctx.state.domain.dnsName : parent.rdnValue,
        expanded: parent.id === root.id,
        children: () => (ctx.state.children.get(parent.id) || []).filter(eligible).map(toNode)
      });
      let target = null, submittedDestination = null;
      const selected = F.note('Select a destination in this domain.');
      selected.classList.add('aduc-move-summary');
      selected.setAttribute('aria-live', 'polite');
      const picker = WS.ui.tree({
        nodes: eligible(root) ? [toNode(root)] : [],
        onSelect(node) {
          target = node.data;
          selected.textContent = target.distinguishedName
            + (target.id === o.parentId ? ' (current container)' : '');
        }
      });
      picker.el.classList.add('aduc-move-tree');
      picker.el.setAttribute('aria-label', 'Destination container');
      Object.assign(picker.el.style, { height: '220px', overflow: 'auto', border: '1px solid var(--w32-border, #a0a0a0)' });
      const result = await edit(o, ctx, { title: 'Move', width: 620,
        content: h('div', F.row('Current location:', F.value(o.distinguishedName)),
          F.note('Choose the destination container:'), picker.el, selected),
        submit: r => {
          if (!target || !eligible(target)) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Select a destination.');
          if (target.id === o.parentId) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'The object is already in this container.');
          submittedDestination = target.id;
          return D.move(o.id, submittedDestination, r);
        } });
      if (result?.ok && !closed) {
        const moved = get(o.id);
        if (moved?.parentId === submittedDestination) locate(moved);
      }
    });
    const removeObject = action(async o => {
      const ctx = currentGuard(); useObject(o, ctx);
      await edit(o, ctx, { title: 'Confirm Deletion', okLabel: 'Yes', content: h('div', F.note('Delete ' + o.distinguishedName + '?'),
        F.note('Only leaf objects can be deleted in Hosted mode.')), submit: r => D.remove(o.id, r) });
    });
    const setEnabled = action(async (o, enabled) => {
      const ctx = currentGuard(); useObject(o, ctx);
      const control = accountControl(o);
      if (control === undefined) throw fail('DIRECTORY_NOT_AUTHORIZED', 'The account control value is not readable.');
      if (((control & 2) === 0) === enabled) return;
      await edit(o, ctx, { title: enabled ? 'Enable Account' : 'Disable Account', content: F.note(o.distinguishedName),
        submit: r => D.update(o.id, { userAccountControl: int((enabled ? control & ~2 : control | 2) >>> 0) }, r) });
    });
    const reset = action(async o => {
      const ctx = currentGuard(); useObject(o, ctx);
      const password = field('password', F.text({ password: true })), confirm = field('confirm', F.text({ password: true }));
      try {
        await edit(o, ctx, { title: 'Reset Password', authOperation: true, content: h('div', F.note(o.distinguishedName),
          F.row('New password:', password), F.row('Confirm password:', confirm), F.note('Password reset does not enable the account.')),
          submit: r => {
            if (password.value !== confirm.value || !password.value) throw fail('PASSWORD_POLICY_VIOLATION', 'Enter matching passwords.');
            return D.resetPassword(o.id, password.value, r);
          } });
      } finally { password.value = confirm.value = ''; }
    });
    const unlock = action(async o => {
      const ctx = currentGuard(); useObject(o, ctx);
      if (type(o) !== 'user' || !isLocked(o)) return;
      await edit(o, ctx, { title: 'Unlock Account', content: h('div',
        F.note('Unlock the account ' + o.distinguishedName + '?'),
        F.note('This clears the current lockout and failed-password counter. It does not enable a disabled account.')),
        submit: r => D.unlockAccount(o.id, r) });
    });
    const membership = action(async (o, direction) => {
      const ctx = currentGuard(); useObject(o, ctx);
      const group = direction === 'members';
      const response = await (group ? D.members(o.id) : D.memberOf(o.id));
      ctx.guard();
      if (response.directoryRevision !== ctx.revision) throw fail('DIRECTORY_REVISION_CONFLICT', 'Refresh before editing membership.');
      const current = (group ? response.result.members : response.result.groups).map(row => group ? row.object : row.group);
      const candidates = ctx.state.objects.filter(p => p.id !== o.id && (group ? principal(p) : type(p) === 'group'));
      const add = field('addMember', F.select(selectOptions(candidates.filter(p => !current.some(c => c.id === p.id))), ''));
      const remove = field('removeMember', F.select(selectOptions(current), ''));
      await edit(o, ctx, { title: o.rdnValue + (group ? ' - Members' : ' - Member Of'), width: 650,
        content: h('div', F.textarea({ value: current.map(p => p.distinguishedName).join('\n'), rows: 8, readOnly: true }),
          F.row('Add:', add), F.row('Remove:', remove), F.note('Select one change. Primary group and nested membership rules are enforced by Host.')),
        submit: r => {
          if (!!add.value === !!remove.value) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Select exactly one member to add or remove.');
          const id = add.value || remove.value;
          const ids = group ? [o.id, id] : [id, o.id];
          return (add.value ? D.addMember : D.removeMember)(...ids, r);
        } });
    });
    // Ordered ACL projection: show stored ACE order and inherited entries
    // separately. Edits are individual Host transactions, never local ACL edits.
    const accessRights = [
      ['Generic All', '0x10000000'], ['Generic Read', '0x80000000'],
      ['Generic Write', '0x40000000'], ['Generic Execute', '0x20000000'],
      ['Create Child', '0x00000001'], ['Delete Child', '0x00000002'],
      ['List Children', '0x00000004'], ['Validated Write / Self', '0x00000008'],
      ['Read Property', '0x00000010'], ['Write Property', '0x00000020'],
      ['Delete Tree', '0x00000040'], ['List Object', '0x00000080'],
      ['Control Access (Extended Right)', '0x00000100'], ['Delete', '0x00010000'],
      ['Read Control', '0x00020000'], ['Write DACL', '0x00040000'], ['Write Owner', '0x00080000']
    ];
    const hex = n => '0x' + (n >>> 0).toString(16).padStart(8, '0');
    function accessMask(value) {
      if (!/^(?:0x[0-9a-f]{1,8}|\d{1,10})$/i.test(value.trim())) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Enter a 32-bit hexadecimal or decimal access mask.');
      const mask = Number(value.trim());
      if (!Number.isSafeInteger(mask) || mask < 1 || mask > 0xffffffff) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'The access mask must be between 1 and 0xffffffff.');
      return mask;
    }
    function guid(value) {
      const normalized = value.trim().replace(/^\{|\}$/g, '').toLowerCase();
      if (normalized && !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(normalized)) {
        throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Enter a valid Schema GUID.');
      }
      return normalized || undefined;
    }
    function maskField(name, initial) {
      const input = field(name, F.text({ value: initial }));
      const preset = F.select([{ value: '', label: 'Choose a right…' }, ...accessRights.map(([label, value]) => ({ label, value }))], '');
      preset.addEventListener('change', () => { if (preset.value) input.value = preset.value; });
      return { input, node: h('div', preset, input) };
    }
    function principalLabel(sid, ctx) {
      if (!sid) return 'Not set';
      const special = {
        'S-1-1-0': 'Everyone', 'S-1-5-18': 'SYSTEM', 'S-1-5-11': 'Authenticated Users',
        'S-1-5-10': 'SELF', 'S-1-3-0': 'CREATOR OWNER', 'S-1-3-1': 'CREATOR GROUP', 'S-1-3-4': 'OWNER RIGHTS',
        'S-1-5-32-544': 'Administrators'
      };
      const name = special[sid] || ctx.state.objects.find(o => o.objectSid === sid)?.rdnValue;
      return name ? name + ' (' + sid + ')' : sid;
    }
    const security = action(async (o, advanced = false) => {
      const ctx = currentGuard(); useObject(o, ctx);
      const response = await D.effectiveSecurity(o.id);
      ctx.guard();
      if (response.directoryRevision !== ctx.revision) throw fail('DIRECTORY_REVISION_CONFLICT', 'The security descriptor changed. Refresh and reopen it.');
      const projection = response.result;
      const descriptor = projection.explicit;
      const saclReadable = projection.saclReadable === true;
      const protectedDacl = descriptor.controlFlags.includes('DACL_PROTECTED');
      const entries = [];
      for (const section of ['dacl', ...(saclReadable && advanced ? ['sacl'] : [])]) {
        for (const [index, ace] of descriptor[section].entries()) entries.push({ id: section + ':explicit:' + index, section, index, source: 'Explicit', ace });
        for (const [index, ace] of projection.inherited[section].entries()) entries.push({ id: section + ':inherited:' + index, section, index, source: 'Inherited', ace });
      }
      const frame = WS.ui.modal({ title: advanced ? 'Advanced Security Settings for ' + o.rdnValue : o.rdnValue + ' - Security',
        width: 780, className: 'w32-dlg hosted-aduc-security', closeValue: null });
      frame.box.style.maxWidth = 'calc(100vw - 24px)';
      frame.box.style.maxHeight = 'calc(100vh - 48px)';
      frame.body.style.minHeight = '0';
      frame.body.style.overflowY = 'auto';
      dialogs.set(frame, ctx.identityGuard);
      const details = F.textarea({ rows: 4, readOnly: true });
      const select = row => {
        details.value = row ? [
          'Trustee SID: ' + row.ace.trusteeSid,
          'Access mask: ' + hex(row.ace.accessMask),
          'Object type GUID: ' + (row.ace.objectTypeGuid || 'All applicable types'),
          'Inherited object type GUID: ' + (row.ace.inheritedObjectTypeGuid || 'All applicable classes'),
          'Inheritance flags: ' + (row.ace.inheritanceFlags.join(', ') || 'None'),
          'Propagation flags: ' + (row.ace.propagationFlags.join(', ') || 'None')
        ].join('\n') : '';
      };
      const list = WS.ui.listView({
        columns: [
          { key: 'source', label: 'Source', width: 85 },
          { key: 'section', label: 'ACL', width: 55, value: row => row.section.toUpperCase() },
          { key: 'order', label: 'Index', width: 50, value: row => row.index },
          { key: 'type', label: 'Type', width: 60, value: row => row.ace.aceType },
          { key: 'principal', label: 'Principal', width: 280, value: row => principalLabel(row.ace.trusteeSid, ctx) },
          { key: 'mask', label: 'Access mask', width: 110, value: row => hex(row.ace.accessMask) }
        ],
        rows: () => entries, getId: row => row.id, multi: false, sortKey: null,
        onSelect: rows => select(rows[0]), onActivate: select
      });
      list.el.classList.add('hosted-acl-entries');
      list.el.style.height = '205px';
      list.el.style.minHeight = '100px';
      const close = () => frame.close(null);
      const complete = async promise => {
        const result = await promise;
        if (result?.ok) close();
      };
      const add = action(async () => {
        ctx.guard();
        const sid = field('trusteeSid', F.text());
        const known = F.select([{ value: '', label: 'Choose a visible principal…' },
          ...ctx.state.objects.filter(p => p.objectSid && principal(p)).map(p => ({ value: p.objectSid, label: p.rdnValue + ' (' + p.objectSid + ')' })),
          { value: 'S-1-5-11', label: 'Authenticated Users' }, { value: 'S-1-1-0', label: 'Everyone' },
          { value: 'S-1-5-10', label: 'SELF' }, { value: 'S-1-3-4', label: 'OWNER RIGHTS' },
          { value: 'S-1-3-0', label: 'CREATOR OWNER' }, { value: 'S-1-3-1', label: 'CREATOR GROUP' }], '');
        known.addEventListener('change', () => { if (known.value) sid.value = known.value; });
        const aceType = field('aceType', F.select(['allow', 'deny'], 'allow'));
        const mask = maskField('accessMask', '0x00000020');
        const objectType = field('objectTypeGuid', F.text());
        const inheritedType = field('inheritedObjectTypeGuid', F.text());
        const appliesTo = field('appliesTo', F.select([
          { value: 'this', label: 'This object only' }, { value: 'all', label: 'This object and descendants' },
          { value: 'descendants', label: 'Descendant objects only' }], 'this'));
        const noPropagate = field('noPropagate', F.checkbox('Apply only to immediate children', false));
        const insertion = field('aceIndex', F.number({ value: descriptor.dacl.length, min: 0, max: descriptor.dacl.length }));
        await complete(edit(o, ctx, {
          title: 'Permission Entry for ' + o.rdnValue, width: 660,
          content: h('div', F.row('Principal:', h('div', known, sid)), F.row('Type:', aceType), F.row('Access mask:', mask.node),
            F.row('Object type GUID:', objectType), F.row('Inherited class GUID:', inheritedType),
            F.row('Applies to:', appliesTo), noPropagate, F.row('Explicit ACE index:', insertion),
            F.note('ACE order matters. Enter the insertion index explicitly; existing ACEs are not reordered.')),
          submit: revision => {
            const trusteeSid = sid.value.trim().toUpperCase();
            const index = Number(insertion.value);
            if (!/^S-1-(?:\d+-)*\d+$/.test(trusteeSid)) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Enter a valid trustee SID.');
            if (!insertion.value || !Number.isInteger(index) || index < 0 || index > descriptor.dacl.length) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'The insertion index is invalid.');
            const objectTypeGuid = guid(objectType.value), inheritedObjectTypeGuid = guid(inheritedType.value);
            const inherits = appliesTo.value !== 'this';
            if (!inherits && (inheritedObjectTypeGuid || noPropagate.checked)) throw fail('DIRECTORY_SCHEMA_VIOLATION', 'Inheritance settings require descendants.');
            return D.addAce(o.id, 'dacl', {
              aceType: aceType.value, trusteeSid, accessMask: accessMask(mask.input.value),
              ...(objectTypeGuid ? { objectTypeGuid } : {}), ...(inheritedObjectTypeGuid ? { inheritedObjectTypeGuid } : {}),
              inheritanceFlags: inherits ? ['container-inherit', 'object-inherit'] : [],
              propagationFlags: [...(appliesTo.value === 'descendants' ? ['inherit-only'] : []), ...(noPropagate.checked ? ['no-propagate'] : [])],
              inherited: false
            }, index, revision);
          }
        }));
      });
      const remove = action(async () => {
        ctx.guard();
        const row = list.selected()[0];
        if (!row || row.source !== 'Explicit' || row.section !== 'dacl') throw fail('DIRECTORY_OBJECT_PROTECTED', 'Select an explicit DACL entry. Inherited and audit entries cannot be removed here.');
        await complete(edit(o, ctx, {
          title: 'Remove Permission Entry', okLabel: 'Yes',
          content: F.note('Remove explicit DACL index ' + row.index + ' for ' + principalLabel(row.ace.trusteeSid, ctx) + '?'),
          submit: revision => D.removeAce(o.id, 'dacl', row.index, revision)
        }));
      });
      const takeOwnership = action(async () => {
        ctx.guard();
        const session = await D.session();
        ctx.guard();
        if (!session.authenticated || !session.principalSid) throw fail('AuthenticationRequired', 'Sign in before taking ownership.');
        await complete(edit(o, ctx, {
          title: 'Take Ownership', okLabel: 'Yes',
          content: h('div', F.row('Current owner:', F.value(principalLabel(descriptor.ownerSid, ctx))),
            F.row('New owner:', F.value(principalLabel(session.principalSid, ctx))),
            F.note('Take ownership as the current authenticated account. Host must grant WRITE_OWNER. Arbitrary owner assignment is not supported.')),
          submit: revision => D.takeOwnership(o.id, revision)
        }));
      });
      const inheritance = action(async () => {
        ctx.guard();
        const flags = descriptor.controlFlags.filter(flag => flag !== 'DACL_PROTECTED');
        if (!protectedDacl) flags.push('DACL_PROTECTED');
        await complete(edit(o, ctx, {
          title: protectedDacl ? 'Enable Inheritance' : 'Disable Inheritance', okLabel: 'Yes',
          content: F.note(protectedDacl
            ? 'Enable inherited DACL entries from parent objects.'
            : 'Remove inherited DACL projections. Explicit entries are retained. Converting inherited entries to explicit entries is not supported.'),
          submit: revision => D.setSecurityControlFlags(o.id, flags, revision)
        }));
      });
      const mask = maskField('effectiveMask', '0x00000020');
      const objectGuid = field('effectiveObjectTypeGuid', F.text());
      const checkResult = F.textarea({ rows: 4, readOnly: true });
      checkResult.classList.add('hosted-effective-access-result');
      const check = action(async () => {
        ctx.guard();
        checkResult.value = 'Checking…';
        try {
          const checked = await D.checkAccess(o.id, accessMask(mask.input.value), guid(objectGuid.value));
          ctx.guard();
          if (!frame.shade.isConnected) return;
          if (checked.directoryRevision !== ctx.revision) throw fail('DIRECTORY_REVISION_CONFLICT', 'Refresh the security descriptor.');
          const r = checked.result;
          checkResult.value = [
            r.granted ? 'Granted' : 'Denied', 'Principal SID: ' + r.principalSid,
            'Requested: ' + hex(r.requestedAccessMask) + ' • Granted: ' + hex(r.grantedAccessMask) + ' • Remaining: ' + hex(r.remainingAccessMask),
            'Matched ACE indexes (effective DACL): ' + r.matchedAceIndexes.join(', ') + ' • Reason: ' + r.reason
          ].join('\n');
        } catch (cause) {
          if (frame.shade.isConnected) checkResult.value = errorText(cause);
        }
      });
      frame.body.appendChild(h('div.w32.aduc-form', F.note(o.distinguishedName),
        F.row('Owner:', h('div', F.value(principalLabel(descriptor.ownerSid, ctx)),
          advanced ? F.button('Take ownership…', takeOwnership) : null)),
        F.row('Primary group:', F.value(principalLabel(descriptor.groupSid, ctx))),
        F.note('Directory Revision ' + ctx.revision + ' • Security Descriptor Revision ' + descriptor.revision),
        F.note(protectedDacl ? 'DACL inheritance disabled' : 'DACL inheritance enabled'),
        list.el, details,
        advanced ? h('div.aduc-buttons', F.button('Add…', add), F.button('Remove…', remove),
          F.button(protectedDacl ? 'Enable inheritance…' : 'Disable inheritance…', inheritance)) : null,
        advanced ? F.group('Effective Access — current authenticated account', F.row('Access mask:', mask.node),
          F.row('Object type GUID:', objectGuid), F.button('Check access', check), checkResult,
          F.note('Checks the current Host token only. This is not a prediction for another principal.')) : null,
        advanced ? F.note(saclReadable ? 'SACL entries are displayed for reference; audit configuration is not editable here.'
          : 'The SACL is not readable in this session.') : null));
      if (!advanced) frame.footer.append(F.button('Advanced…', () => { close(); void security(o, true); }));
      frame.footer.append(F.button('Close', close));
      await frame.promise;
      dialogs.delete(frame);
    });

    const createMenu = p => canNew(p) && !loading ? [
      { label: '&User', icon: I.newUser, action: () => createObject(p, 'user') },
      { label: '&Group', icon: I.newGroup, action: () => createObject(p, 'group') },
      ['domainDNS', 'organizationalUnit'].includes(type(p)) ? { label: '&Organizational Unit', icon: I.newOU, action: () => createObject(p, 'organizationalUnit') } : null,
      { label: '&Computer', icon: I.adComputer, action: () => createObject(p, 'computer') }
    ].filter(Boolean) : [];
    const menu = o => {
      if (!o || loading) return [];
      const enabled = accountEnabled(o);
      return [
        canNew(o) ? { label: '&New', items: () => createMenu(o) } : null,
        { label: '&Security...', icon: I.key, action: () => security(o) },
        type(o) === 'user' ? { label: 'Reset &Password...', action: () => reset(o) } : null,
        type(o) === 'user' && isLocked(o) ? { label: '&Unlock Account', action: () => unlock(o) } : null,
        enabled === false ? { label: '&Enable Account', action: () => setEnabled(o, true) } : null,
        enabled === true ? { label: '&Disable Account', action: () => setEnabled(o, false) } : null,
        type(o) === 'group' ? { label: '&Members...', action: () => membership(o, 'members') } : null,
        principal(o) ? { label: 'Member &Of...', action: () => membership(o, 'memberOf') } : null,
        !['domainDNS', 'builtinDomain'].includes(type(o)) ? { label: '&Move...', action: () => moveObject(o) } : null,
        !['domainDNS', 'builtinDomain'].includes(type(o)) ? { label: 'Rena&me', action: () => renameObject(o) } : null,
        !['domainDNS', 'builtinDomain'].includes(type(o)) ? { label: '&Delete', action: () => removeObject(o) } : null
      ].filter(Boolean);
    };
    function locate(o) {
      if (!snapshot || !get(o.id)) return;
      const path = [], seen = new Set();
      for (let p = isContainer(o) ? o : get(o.parentId); p && !seen.has(p.id); p = get(p.parentId)) {
        seen.add(p.id); path.unshift(p.id);
      }
      mmc.selectPath([rootId, ...path]);
      if (!isContainer(o) && mmc.list) { mmc.list.select([o.id]); mmc.list.focus(); }
    }
    function view(p) {
      return { columns: cols, rows: () => children(p.id), getId: o => o.id, icon: rowIcon, multi: false, sortKey: 'rdnValue',
        status, menu: rows => rows.length ? menu(rows[0]) : canNew(p) ? [{ label: '&New', items: () => createMenu(p) }] : [],
        properties, onActivate: o => isContainer(o) ? locate(o) : properties(o), delete: rows => rows.length === 1 && removeObject(rows[0]), rename: renameObject,
        itemLabel: o => o.rdnValue,
        toolbar: [
          { icon: I.newUser, title: 'Create a new user in the current container', enabled: () => !loading && canNew(p), action: () => createObject(p, 'user') },
          { icon: I.newGroup, title: 'Create a new group in the current container', enabled: () => !loading && canNew(p), action: () => createObject(p, 'group') },
          { icon: I.newOU, title: 'Create a new organizational unit in the current container', enabled: () => !loading && ['domainDNS', 'organizationalUnit'].includes(type(p)), action: () => createObject(p, 'organizationalUnit') },
          { icon: I.adComputer, title: 'Create a new computer in the current container', enabled: () => !loading && canNew(p), action: () => createObject(p, 'computer') },
          { icon: I.key, title: 'Security settings', enabled: () => !loading, action: rows => security(rows[0] || p) }
        ]
      };
    }
    const node = o => ({ id: o.id, label: type(o) === 'domainDNS' ? snapshot.domain.dnsName : o.rdnValue,
      icon: rowIcon(o), expanded: type(o) === 'domainDNS',
      children: () => children(o.id).filter(isContainer).map(node), menu: () => menu(o), properties: () => properties(o), view: () => view(o) });
    const signIn = action(async () => {
      const username = field('username', F.text({ value: 'Administrator' }));
      const password = field('password', F.text({ password: true }));
      try {
        const answer = await WS.ui.dialog({ title: 'Connect to Host Directory', width: 420,
          content: h('div.w32.aduc-form', F.row('User name:', username), F.row('Password:', password)),
          buttons: [{ label: 'Sign in', primary: true }, { label: 'Cancel', cancel: true }] });
        if (!closed && answer === 'Sign in') await D.signIn(username.value, password.value);
      } finally { password.value = ''; }
    });
    const signOut = action(async () => { await D.signOut(); });
    function rootView() {
      const root = snapshot && get(snapshot.domain.rootObjectId);
      return root ? { columns: cols, rows: () => [root], icon: rowIcon, getId: o => o.id, multi: false, onActivate: locate, status }
        : { render: host => {
          const note = F.note(message);
          host.appendChild(h('div.aduc-empty.w32', h('h3', 'Host Directory'), note,
            F.button('Sign in…', signIn), F.button('Refresh', refresh)));
          return { refresh: () => { note.textContent = message; } };
        }, status };
    }
    async function refresh() {
      if (closed) return;
      const id = ++generation;
      closeDialogs(true);
      let selected = mmc?.current()?.id;
      let sameIdentity = false;
      if (snapshot) {
        try { snapshot.guard(); sameIdentity = true; } catch (_) { snapshot = null; selected = null; }
      }
      loading = true;
      message = 'Connecting to Host Directory…';
      mmc.refresh();
      try {
        const guard = D.captureIdentityGuard();
        const session = await D.session();
        guard();
        if (closed || id !== generation) return;
        if (!session.authenticated) {
          closeDialogs(); snapshot = null; message = 'Sign in with a domain account to read the directory.'; return;
        }
        const domain = await D.domain();
        const query = await D.searchAll({ partitionId: domain.result.namingContextPartitionId, scope: 'subtree' });
        guard();
        if (closed || id !== generation) return;
        if (domain.directoryRevision !== query.directoryRevision) throw fail('DIRECTORY_REVISION_CONFLICT', 'The directory changed while loading. Refresh again.');
        const byId = new Map(query.objects.map(o => [o.id, o])), index = new Map();
        for (const o of query.objects) {
          if (!o.parentId || !byId.has(o.parentId)) continue;
          if (!index.has(o.parentId)) index.set(o.parentId, []);
          index.get(o.parentId).push(o);
        }
        for (const values of index.values()) values.sort((a, b) => a.rdnValue.localeCompare(b.rdnValue));
        snapshot = { domain: domain.result, objects: query.objects, byId, children: index, revision: query.directoryRevision, guard };
        message = 'Directory Revision ' + snapshot.revision;
      } catch (cause) {
        if (!closed && id === generation) { closeDialogs(); snapshot = null; message = errorText(cause); }
      } finally {
        if (!closed && id === generation) {
          loading = false;
          mmc.refresh();
          const root = snapshot && get(snapshot.domain.rootObjectId);
          if (root && (!sameIdentity || selected === rootId || !get(selected))) locate(root);
          else if (root && selected && get(selected)) locate(get(selected));
          mmc.setStatus(status(mmc.selection()));
        }
      }
    }
    mmc = WS.mmc.create({ app: 'dsa', title, icon: I.adRoot, width: 1080, height: 680,
      select: rootId, nodes: () => [{ id: rootId, label: title, icon: I.adRoot, expanded: true,
        children: () => snapshot && get(snapshot.domain.rootObjectId) ? [node(get(snapshot.domain.rootObjectId))] : [],
        view: rootView, menu: () => [{ label: 'Sign in…', action: signIn }, { label: 'Sign out', action: signOut }] }],
      fileMenu: () => [{ label: 'Sign in…', action: signIn }, { label: 'Sign out', action: signOut }],
      onRefresh: refresh, onClose: () => { closed = true; ++generation; closeDialogs(); snapshot = null; unsubscribe(); }
    });
    mmc.win.body.classList.add('hosted-aduc');
    const unsubscribe = D.subscribe(refresh);
    const controller = { mmc, refresh, locate };
    mmc.win.aduc = controller;
    if (opts.onCreate) opts.onCreate(controller);
    void refresh();
    return mmc.win;
  }

  function launch(opts = {}) {
    if (WS.directory && WS.directory.hosted()) return launchHosted(opts);
    let advanced = false, filter = null, mmc;
    const controller = { get advanced() { return advanced; }, get filter() { return filter; },
      setAdvanced(value) { advanced = !!value; mmc.refresh(); }, setFilter(types) { filter = types && new Set(types); mmc.refresh(); }, locate,
      get mmc() { return mmc; } };
    function locate(o) {
      if (!o || !A.get(o.id)) return;
      const path = []; for (let p = A.isContainer(o) ? o : A.get(o.parentId); p; p = A.get(p.parentId)) path.unshift(p.id);
      mmc.selectPath(['aduc-root', ...path]);
      if (!A.isContainer(o) && mmc.list) { mmc.list.select([o.id]); mmc.list.focus(); }
    }
    function createItems(p) {
      const after = promise => { if (promise) promise.then(r => { const o = r && (r.object || r.data && r.data.object); if (o) { mmc.refresh(); if (mmc.list) mmc.list.select([o.id]); } }); };
      return [
        { label: '&User', icon: I.newUser, action: () => after(newUser(p.id)) },
        { label: '&Group', icon: I.newGroup, action: () => after(newGroup(p.id)) },
        ['domainDNS', 'organizationalUnit'].includes(p.type) ? { label: '&Organizational Unit', icon: I.newOU, action: () => after(newOU(p.id)) } : null,
        { label: '&Computer', icon: I.adComputer, action: () => after(newComputer(p.id)) }
      ].filter(Boolean);
    }
    const scopeMenu = p => [canCreate(p) ? { label: '&New', items: () => createItems(p) } : null, ...rowMenu([p], controller)];
    const properties = o => WS.aduc.properties(o.id, { advanced });
    const viewFor = p => ({ columns, getId: o => o.id, icon, sortKey: 'name',
      rows: () => A.children(p.id, { advanced }).filter(o => !filter || filter.has(o.type)),
      menu: rows => rows.length ? rowMenu(rows, controller) : [canCreate(p) ? { label: '&New', items: () => createItems(p) } : null, { label: '&Find...', action: () => find(p.id, { advanced, console: controller }) }],
      properties, onActivate: o => A.isContainer(o) ? locate(o) : properties(o),
      delete: remove, rename: o => { if (!o.critical) rename(o.id); }, itemLabel: o => o.name,
      status: rows => rows.length ? rows.length + ' object(s) selected' : A.children(p.id, { advanced }).filter(o => !filter || filter.has(o.type)).length + ' object(s)',
      toolbar: [
        { icon: I.newUser, title: 'Create a new user in the current container', enabled: () => canCreate(p), action: () => newUser(p.id) },
        { icon: I.newGroup, title: 'Create a new group in the current container', enabled: () => canCreate(p), action: () => newGroup(p.id) },
        { icon: I.newOU, title: 'Create a new organizational unit in the current container', enabled: () => ['domainDNS', 'organizationalUnit'].includes(p.type), action: () => newOU(p.id) },
        { icon: I.find, title: 'Find objects in Active Directory', action: () => find(p.id, { advanced, console: controller }) }
      ] });
    const node = o => ({ id: o.id, label: o.type === 'domainDNS' ? A.domain() : o.name, icon: icon(o),
      expanded: o.type === 'domainDNS', children: () => A.children(o.id, { advanced }).filter(A.isContainer).sort((a, b) => a.name.localeCompare(b.name)).map(node),
      menu: () => scopeMenu(o), properties: () => properties(o), view: () => viewFor(o) });
    const disconnected = () => ({ render: host => { host.appendChild(h('div.aduc-empty.w32', h('h3', 'No domain is available'),
      F.note('Install Active Directory Domain Services and promote this server to a domain controller to manage its directory.'),
      F.button('Open Server Manager', () => WS.sm.open('dashboard')))); } });
    mmc = WS.mmc.create({ app: 'dsa', title, icon: I.adRoot, width: 1080, height: 680, topics: ['ad', 'system', 'features'],
      select: A.root() ? ['aduc-root', A.root().id] : 'aduc-root',
      nodes: () => [{ id: 'aduc-root', label: title, icon: I.adRoot, expanded: true,
        children: () => A.root() ? [node(A.root())] : [],
        menu: () => A.root() ? [{ label: '&Find...', action: () => find(A.root().id, { advanced, console: controller }) }] : [],
        view: () => A.root() ? { columns, getId: o => o.id, icon, rows: () => [{ ...A.root(), name: A.domain() }], onActivate: locate } : disconnected() }],
      viewMenu: () => [
        { label: '&Advanced Features', checked: advanced, action: () => controller.setAdvanced(!advanced) },
        { label: '&Filter Options...', action: () => {
          const types = ['builtinDomain', 'organizationalUnit', 'container', 'user', 'group', 'computer', 'foreignSecurityPrincipal'];
          const choices = types.map(t => F.checkbox(labels[t], !filter || filter.has(t)));
          WS.ui.dialog({ title: 'Filter Options', width: 380, content: h('div.w32', F.note('Show the following types of objects:'), ...choices),
            buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] }).then(r => { if (r === 'OK') controller.setFilter(types.filter((t, i) => choices[i].checked)); });
        } }
      ] });
    mmc.win.aduc = controller;
    if (opts.onCreate) opts.onCreate(controller);
    return mmc.win;
  }

  WS.aduc = { launch, newUser, newGroup, newOU, newComputer, resetPassword, setEnabled, addToGroup, rename, move, remove, find,
    icon, labels, columns, field, formDialog };
  WS.apps.register({ id: 'dsa', name: title, icon: I.adRoot, launch, keywords: ['aduc', 'dsa.msc', 'users', 'groups'] });
})();
