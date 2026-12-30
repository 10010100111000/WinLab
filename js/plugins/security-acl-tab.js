/* Shared Security (ACL) Property-Sheet Tab Plugin.
 * Registers ONE UI component into multiple Windows desktop extension point slots:
 *   - 'aduc.object.properties' (Active Directory Users and Computers)
 *   - 'fs.item.properties'     (File Explorer file/folder Properties)
 * Uses real object/session facts and avoids duplicating Security UI across apps.
 * Layout follows the classic Windows security page: principal list box with
 * object icons, Edit... under it, then the Permission / Allow / Deny grid
 * (styles: .acl-* in css/ui.css). */
(function () {
  'use strict';
  const WS = window.WS;
  if (!WS || !WS.plugins || typeof WS.plugins.registerSlot !== 'function') return;

  const h = () => WS.util.h;
  /** User or group icon for a principal SID, as the list box draws it. */
  function principalIcon(sid) {
    const I = WS.icons || {};
    const s = String(sid || '').toUpperCase();
    const wellKnownGroup = /^S-1-5-32-/.test(s)
      || ['S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1', 'S-1-5-7'].includes(s);
    const samGroup = WS.sam && typeof WS.sam.groups === 'function'
      && WS.sam.groups().some(g => String(g.sid).toLowerCase() === s.toLowerCase());
    return (wellKnownGroup || samGroup) ? (I.adGroup || '') : (I.adUser || '');
  }
  function principalItem(sid, label, o = {}) {
    const el = h()('div.acl-item' + (o.selected ? '.sel' : '') + (o.dim ? '.dim' : ''),
      o.onClick ? { onClick: o.onClick } : null,
      h()('span.ic', { html: principalIcon(sid) }), h()('span', label));
    return el;
  }

  function renderSecurityView(config) {
    const F = WS.ui && WS.ui.f;
    if (!WS.util.h || !F) return document.createElement('div');
    const lw = { labelWidth: 115 };
    const rows = [];
    if (config.objectName) rows.push(F.row('Object name:', F.value(config.objectName), lw));
    if (config.objectSid) rows.push(F.row('Object SID:', F.value(config.objectSid), lw));
    if (config.owner) rows.push(F.row('Owner:', F.value(config.owner), lw));
    if (config.dn) rows.push(F.row('Distinguished name:', F.value(config.dn), lw));
    if (Array.isArray(config.entries) && config.entries.length > 0) {
      rows.push(h()('div.acl-label', 'Group or user names:'));
      const list = h()('div.acl-list');
      for (const entry of config.entries)
        list.appendChild(principalItem(entry.sid, `${entry.principal}  (${entry.rights})`));
      rows.push(list);
    }
    if (config.note) rows.push(h()('div.acl-note', config.note));
    return h()('div.acl', ...rows);
  }

  // Slot 1: ADUC Object Properties -> Security tab
  WS.plugins.registerSlot('aduc.object.properties', {
    id: 'security-acl-tab',
    label: 'Security',
    capability: 'ad',
    order: 200,
    when: ctx => !!(ctx && ctx.object),
    render: ctx => {
      const o = ctx.object;
      const A = ctx.ad;
      const dn = A && typeof A.dn === 'function' ? A.dn(o) : o.dn || '';
      const entries = [];
      if (Array.isArray(o.acl)) {
        for (const ace of o.acl) {
          entries.push({
            sid: ace.trusteeSid || '',
            principal: String(ace.trustee || ace.trusteeSid || 'Unknown'),
            rights: `${ace.type || 'Allow'}: ${ace.rights || ace.accessMask || ''}`
          });
        }
      }
      return renderSecurityView({
        objectName: o.name,
        objectSid: o.sid || '(not assigned)',
        owner: o.owner || 'Domain Admins',
        dn,
        entries,
        note: entries.length === 0
          ? 'Effective ACLs are enforced authoritatively by the Host Directory Engine and visualized in AD Topology (BloodHound).'
          : undefined
      });
    }
  });

  // Slot 2: File Explorer Item Properties -> Security tab.
  // Real NTFS DACL from the file-system model: view, Edit (Add/Remove
  // principals, Allow/Deny basic rights), Advanced (owner, permission
  // entries, inheritance switch) and Effective Access, all evaluated
  // and mutated through WS.fs — the same DACL icacls and Get-Acl see.
  // Editing requires WRITE_DAC; without it the Edit button is the UAC
  // shield and elevates first, as in real Explorer.
  const RIGHTS = [['F', 'Full control'], ['M', 'Modify'], ['RX', 'Read & execute'], ['R', 'Read'], ['W', 'Write']];
  const rightsLabel = r => (RIGHTS.find(([k]) => k === r) || [r, r])[1];
  const COVER = { F: ['F', 'M', 'RX', 'R', 'W'], M: ['M', 'RX', 'R', 'W'], RX: ['RX', 'R'], R: ['R'], W: ['W'] };

  function fsSecurityTab(ctx) {
    const F = WS.ui.f;
    const root = h()('div.acl');
    let selectedSid = null;

    const load = () => {
      try { return WS.fs.getSecurity(ctx.path); } catch (e) { return { error: e }; }
    };
    const principalsOf = security => {
      const seen = new Map();
      for (const ace of security.aces) if (!seen.has(ace.sid.toLowerCase())) seen.set(ace.sid.toLowerCase(), ace.sid);
      return [...seen.values()];
    };
    const canWriteDac = () => {
      const s = WS.session;
      if (!s || !s.principalSid) return false;
      const token = s.uac && s.uac.currentToken;
      const sids = (token && token.tokenSids) || s.tokenSids || [s.principalSid];
      const denyOnly = new Set(((token && token.denyOnlySids) || []).map(x => x.toLowerCase()));
      return WS.fs.effectiveAccess(ctx.path, null,
        sids.filter(x => !denyOnly.has(x.toLowerCase())), s.principalSid).writeDac;
    };
    const elevatedIdentity = async () => {
      if (canWriteDac()) return WS.session;
      return WS.sec.requestElevation('File Explorer');
    };
    /** Permission / Allow / Deny grid; boxFor(key, 'allow'|'deny') -> checkbox control. */
    const permGrid = boxFor => {
      const table = h()('table.acl-perm',
        h()('tr', h()('th', 'Permission'), h()('th.c', 'Allow'), h()('th.c', 'Deny')));
      for (const [key, label] of RIGHTS)
        table.appendChild(h()('tr',
          h()('td', label),
          h()('td.c', boxFor(key, 'allow')),
          h()('td.c', boxFor(key, 'deny'))));
      return table;
    };

    function refresh() {
      root.replaceChildren();
      const security = load();
      if (security.error) {
        root.appendChild(F.note(security.error.code === 'AccessDenied'
          ? 'You do not have permission to view or edit this object\'s permission settings.'
          : 'The security descriptor could not be read.'));
        return;
      }
      const principals = principalsOf(security);
      if (!principals.some(sid => sid.toLowerCase() === String(selectedSid).toLowerCase()))
        selectedSid = principals[0] || null;
      root.appendChild(F.row('Object name:', F.value(ctx.path), { labelWidth: 115 }));
      root.appendChild(h()('div.acl-label', 'Group or user names:'));
      const list = h()('div.acl-list');
      for (const sid of principals)
        list.appendChild(principalItem(sid, WS.fs.sidName(sid), {
          selected: sid === selectedSid,
          onClick: () => { selectedSid = sid; refresh(); }
        }));
      root.appendChild(list);
      root.appendChild(h()('div.acl-btnrow.right',
        F.button('Edit...', () => editPermissions())));
      if (selectedSid) {
        root.appendChild(h()('div.acl-label',
          `Permissions for ${WS.fs.sidName(selectedSid)}`));
        const aces = security.aces.filter(ace => ace.sid.toLowerCase() === selectedSid.toLowerCase());
        root.appendChild(permGrid((key, type) => F.checkbox('',
          aces.some(ace => ace.type === type && (COVER[ace.rights] || []).includes(key)),
          { disabled: true })));
      }
      if (security.protected) root.appendChild(F.note('Inheritance is disabled for this object.'));
      root.appendChild(h()('div.acl-foot',
        h()('div.acl-note', 'For special permissions or advanced settings, click Advanced.'),
        F.button('Advanced', () => advanced())));
    }

    async function editPermissions() {
      const identity = await elevatedIdentity();
      if (!identity) return;
      const security = load();
      if (security.error) return;
      const isDir = ctx.stat.type === 'dir';
      // Working copy of explicit ACEs, one Allow and one Deny bundle
      // per principal; inherited ACEs are shown but not editable here.
      const work = new Map();
      const entryFor = sid => {
        const key = sid.toLowerCase();
        if (!work.has(key)) work.set(key, { sid, allow: null, deny: null, oi: isDir, ci: isDir, inheritedOnly: true });
        return work.get(key);
      };
      for (const ace of security.aces) {
        const e = entryFor(ace.sid);
        if (ace.inherited) continue;
        e.inheritedOnly = false;
        e.oi = !!ace.oi; e.ci = !!ace.ci;
        e[ace.type] = ace.rights;
      }
      let current = selectedSid && work.has(selectedSid.toLowerCase())
        ? selectedSid : [...work.values()][0]?.sid;
      const body = h()('div.acl');
      const renderBody = () => {
        body.replaceChildren();
        body.appendChild(h()('div.acl-label', 'Group or user names:'));
        const list = h()('div.acl-list');
        for (const e of work.values())
          list.appendChild(principalItem(e.sid,
            WS.fs.sidName(e.sid) + (e.inheritedOnly ? ' (inherited)' : ''), {
              selected: e.sid === current,
              dim: e.inheritedOnly,
              onClick: () => { current = e.sid; renderBody(); }
            }));
        body.appendChild(list);
        const addBtn = F.button('Add...', async () => {
          const name = await WS.ui.inputBox({ title: 'Select Users or Groups',
            prompt: 'Enter the object name to select:' });
          if (!name) return;
          await WS.sam.refresh();
          const sid = WS.sam.principalSid(name.replace(/^BUILTIN\\/i, ''));
          if (!sid) {
            await WS.ui.msgbox({ title: 'Select Users or Groups', icon: 'error',
              message: `An object named "${name}" cannot be found.` });
            return;
          }
          const e = entryFor(sid);
          e.inheritedOnly = false;
          if (!e.allow && !e.deny) e.allow = 'RX';
          current = sid;
          renderBody();
        });
        const removeBtn = F.button('Remove', () => {
          const e = work.get(String(current).toLowerCase());
          if (!e || e.inheritedOnly) return;
          work.delete(String(current).toLowerCase());
          current = [...work.values()][0]?.sid;
          renderBody();
        });
        body.appendChild(h()('div.acl-btnrow', addBtn, removeBtn));
        const e = work.get(String(current).toLowerCase());
        if (e) {
          body.appendChild(h()('div.acl-label',
            `Permissions for ${WS.fs.sidName(e.sid)}`));
          body.appendChild(permGrid((key, type) => {
            const box = F.checkbox('',
              e[type] && (COVER[e[type]] || []).includes(key),
              { disabled: e.inheritedOnly });
            box.input.addEventListener('change', () => {
              e[type] = box.checked ? key : null;
              renderBody();
            });
            return box;
          }));
          if (e.inheritedOnly)
            body.appendChild(F.note('This permission is inherited from the parent object. To change it, edit the parent or disable inheritance in Advanced.'));
        }
      };
      renderBody();
      const result = await WS.ui.dialog({
        title: `Permissions for ${ctx.path.split('\\').pop()}`, content: body, width: 460,
        className: 'w32-dlg',
        buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }]
      });
      if (result !== 'OK') return;
      try {
        await WS.fs.withIdentity(identity, () => {
          const before = load();
          const explicitSids = new Set(before.aces.filter(a => !a.inherited).map(a => a.sid.toLowerCase()));
          for (const sidKey of explicitSids) {
            const e = work.get(sidKey);
            if (!e || e.inheritedOnly) WS.fs.removeAccess(ctx.path, null, sidKey, null);
          }
          for (const e of work.values()) {
            if (e.inheritedOnly) continue;
            WS.fs.removeAccess(ctx.path, null, e.sid, null);
            if (e.allow) WS.fs.grantAccess(ctx.path, null, e.sid, e.allow, e.oi, e.ci, false);
            if (e.deny) WS.fs.denyAccess(ctx.path, null, e.sid, e.deny, e.oi, e.ci, false);
          }
        });
      } catch (err) {
        await WS.ui.msgbox({ title: 'Windows Security', icon: 'error',
          message: err.code === 'AccessDenied' ? 'Access is denied.' : err.message });
      }
      refresh();
    }

    /* Advanced Security Settings, as Windows draws it: Name on top, then
     * Permissions / Auditing / Owner / Effective Access tabs over a white
     * page. Edits are staged in a working copy; OK/Apply commits through
     * WS.fs.setSecurity under an elevated identity, Cancel discards. */
    async function advanced() {
      const initial = load();
      if (initial.error) return;
      const isDir = ctx.stat.type === 'dir';
      const name = ctx.path.split('\\').pop();
      const parentPath = ctx.path.replace(/\\[^\\]+$/, '').replace(/^([A-Z]:)$/i, '$1\\');
      const clone = list => (list || []).map(ace => ({ ...ace }));
      const state = {
        tab: 'permissions',
        owner: initial.owner,
        replaceOwner: false,
        protected: !!initial.protected,
        dacl: clone(initial.aces),
        inheritedDacl: clone((initial.aces || []).filter(a => a.inherited)),
        saclProtected: !!initial.saclProtected,
        sacl: clone(initial.sacl),
        inheritedSacl: clone((initial.sacl || []).filter(a => a.inherited)),
        replaceChildPerms: false,
        replaceChildAudit: false,
        sel: { dacl: 0, sacl: 0 },
        effSid: null,
        effRows: null
      };
      let dirty = false;
      const markDirty = () => { dirty = true; render(); };

      const APPLIES = isDir ? [
        ['This folder, subfolders and files', true, true, false],
        ['This folder and subfolders', false, true, false],
        ['This folder and files', true, false, false],
        ['This folder only', false, false, false],
        ['Subfolders and files only', true, true, true],
        ['Subfolders only', false, true, true],
        ['Files only', true, false, true]
      ] : [['This file only', false, false, false]];
      const appliesLabel = ace => {
        const hit = APPLIES.find(([, oi, ci, io]) =>
          !!ace.oi === oi && !!ace.ci === ci && !!ace.io === io);
        return hit ? hit[0] : 'This folder only';
      };

      async function pickPrincipal() {
        const input = await WS.ui.inputBox({ title: 'Select Users or Groups',
          prompt: 'Enter the object name to select:' });
        if (!input) return null;
        await WS.sam.refresh();
        const sid = WS.sam.principalSid(input.replace(/^BUILTIN\\/i, ''));
        if (!sid) {
          await WS.ui.msgbox({ title: 'Select Users or Groups', icon: 'error',
            message: `An object named "${input}" cannot be found.` });
          return null;
        }
        return sid;
      }

      /* Permission / Auditing Entry dialog (Add, Edit, or read-only View
       * for an inherited entry). Basic-permission check boxes behave as
       * Windows draws them: checking a bundle checks the bundles it
       * covers, greyed. */
      async function entryDialog(kind, ace, readOnly) {
        const draft = ace ? { ...ace }
          : { sid: null, type: kind === 'sacl' ? 'success' : 'allow',
              rights: 'RX', oi: isDir, ci: isDir, io: false, inherited: false };
        const body = h()('div.acl');
        const renderEntry = () => {
          body.replaceChildren();
          const principalRow = h()('div.acl-principal',
            draft.sid
              ? principalItem(draft.sid, WS.fs.sidName(draft.sid))
              : F.link('Select a principal', async () => {
                  const sid = await pickPrincipal();
                  if (sid) { draft.sid = sid; renderEntry(); }
                }));
          if (draft.sid && !readOnly)
            principalRow.appendChild(F.link('Change', async () => {
              const sid = await pickPrincipal();
              if (sid) { draft.sid = sid; renderEntry(); }
            }));
          body.appendChild(F.row('Principal:', principalRow, { labelWidth: 90 }));
          const typeSel = F.select(kind === 'sacl'
            ? [{ value: 'success', label: 'Success' }, { value: 'failure', label: 'Failure' }]
            : [{ value: 'allow', label: 'Allow' }, { value: 'deny', label: 'Deny' }],
            draft.type, { width: 220, disabled: readOnly,
              onChange: v => { draft.type = v; } });
          body.appendChild(F.row('Type:', typeSel, { labelWidth: 90 }));
          const appliesSel = F.select(APPLIES.map(([label], i) => ({ value: i, label })),
            Math.max(0, APPLIES.findIndex(([label]) => label === appliesLabel(draft))),
            { width: 260, disabled: readOnly || !isDir,
              onChange: v => { const [, oi, ci, io] = APPLIES[Number(v)];
                draft.oi = oi; draft.ci = ci; draft.io = io; } });
          body.appendChild(F.row('Applies to:', appliesSel, { labelWidth: 90 }));
          body.appendChild(h()('div.acl-label', 'Basic permissions:'));
          const grid = h()('div.acl-basic');
          for (const [key, label] of RIGHTS) {
            const covered = (COVER[draft.rights] || []).includes(key);
            const implied = covered && draft.rights !== key;
            const box = F.checkbox(label, covered,
              { disabled: readOnly || implied });
            box.input.addEventListener('change', () => {
              if (box.checked) draft.rights = key;
              renderEntry();
            });
            grid.appendChild(box);
          }
          grid.appendChild(F.checkbox('Special permissions', false, { disabled: true }));
          body.appendChild(grid);
          if (readOnly)
            body.appendChild(F.note('This entry is inherited from the parent object. To change it, edit the parent or disable inheritance.'));
        };
        renderEntry();
        const result = await WS.ui.dialog({
          title: `${kind === 'sacl' ? 'Auditing' : 'Permission'} Entry for ${name}`,
          content: body, width: 440, className: 'w32-dlg',
          buttons: readOnly
            ? [{ label: 'Close', primary: true, cancel: true }]
            : [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }]
        });
        if (readOnly || result !== 'OK') return null;
        if (!draft.sid) {
          await WS.ui.msgbox({ title: 'Windows Security', icon: 'error',
            message: 'Select a principal first.' });
          return entryDialog(kind, draft, readOnly);
        }
        return draft;
      }

      function entriesPage(kind) {
        const list = kind === 'sacl' ? state.sacl : state.dacl;
        const page = h()('div.acl-page');
        page.appendChild(h()('div.acl-label',
          kind === 'sacl' ? 'Auditing entries:' : 'Permission entries:'));
        const table = h()('table',
          h()('tr',
            h()('th', 'Type'), h()('th', 'Principal'), h()('th', 'Access'),
            h()('th', 'Inherited from'), h()('th', 'Applies to')));
        list.forEach((ace, i) => {
          const row = h()('tr' + (i === state.sel[kind] ? '.sel' : ''),
            h()('td', ace.type === 'deny' ? 'Deny' : ace.type === 'allow' ? 'Allow'
              : ace.type === 'failure' ? 'Failure' : 'Success'),
            h()('td', h()('span.ic', { html: principalIcon(ace.sid) }), WS.fs.sidName(ace.sid)),
            h()('td', rightsLabel(ace.rights)),
            h()('td', ace.inherited ? parentPath : 'None'),
            h()('td', appliesLabel(ace)));
          row.addEventListener('click', () => { state.sel[kind] = i; render(); });
          row.addEventListener('dblclick', () => editEntry(kind));
          table.appendChild(row);
        });
        page.appendChild(h()('div.acl-entries.tall', table));
        const selected = list[state.sel[kind]];
        const addBtn = F.button('Add', async () => {
          const ace = await entryDialog(kind, null, false);
          if (!ace) return;
          list.push(ace);
          state.sel[kind] = list.length - 1;
          markDirty();
        });
        const removeBtn = F.button('Remove', () => {
          if (!selected || selected.inherited) return;
          list.splice(state.sel[kind], 1);
          state.sel[kind] = Math.max(0, Math.min(state.sel[kind], list.length - 1));
          markDirty();
        }, { disabled: !selected || selected.inherited });
        const editBtn = F.button(selected && selected.inherited ? 'View' : 'Edit',
          () => editEntry(kind), { disabled: !selected });
        page.appendChild(h()('div.acl-btnrow', addBtn, removeBtn, editBtn));
        if (isDir) {
          const replace = F.checkbox(kind === 'sacl'
            ? 'Replace all child object auditing entries with inheritable auditing entries from this object'
            : 'Replace all child object permission entries with inheritable permission entries from this object',
            kind === 'sacl' ? state.replaceChildAudit : state.replaceChildPerms);
          replace.input.addEventListener('change', () => {
            if (kind === 'sacl') state.replaceChildAudit = replace.checked;
            else state.replaceChildPerms = replace.checked;
            dirty = true; syncApply();
          });
          page.appendChild(replace);
        }
        const prot = kind === 'sacl' ? state.saclProtected : state.protected;
        page.appendChild(h()('div.acl-btnrow',
          F.button(prot ? 'Enable inheritance' : 'Disable inheritance',
            () => toggleInheritance(kind))));
        return page;
      }

      async function editEntry(kind) {
        const list = kind === 'sacl' ? state.sacl : state.dacl;
        const ace = list[state.sel[kind]];
        if (!ace) return;
        const next = await entryDialog(kind, ace, !!ace.inherited);
        if (!next) return;
        list[state.sel[kind]] = next;
        markDirty();
      }

      async function toggleInheritance(kind) {
        const listKey = kind === 'sacl' ? 'sacl' : 'dacl';
        const protKey = kind === 'sacl' ? 'saclProtected' : 'protected';
        const snapshot = kind === 'sacl' ? state.inheritedSacl : state.inheritedDacl;
        if (state[protKey]) {
          state[protKey] = false;
          state[listKey] = [...state[listKey].filter(a => !a.inherited), ...clone(snapshot)];
          markDirty();
          return;
        }
        const answer = await WS.ui.msgbox({
          title: 'Block Inheritance', icon: 'warning',
          message: 'What action do you want to take?',
          detail: 'Convert inherited permissions into explicit permissions on this object, or remove all inherited permissions from this object.',
          buttons: ['Convert', 'Remove', 'Cancel']
        });
        if (answer === 'Convert')
          state[listKey] = state[listKey].map(a => ({ ...a, inherited: false }));
        else if (answer === 'Remove')
          state[listKey] = state[listKey].filter(a => !a.inherited);
        else return;
        state[protKey] = true;
        state.sel[kind] = 0;
        markDirty();
      }

      function ownerPage() {
        const page = h()('div.acl-page');
        page.appendChild(F.row('Current owner:',
          principalItem(state.owner, WS.fs.sidName(state.owner)), { labelWidth: 110 }));
        page.appendChild(h()('div.acl-btnrow',
          F.button('Change...', async () => {
            const sid = await pickPrincipal();
            if (sid && sid !== state.owner) { state.owner = sid; markDirty(); }
          })));
        if (isDir) {
          const replace = F.checkbox('Replace owner on subcontainers and objects',
            state.replaceOwner);
          replace.input.addEventListener('change', () => {
            state.replaceOwner = replace.checked;
            dirty = true; syncApply();
          });
          page.appendChild(replace);
        }
        page.appendChild(F.note('The owner of an object can always change its permissions, regardless of the permission entries.'));
        return page;
      }

      function effectivePage() {
        const page = h()('div.acl-page');
        const users = WS.sam ? WS.sam.users() : [];
        const groups = WS.sam ? WS.sam.groups() : [];
        const options = [
          ...users.map(u => ({ value: u.sid, label: `${WS.sys.name}\\${u.name}` })),
          ...groups.map(g => ({ value: g.sid, label: `${g.builtin ? 'BUILTIN' : WS.sys.name}\\${g.name}` }))
        ];
        if (!state.effSid) state.effSid = options[0]?.value;
        const select = F.select(options, state.effSid, { width: 280,
          onChange: v => { state.effSid = v; } });
        page.appendChild(h()('div.acl-label', 'Select a user or group:'));
        page.appendChild(h()('div.acl-btnrow', select,
          F.button('View effective access', () => {
            const sid = state.effSid;
            const user = users.find(u => u.sid === sid);
            const sids = [sid, 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1'];
            if (user) for (const g of groups)
              if ((g.memberSids || []).includes(sid)) sids.push(g.sid);
            const eff = WS.fs.effectiveAccess(ctx.path, null, sids, sid);
            const isOwner = state.owner && sid
              && state.owner.toLowerCase() === sid.toLowerCase();
            state.effRows = [
              ['Full control', eff.read && eff.write && eff.delete && eff.writeDac],
              ['Modify', eff.read && eff.write && eff.delete],
              ['Read & execute', eff.read && eff.execute],
              ['List folder contents', isDir && eff.read && eff.execute],
              ['Read', eff.read],
              ['Write', eff.write],
              ['Traverse folder / execute file', eff.execute],
              ['List folder / read data', eff.read],
              ['Create files / write data', eff.write],
              ['Delete', eff.delete],
              ['Read permissions', eff.readControl],
              ['Change permissions', eff.writeDac],
              ['Take ownership', eff.writeDac || isOwner]
            ];
            render();
          })));
        const resultBox = h()('div.acl-entries.tall');
        if (state.effRows) {
          const list = h()('div.acl-eff');
          for (const [label, ok] of state.effRows)
            list.appendChild(h()('div.acl-eff-row',
              h()('span.mark' + (ok ? '.ok' : '.no'), ok ? '✓' : '✗'),
              h()('span', label)));
          resultBox.appendChild(list);
        }
        page.appendChild(resultBox);
        page.appendChild(F.note('Calculated from the DACL, group membership and owner. Token privileges, integrity level and share permissions can still change the actual result.'));
        return page;
      }

      const body = h()('div.acl');
      const frame = WS.ui.modal({
        title: `Advanced Security Settings for ${name}`,
        width: 680, className: 'w32-dlg'
      });
      const okBtn = F.button('OK', async () => { if (await commit()) frame.close('OK'); });
      const cancelBtn = F.button('Cancel', () => frame.close('Cancel'));
      const applyBtn = F.button('Apply', async () => { await commit(); });
      for (const b of [okBtn, cancelBtn, applyBtn]) {
        b.classList.remove('btn-sm');
        frame.footer.appendChild(b);
      }
      okBtn.classList.add('primary');
      frame.body.appendChild(body);
      frame.onEscape = () => frame.close('Cancel');
      frame.onEnter = () => okBtn.click();
      const syncApply = () => { applyBtn.disabled = !dirty; };

      async function commit() {
        if (!dirty) return true;
        if (state.replaceChildPerms || state.replaceChildAudit) {
          const answer = await WS.ui.msgbox({
            title: 'Windows Security', icon: 'warning',
            message: 'This will replace explicitly defined permissions on all descendants of this object with inheritable permissions from this object. Do you wish to continue?',
            buttons: ['Yes', 'No']
          });
          if (answer !== 'Yes') return false;
        }
        const identity = await elevatedIdentity();
        if (!identity) return false;
        try {
          await WS.fs.withIdentity(identity, () => {
            WS.fs.setSecurity(ctx.path, null, {
              owner: state.owner,
              protected: state.protected, aces: state.dacl,
              saclProtected: state.saclProtected, sacl: state.sacl
            });
            if (state.replaceChildPerms) WS.fs.replaceChildEntries(ctx.path, null, 'dacl');
            if (state.replaceChildAudit) WS.fs.replaceChildEntries(ctx.path, null, 'sacl');
            if (state.replaceOwner) WS.fs.setOwnerRecursive(ctx.path, null, state.owner);
          });
        } catch (err) {
          await WS.ui.msgbox({ title: 'Windows Security', icon: 'error',
            message: err.code === 'AccessDenied' ? 'Access is denied.' : err.message });
          return false;
        }
        dirty = false;
        state.replaceChildPerms = false;
        state.replaceChildAudit = false;
        state.replaceOwner = false;
        const sec = load();
        if (!sec.error) {
          state.dacl = clone(sec.aces);
          state.sacl = clone(sec.sacl);
          state.inheritedDacl = clone((sec.aces || []).filter(a => a.inherited));
          state.inheritedSacl = clone((sec.sacl || []).filter(a => a.inherited));
        }
        render();
        refresh();
        return true;
      }

      function render() {
        body.replaceChildren();
        body.appendChild(F.row('Name:', F.value(ctx.path), { labelWidth: 60 }));
        const tabs = h()('div.acl-tabs');
        for (const [id, label] of [['permissions', 'Permissions'], ['auditing', 'Auditing'],
            ['owner', 'Owner'], ['effective', 'Effective Access']]) {
          const tab = h()('div.acl-tab' + (state.tab === id ? '.sel' : ''), label);
          tab.addEventListener('click', () => { state.tab = id; render(); });
          tabs.appendChild(tab);
        }
        body.appendChild(tabs);
        body.appendChild(state.tab === 'permissions' ? entriesPage('dacl')
          : state.tab === 'auditing' ? entriesPage('sacl')
          : state.tab === 'owner' ? ownerPage() : effectivePage());
        syncApply();
      }
      render();
      await frame.promise;
      refresh();
    }

    refresh();
    return root;
  }

  WS.plugins.registerSlot('fs.item.properties', {
    id: 'fs-security-acl-tab',
    label: 'Security',
    order: 200,
    when: ctx => !!(ctx && ctx.path && ctx.stat),
    render: ctx => fsSecurityTab(ctx)
  });
})();
