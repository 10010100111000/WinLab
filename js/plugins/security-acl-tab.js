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
    // Principal names are data: 'Users' the group must not render as '用户'.
    const name = h()('span');
    name.setAttribute('data-i18n-exclude', '');
    name.textContent = label;
    const el = h()('div.acl-item' + (o.selected ? '.sel' : '') + (o.dim ? '.dim' : ''),
      o.onClick ? { onClick: o.onClick } : null,
      h()('span.ic', { html: principalIcon(sid) }), name);
    return el;
  }
  function dataSpan(text) {
    const el = h()('span');
    el.setAttribute('data-i18n-exclude', '');
    el.textContent = text;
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
  // A fine-grained ACE (icacls advanced codes, stored as 'WD,AD') shows
  // as Special in the Access column, as Windows draws it.
  const rightsLabel = r => (RIGHTS.find(([k]) => k === r) || [r, String(r).includes(',') ? 'Special' : r])[1];
  const COVER = { F: ['F', 'M', 'RX', 'R', 'W'], M: ['M', 'RX', 'R', 'W'], RX: ['RX', 'R'], R: ['R'], W: ['W'] };
  const SPECIAL_BASIC = { RD: 'R', REA: 'R', RA: 'R', X: 'RX', WD: 'W', AD: 'W',
    WEA: 'W', WA: 'W', DE: 'M', DC: 'M', WDAC: 'F', WO: 'F' };
  /** Basic bundles a stored rights value covers (bundle or code list). */
  const coverOf = rights => !rights ? []
    : COVER[rights] || [...new Set(String(rights).split(',')
        .map(code => SPECIAL_BASIC[code]).filter(Boolean)
        .flatMap(key => COVER[key] || []))];

  function fsSecurityTab(ctx) {
    const F = WS.ui.f;
    const root = h()('div.acl');
    let selectedSid = null;

    const load = () => {
      try { return WS.fs.getSecurity(ctx.path); } catch (e) { return { error: e }; }
    };
    /* The Auditing tab needs the SACL, which requires
     * ACCESS_SYSTEM_SECURITY (SeSecurityPrivilege): a filtered admin
     * token cannot read it, so Advanced Security Settings elevates
     * first, as aclui does. saclUnknown marks a descriptor whose SACL
     * could not be read; committing must then preserve it, never wipe
     * it with an empty list. */
    let auditIdentity = null;
    const loadWithAudit = async () => {
      try { return WS.fs.getSecurity(ctx.path, null, { audit: true }); }
      catch (e) { /* fall through to elevation */ }
      if (!auditIdentity) auditIdentity = await WS.sec.requestElevation('File Explorer');
      if (auditIdentity) {
        try {
          return await WS.fs.withIdentity(auditIdentity,
            () => WS.fs.getSecurity(ctx.path, null, { audit: true }));
        } catch (e) { /* still unreadable */ }
      }
      const plain = load();
      if (!plain.error) plain.saclUnknown = true;
      return plain;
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
          aces.some(ace => ace.type === type && coverOf(ace.rights).includes(key)),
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
        if (!work.has(key)) work.set(key, { sid, allow: null, deny: null,
          inheritedAllow: null, inheritedDeny: null, oi: isDir, ci: isDir, inheritedOnly: true });
        return work.get(key);
      };
      for (const ace of security.aces) {
        const e = entryFor(ace.sid);
        if (ace.inherited) {
          // Shown checked and greyed in the grid, exactly as the
          // Security tab shows them; not editable from here.
          e[ace.type === 'deny' ? 'inheritedDeny' : 'inheritedAllow'] = ace.rights;
          continue;
        }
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
            const explicit = coverOf(e[type]).includes(key);
            const inherited = coverOf(type === 'deny' ? e.inheritedDeny : e.inheritedAllow).includes(key);
            const box = F.checkbox('', explicit || inherited,
              { disabled: e.inheritedOnly || (inherited && !explicit) });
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

    /* Advanced Security Settings, as Win10/11 (aclui) draws it: Name and
     * Owner (with Change link) above the tab strip — there is no Owner
     * tab — then Permissions / Auditing / Effective Access over a white
     * page. Edits are staged in a working copy; OK/Apply commits through
     * WS.fs.setSecurity under an elevated identity, Cancel discards. */
    async function advanced() {
      // Permissions/Effective Access need only READ_CONTROL; the SACL
      // is loaded (with elevation) when the Auditing tab is opened.
      const initial = load();
      if (initial.error) return;
      initial.saclUnknown = initial.sacl === undefined;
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
        saclUnknown: !!initial.saclUnknown,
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
              // A new auditing entry starts with no access bits checked,
              // as in Windows; permission entries default to RX.
              rights: kind === 'sacl' ? '' : 'RX',
              oi: isDir, ci: isDir, io: false, np: false, inherited: false };
        let showAdvanced = false;
        // The 14 special permissions, mapped onto the bundle model:
        // each row is granted exactly when the bundle covers its bit.
        const ADVANCED = [
          ['Full control', 'F'], ['Traverse folder / execute file', 'execute'],
          ['List folder / read data', 'read'], ['Read attributes', 'read'],
          ['Read extended attributes', 'read'], ['Create files / write data', 'write'],
          ['Create folders / append data', 'write'], ['Write attributes', 'write'],
          ['Write extended attributes', 'write'], ['Delete subfolders and files', 'delete'],
          ['Delete', 'delete'], ['Read permissions', 'readControl'],
          ['Change permissions', 'writeDac'], ['Take ownership', 'writeDac']];
        const BUNDLE_BITS = { F: ['read', 'write', 'execute', 'delete', 'readControl', 'writeDac'],
          M: ['read', 'write', 'execute', 'delete', 'readControl'],
          RX: ['read', 'execute', 'readControl'], R: ['read', 'readControl'],
          W: ['write', 'readControl'] };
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
            ? [{ value: 'both', label: 'All' }, { value: 'success', label: 'Success' },
               { value: 'failure', label: 'Failure' }]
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
          body.appendChild(h()('div.acl-label',
            showAdvanced ? 'Advanced permissions:' : 'Basic permissions:'));
          const grid = h()('div.acl-basic');
          if (!showAdvanced) {
            for (const [key, label] of RIGHTS) {
              const covered = coverOf(draft.rights).includes(key);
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
          } else if (kind === 'sacl' && !readOnly) {
            // Auditing entries audit individual access bits: each
            // advanced row toggles its special-permission code in the
            // ACE rights list (RD/WD/AD/...), exactly the mask the
            // audit engine matches.
            const CODES = [['Full control', 'F'], ['Traverse folder / execute file', 'X'],
              ['List folder / read data', 'RD'], ['Read attributes', 'RA'],
              ['Read extended attributes', 'REA'], ['Create files / write data', 'WD'],
              ['Create folders / append data', 'AD'], ['Write attributes', 'WA'],
              ['Write extended attributes', 'WEA'], ['Delete subfolders and files', 'DC'],
              ['Delete', 'DE'], ['Read permissions', 'RC'],
              ['Change permissions', 'WDAC'], ['Take ownership', 'WO']];
            const current = () => draft.rights === 'F'
              ? CODES.slice(1).map(([, c]) => c)
              : String(draft.rights).includes(',') || /^[A-Z]+$/.test(draft.rights)
                && !BUNDLE_BITS[draft.rights]
                ? String(draft.rights).split(',')
                : (BUNDLE_BITS[draft.rights] || []).flatMap(bit =>
                    CODES.filter(([, c]) => ({ RD: 'read', RA: 'read', REA: 'read', X: 'execute',
                      WD: 'write', AD: 'write', WA: 'write', WEA: 'write', DC: 'delete',
                      DE: 'delete', RC: 'readControl', WDAC: 'writeDac', WO: 'writeDac' })[c] === bit)
                      .map(([, c]) => c));
            for (const [label, code] of CODES) {
              const on = code === 'F' ? draft.rights === 'F' : current().includes(code);
              const box = F.checkbox(label, on, {});
              box.input.addEventListener('change', () => {
                if (code === 'F') { draft.rights = box.checked ? 'F' : 'RD'; }
                else {
                  const set = new Set(current());
                  if (box.checked) set.add(code); else set.delete(code);
                  draft.rights = [...set].join(',') || 'RD';
                }
                renderEntry();
              });
              grid.appendChild(box);
            }
          } else {
            // Read-only projection of the bundle: the model stores basic
            // bundles, so individual special bits are not separately
            // editable here (changing them needs a mask-level ACE model).
            for (const [label, bit] of ADVANCED) {
              const on = bit === 'F' ? draft.rights === 'F'
                : String(draft.rights).includes(',')
                  ? draft.rights.split(',').some(code =>
                      ({ RD: 'read', REA: 'read', RA: 'read', X: 'execute', WD: 'write',
                         AD: 'write', WEA: 'write', WA: 'write', DE: 'delete', DC: 'delete',
                         RC: 'readControl', WDAC: 'writeDac', WO: 'writeDac' })[code] === bit)
                  : (BUNDLE_BITS[draft.rights] || []).includes(bit);
              grid.appendChild(F.checkbox(label, on, { disabled: true }));
            }
          }
          body.appendChild(grid);
          body.appendChild(h()('div.acl-btnrow',
            F.link(showAdvanced ? 'Show basic permissions' : 'Show advanced permissions',
              () => { showAdvanced = !showAdvanced; renderEntry(); })));
          if (isDir) {
            const only = F.checkbox(
              'Only apply these permissions to objects and/or containers within this container',
              !!draft.np, { disabled: readOnly });
            only.input.addEventListener('change', () => { draft.np = only.checked; });
            body.appendChild(only);
          }
          if (!readOnly)
            body.appendChild(h()('div.acl-btnrow.right',
              F.link('Clear all', () => { draft.rights = 'R'; renderEntry(); })));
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
        page.appendChild(h()('div.acl-note', kind === 'sacl'
          ? 'For additional information, double-click an auditing entry. To modify an auditing entry, select the entry and click Edit (if available).'
          : 'For additional information, double-click a permission entry. To modify a permission entry, select the entry and click Edit (if available).'));
        page.appendChild(h()('div.acl-label',
          kind === 'sacl' ? 'Auditing entries:' : 'Permission entries:'));
        const table = h()('table',
          h()('tr',
            h()('th', 'Type'), h()('th', 'Principal'), h()('th', 'Access'),
            h()('th', 'Inherited from'), h()('th', 'Applies to')));
        list.forEach((ace, i) => {
          const row = h()('tr' + (i === state.sel[kind] ? '.sel' : ''),
            h()('td', ace.type === 'deny' ? 'Deny' : ace.type === 'allow' ? 'Allow'
              : ace.type === 'both' ? 'All' : ace.type === 'failure' ? 'Failure' : 'Success'),
            h()('td', h()('span.ic', { html: principalIcon(ace.sid) }), dataSpan(WS.fs.sidName(ace.sid))),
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
        const prot = kind === 'sacl' ? state.saclProtected : state.protected;
        page.appendChild(h()('div.acl-btnrow',
          F.button(prot ? 'Enable inheritance' : 'Disable inheritance',
            () => toggleInheritance(kind))));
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

      function effectivePage() {
        const page = h()('div.acl-page');
        page.appendChild(h()('div.acl-note',
          'Effective access is calculated from the permission entries, group membership and ownership of this object.'));
        const principalRow = h()('div.acl-principal',
          state.effSid
            ? principalItem(state.effSid, WS.fs.sidName(state.effSid))
            : h()('span', 'No user or group selected.'));
        principalRow.appendChild(F.link('Select a user', async () => {
          const sid = await pickPrincipal();
          if (sid) { state.effSid = sid; state.effRows = null; render(); }
        }));
        page.appendChild(principalRow);
        page.appendChild(h()('div.acl-btnrow',
          F.button('View effective access', () => {
            const sid = state.effSid;
            if (!sid) return;
            const users = WS.sam ? WS.sam.users() : [];
            const groups = WS.sam ? WS.sam.groups() : [];
            const sids = [sid, 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1'];
            if (users.some(u => u.sid === sid)) for (const g of groups)
              if ((g.memberSids || []).includes(sid)) sids.push(g.sid);
            const eff = WS.fs.effectiveAccess(ctx.path, null, sids, sid);
            const isOwner = state.owner && state.owner.toLowerCase() === sid.toLowerCase();
            // The 14 special permissions Windows lists, in dialog order.
            state.effRows = [
              ['Full control', eff.read && eff.write && eff.delete && eff.writeDac],
              ['Traverse folder / execute file', eff.execute],
              ['List folder / read data', eff.read],
              ['Read attributes', eff.read],
              ['Read extended attributes', eff.read],
              ['Create files / write data', eff.write],
              ['Create folders / append data', eff.write],
              ['Write attributes', eff.write],
              ['Write extended attributes', eff.write],
              ['Delete subfolders and files', eff.delete],
              ['Delete', eff.delete],
              ['Read permissions', eff.readControl],
              ['Change permissions', eff.writeDac],
              ['Take ownership', eff.writeDac || isOwner]
            ];
            render();
          }, { disabled: !state.effSid })));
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
        return page;
      }

      const body = h()('div.acl');
      let applyBtn = null;
      const syncApply = () => { if (applyBtn) applyBtn.disabled = !dirty; };
      const render = () => {
        body.replaceChildren();
        body.appendChild(F.row('Name:', F.value(ctx.path), { labelWidth: 60 }));
        body.appendChild(F.row('Owner:', h()('span',
          principalItem(state.owner, WS.fs.sidName(state.owner)),
          F.link('Change', async () => {
            const sid = await pickPrincipal();
            if (sid) { state.owner = sid; markDirty(); }
          })), { labelWidth: 60 }));
        if (isDir) {
          const replace = F.checkbox('Replace owner on subcontainers and objects', state.replaceOwner);
          replace.classList.add('acl-owner-replace');
          replace.input.addEventListener('change', () => {
            state.replaceOwner = replace.checked;
            dirty = true; syncApply();
          });
          body.appendChild(replace);
        }
        const tabs = h()('div.acl-tabs');
        for (const [id, label] of [['permissions', 'Permissions'],
          ['auditing', 'Auditing'], ['effective', 'Effective Access']]) {
          const tab = h()('div.acl-tab' + (state.tab === id ? '.sel' : ''), label);
          tab.addEventListener('click', async () => {
            state.tab = id;
            if (id === 'auditing' && state.saclUnknown) {
              const fresh = await loadWithAudit();
              if (!fresh.error && !fresh.saclUnknown) {
                state.sacl = clone(fresh.sacl);
                state.inheritedSacl = clone((fresh.sacl || []).filter(a => a.inherited));
                state.saclProtected = !!fresh.saclProtected;
                state.saclUnknown = false;
              }
            }
            render();
          });
          tabs.appendChild(tab);
        }
        body.appendChild(tabs);
        body.appendChild(state.tab === 'permissions' ? entriesPage('dacl')
          : state.tab === 'auditing' ? entriesPage('sacl') : effectivePage());
        syncApply();
      };
      const commit = async () => {
        if (!dirty) return true;
        const identity = await elevatedIdentity();
        if (!identity) return false;
        try {
          await WS.fs.withIdentity(identity, () => {
            WS.fs.setSecurity(ctx.path, null, {
              owner: state.owner, protected: state.protected, aces: state.dacl,
              saclProtected: state.saclProtected,
              sacl: state.saclUnknown ? null : state.sacl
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
        const fresh = state.saclUnknown ? load() : await loadWithAudit();
        if (!fresh.error) {
          state.dacl = clone(fresh.aces);
          state.inheritedDacl = clone(fresh.aces.filter(a => a.inherited));
          if (!state.saclUnknown) state.sacl = clone(fresh.sacl);
          state.inheritedSacl = clone((fresh.sacl || []).filter(a => a.inherited));
          state.owner = fresh.owner;
          state.protected = !!fresh.protected;
          state.saclProtected = !!fresh.saclProtected;
        }
        return true;
      };
      render();
      for (;;) {
        const result = await WS.ui.dialog({
          title: `Advanced Security Settings for ${name}`, content: body, width: 620,
          className: 'w32-dlg',
          buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true },
            { label: 'Apply', disabled: !dirty }],
          onCreate: frame => { applyBtn = frame.buttons[2]; syncApply(); }
        });
        if (result === 'Apply') {
          if (await commit()) render();
          continue;
        }
        if (result === 'OK') await commit();
        break;
      }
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
