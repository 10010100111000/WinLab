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

    async function advanced() {
      const security = load();
      if (security.error) return;
      const body = h()('div.acl');
      const parentPath = ctx.path.replace(/\\[^\\]+$/, '').replace(/^([A-Z]:)$/i, '$1\\');
      const renderBody = () => {
        const sec = load();
        body.replaceChildren();
        if (sec.error) { body.appendChild(F.note('The security descriptor could not be read.')); return; }
        body.appendChild(F.row('Owner:', F.value(WS.fs.sidName(sec.owner)), { labelWidth: 115 }));
        body.appendChild(h()('div.acl-label', 'Permission entries:'));
        const table = h()('table',
          h()('tr',
            h()('th', 'Type'), h()('th', 'Principal'), h()('th', 'Access'),
            h()('th', 'Inherited from'), h()('th', 'Applies to')));
        for (const ace of sec.aces)
          table.appendChild(h()('tr',
            h()('td', ace.type === 'deny' ? 'Deny' : 'Allow'),
            h()('td', h()('span.ic', { html: principalIcon(ace.sid) }), WS.fs.sidName(ace.sid)),
            h()('td', rightsLabel(ace.rights)),
            h()('td', ace.inherited ? parentPath : 'None'),
            h()('td', ace.oi && ace.ci ? 'This folder, subfolders and files'
              : ace.ci ? 'This folder and subfolders'
              : ace.oi ? 'This folder and files' : 'This folder only')));
        body.appendChild(h()('div.acl-entries', table));
        const inheritBtn = F.button(sec.protected ? 'Enable inheritance' : 'Disable inheritance', async () => {
          const identity = await elevatedIdentity();
          if (!identity) return;
          let mode = 'enable';
          if (!sec.protected) {
            const answer = await WS.ui.msgbox({
              title: 'Block Inheritance', icon: 'warning',
              message: 'What action do you want to take?',
              detail: 'Convert inherited permissions into explicit permissions on this object, or remove all inherited permissions from this object.',
              buttons: ['Convert', 'Remove', 'Cancel']
            });
            if (answer === 'Convert') mode = 'disable-convert';
            else if (answer === 'Remove') mode = 'disable-remove';
            else return;
          }
          try {
            await WS.fs.withIdentity(identity, () => WS.fs.setInheritance(ctx.path, null, mode));
          } catch (err) {
            await WS.ui.msgbox({ title: 'Windows Security', icon: 'error',
              message: err.code === 'AccessDenied' ? 'Access is denied.' : err.message });
          }
          renderBody();
          refresh();
        });
        body.appendChild(h()('div.acl-btnrow', inheritBtn));
        body.appendChild(F.sep());
        body.appendChild(h()('div.acl-label', 'Effective Access'));
        const users = WS.sam ? WS.sam.users() : [];
        const groups = WS.sam ? WS.sam.groups() : [];
        const options = [
          ...users.map(u => ({ value: u.sid, label: `${WS.sys.name}\\${u.name}` })),
          ...groups.map(g => ({ value: g.sid, label: `${g.builtin ? 'BUILTIN' : WS.sys.name}\\${g.name}` }))
        ];
        const select = F.select(options, options[0]?.value, { width: 260 });
        const resultBox = h()('div.acl-eff');
        const viewBtn = F.button('View effective access', () => {
          const sid = select.value;
          const user = users.find(u => u.sid === sid);
          const sids = [sid, 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1'];
          if (user) {
            for (const g of groups) if ((g.memberSids || []).includes(sid)) sids.push(g.sid);
          }
          const eff = WS.fs.effectiveAccess(ctx.path, null, sids, sid);
          const rows = [
            ['Full control', eff.read && eff.write && eff.delete && eff.writeDac],
            ['Modify', eff.read && eff.write && eff.delete],
            ['Read & execute', eff.read && eff.execute],
            ['Read', eff.read],
            ['Write', eff.write],
            ['Read permissions', eff.readControl],
            ['Change permissions', eff.writeDac]
          ];
          resultBox.replaceChildren(...rows.map(([label, ok]) =>
            h()('div.acl-eff-row',
              h()('span.mark' + (ok ? '.ok' : '.no'), ok ? '✓' : '✗'),
              h()('span', label))));
          resultBox.appendChild(F.note(
            'Calculated from the DACL, group membership and owner. Token privileges, integrity level and share permissions can still change the actual result.'));
        });
        body.appendChild(h()('div.acl-btnrow', select, viewBtn));
        body.appendChild(resultBox);
      };
      renderBody();
      await WS.ui.dialog({
        title: `Advanced Security Settings for ${ctx.path.split('\\').pop()}`,
        content: body, width: 640, className: 'w32-dlg',
        buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }]
      });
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
