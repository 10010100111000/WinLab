/* Shared Security (ACL) Property-Sheet Tab Plugin.
 * Registers ONE UI component into multiple Windows desktop extension point slots:
 *   - 'aduc.object.properties' (Active Directory Users and Computers)
 *   - 'fs.item.properties'     (File Explorer file/folder Properties)
 * Uses real object/session facts and avoids duplicating Security UI across apps.
 */
(function () {
  'use strict';
  const WS = window.WS;
  if (!WS || !WS.plugins || typeof WS.plugins.registerSlot !== 'function') return;

  function renderSecurityView(config) {
    const h = WS.util.h;
    const F = WS.ui && WS.ui.f;
    if (!h || !F) return document.createElement('div');
    const lw = { labelWidth: 115 };
    const rows = [];
    if (config.objectName) rows.push(F.row('Object name:', F.value(config.objectName), lw));
    if (config.objectSid) rows.push(F.row('Object SID:', F.value(config.objectSid), lw));
    if (config.owner) rows.push(F.row('Owner:', F.value(config.owner), lw));
    if (config.dn) rows.push(F.row('Distinguished name:', F.value(config.dn), lw));
    if (Array.isArray(config.entries) && config.entries.length > 0) {
      rows.push(F.sep());
      rows.push(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' }, 'Group or user permissions:'));
      const list = h('div', {
        style: 'border:1px solid #c6c6c6;background:#fff;max-height:160px;overflow:auto;padding:4px 6px;font-size:12px'
      });
      for (const entry of config.entries) {
        list.appendChild(h('div', { style: 'display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px solid #efefef' },
          h('span', { style: 'font-weight:500' }, entry.principal),
          h('span', { style: 'color:#444' }, entry.rights)
        ));
      }
      rows.push(list);
    }
    if (config.note) {
      rows.push(F.sep());
      rows.push(h('div', { style: 'font-size:11.5px;color:#555;line-height:1.45' }, config.note));
    }
    return h('div.aduc-form', ...rows);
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
    const h = WS.util.h;
    const F = WS.ui.f;
    const root = h('div.aduc-form');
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
      root.appendChild(F.row('Owner:', F.value(WS.fs.sidName(security.owner)), { labelWidth: 115 }));
      root.appendChild(F.sep());
      root.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' }, 'Group or user names:'));
      const list = h('div', { style: 'border:1px solid #c6c6c6;background:#fff;max-height:120px;overflow:auto;padding:4px 6px;font-size:12px' });
      for (const sid of principals) {
        const row = h('div', {
          style: 'padding:2px 4px;cursor:pointer;' + (sid === selectedSid ? 'background:#cce8ff' : ''),
          onClick: () => { selectedSid = sid; refresh(); }
        }, WS.fs.sidName(sid));
        list.appendChild(row);
      }
      root.appendChild(list);
      const editBtn = F.button('Edit...', () => editPermissions());
      root.appendChild(h('div', { style: 'display:flex;justify-content:flex-end;margin:6px 0' }, editBtn));
      if (selectedSid) {
        root.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' },
          `Permissions for ${WS.fs.sidName(selectedSid)}`));
        const table = h('div', { style: 'font-size:12px' });
        const head = h('div', { style: 'display:flex;gap:8px;font-weight:600' },
          h('span', { style: 'flex:1' }, 'Permission'), h('span', { style: 'width:52px' }, 'Allow'),
          h('span', { style: 'width:52px' }, 'Deny'));
        table.appendChild(head);
        const aces = security.aces.filter(ace => ace.sid.toLowerCase() === selectedSid.toLowerCase());
        for (const [key, label] of RIGHTS) {
          const allow = aces.some(ace => ace.type === 'allow' && (COVER[ace.rights] || []).includes(key));
          const deny = aces.some(ace => ace.type === 'deny' && (COVER[ace.rights] || []).includes(key));
          table.appendChild(h('div', { style: 'display:flex;gap:8px;align-items:center' },
            h('span', { style: 'flex:1' }, label),
            h('span', { style: 'width:52px' }, F.checkbox('', allow, { disabled: true })),
            h('span', { style: 'width:52px' }, F.checkbox('', deny, { disabled: true }))));
        }
        root.appendChild(table);
      }
      if (security.protected) root.appendChild(F.note('Inheritance is disabled for this object.'));
      root.appendChild(F.sep());
      root.appendChild(h('div', { style: 'display:flex;justify-content:flex-end' },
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
      const body = h('div.w32');
      const renderBody = () => {
        body.replaceChildren();
        body.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' }, 'Group or user names:'));
        const list = h('div', { style: 'border:1px solid #c6c6c6;background:#fff;max-height:120px;overflow:auto;padding:4px 6px;font-size:12px' });
        for (const e of work.values()) {
          list.appendChild(h('div', {
            style: 'padding:2px 4px;cursor:pointer;' + (e.sid === current ? 'background:#cce8ff' : '')
              + (e.inheritedOnly ? ';color:#777' : ''),
            onClick: () => { current = e.sid; renderBody(); }
          }, WS.fs.sidName(e.sid) + (e.inheritedOnly ? ' (inherited)' : '')));
        }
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
        body.appendChild(h('div', { style: 'display:flex;gap:6px;margin:6px 0' }, addBtn, removeBtn));
        const e = work.get(String(current).toLowerCase());
        if (e) {
          body.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' },
            `Permissions for ${WS.fs.sidName(e.sid)}`));
          for (const [key, label] of RIGHTS) {
            const allowBox = F.checkbox('', e.allow && (COVER[e.allow] || []).includes(key),
              { disabled: e.inheritedOnly });
            const denyBox = F.checkbox('', e.deny && (COVER[e.deny] || []).includes(key),
              { disabled: e.inheritedOnly });
            allowBox.input.addEventListener('change', () => {
              e.allow = allowBox.checked ? key : null;
              renderBody();
            });
            denyBox.input.addEventListener('change', () => {
              e.deny = denyBox.checked ? key : null;
              renderBody();
            });
            body.appendChild(h('div', { style: 'display:flex;gap:8px;align-items:center;font-size:12px' },
              h('span', { style: 'flex:1' }, label),
              h('span', { style: 'width:52px' }, allowBox),
              h('span', { style: 'width:52px' }, denyBox)));
          }
          if (e.inheritedOnly)
            body.appendChild(F.note('This permission is inherited from the parent object. To change it, edit the parent or disable inheritance in Advanced.'));
        }
      };
      renderBody();
      const result = await WS.ui.dialog({
        title: `Permissions for ${ctx.path.split('\\').pop()}`, content: body, width: 460,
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
      const body = h('div.w32');
      const renderBody = () => {
        const sec = load();
        body.replaceChildren();
        if (sec.error) { body.appendChild(F.note('The security descriptor could not be read.')); return; }
        body.appendChild(F.row('Owner:', F.value(WS.fs.sidName(sec.owner)), { labelWidth: 115 }));
        body.appendChild(F.sep());
        body.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' }, 'Permission entries:'));
        const table = h('div', { style: 'border:1px solid #c6c6c6;background:#fff;max-height:160px;overflow:auto;padding:4px 6px;font-size:12px' });
        for (const ace of sec.aces) {
          table.appendChild(h('div', { style: 'display:flex;gap:8px;padding:2px 0;border-bottom:1px solid #efefef' },
            h('span', { style: 'width:44px' }, ace.type === 'deny' ? 'Deny' : 'Allow'),
            h('span', { style: 'flex:1' }, WS.fs.sidName(ace.sid)),
            h('span', {}, rightsLabel(ace.rights)),
            h('span', { style: 'color:#555' }, ace.inherited ? 'Inherited' : 'Explicit'),
            h('span', { style: 'color:#555' },
              ace.oi && ace.ci ? 'This folder, subfolders and files'
                : ace.ci ? 'This folder and subfolders'
                : ace.oi ? 'This folder and files' : 'This folder only')));
        }
        body.appendChild(table);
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
        body.appendChild(h('div', { style: 'display:flex;justify-content:flex-start;margin:6px 0' }, inheritBtn));
        body.appendChild(F.sep());
        body.appendChild(h('div', { style: 'font-weight:600;margin-bottom:6px;font-size:12px' }, 'Effective Access'));
        const users = WS.sam ? WS.sam.users() : [];
        const groups = WS.sam ? WS.sam.groups() : [];
        const options = [
          ...users.map(u => ({ value: u.sid, label: `${WS.sys.name}\\${u.name}` })),
          ...groups.map(g => ({ value: g.sid, label: `${g.builtin ? 'BUILTIN' : WS.sys.name}\\${g.name}` }))
        ];
        const select = F.select(options, options[0]?.value, { width: 260 });
        const resultBox = h('div', { style: 'font-size:12px;margin-top:6px' });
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
            h('div', { style: 'display:flex;gap:8px' },
              h('span', { style: 'width:18px;color:' + (ok ? '#107c10' : '#c42b1c') }, ok ? '✓' : '✗'),
              h('span', {}, label))));
          resultBox.appendChild(F.note(
            'Calculated from the DACL, group membership and owner. Token privileges, integrity level and share permissions can still change the actual result.'));
        });
        body.appendChild(h('div', { style: 'display:flex;gap:6px;align-items:center' }, select, viewBtn));
        body.appendChild(resultBox);
      };
      renderBody();
      await WS.ui.dialog({
        title: `Advanced Security Settings for ${ctx.path.split('\\').pop()}`,
        content: body, width: 560,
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
