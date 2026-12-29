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
    const F = WS.ui && WS.ui.form;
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

  // Slot 2: File Explorer Item Properties -> Security tab
  WS.plugins.registerSlot('fs.item.properties', {
    id: 'fs-security-acl-tab',
    label: 'Security',
    capability: 'ntfs-acl',
    order: 200,
    when: ctx => !!(ctx && ctx.path && ctx.stat),
    render: ctx => {
      const identity = WS.session || {};
      const principal = identity.principalName
        ? `${identity.domainNetbiosName || WS.sys?.name || 'LOCAL'}\\${identity.principalName}`
        : `${WS.sys?.name || 'LOCAL'}\\Administrator`;
      const entries = [
        { principal: 'NT AUTHORITY\\SYSTEM', rights: 'Allow: Full control' },
        { principal: 'BUILTIN\\Administrators', rights: 'Allow: Full control' },
        { principal, rights: ctx.stat.readOnly ? 'Allow: Read & execute' : 'Allow: Modify' }
      ];
      return renderSecurityView({
        objectName: ctx.path,
        owner: 'BUILTIN\\Administrators',
        entries,
        note: 'Read-only view from the shared Security ACL slot plugin.'
      });
    }
  });
})();
