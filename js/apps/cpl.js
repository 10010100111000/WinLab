/* Control Panel applets reached from Server Manager's Local Server page:
 *   sysdm.cpl  "System Properties"  (Computer Name, Hardware, Advanced, Remote) + "Computer Name/Domain Changes"
 *   timedate.cpl "Date and Time"    (time zone)
 * Both are property sheets over WS.sys, so the same settings change from sconfig / PowerShell later. */
(function () {
  'use strict';
  const WS = window.WS;
  const h = WS.h, F = () => WS.ui.f, I = WS.icons;

  const PC = '<svg viewBox="0 0 32 32"><rect x="3" y="5" width="26" height="17" rx="1.5" fill="#5b6b7d"/><rect x="5" y="7" width="22" height="13" fill="#4ea5ef"/><path d="M11 27h10M16 22v5" stroke="#5b6b7d" stroke-width="2.4"/></svg>';

  /* ================================================================ System Properties */
  let open = false;
  async function sysdm(args = {}) {
    if (open) return null;
    open = true;
    let restartNeeded = false;
    const s = WS.sys.view();
    const tabIndex = { name: 0, hardware: 1, advanced: 2, remote: 3 }[args.tab] || 0;
    let descIn, nameTab, rdpNone, rdpAllow, nla;
    const paintName = () => {
      if (!nameTab) return;
      const current = WS.sys.view();
      nameTab.querySelector('.full').textContent = WS.sys.fqdn();
      const memberLabel = nameTab.querySelector('.memberLabel');
      memberLabel.textContent = ''; memberLabel.appendChild(h('span', current.domain ? 'Domain:' : 'Workgroup:'));
      nameTab.querySelector('.member').textContent = current.domain || current.workgroup;
      nameTab.querySelector('.pending').style.display = current.pendingComputerName || current.pendingReboot.includes('rename') ? '' : 'none';
    };
    const stub = name => () => WS.ui.msgbox({ title: 'System Properties', message: `${name} is not available in the lab simulator.` });
    const r = await WS.ui.propertySheet({
      title: 'System Properties', width: 420, initialTab: tabIndex,
      tabs: [
        {
          label: 'Computer Name',
          render: () => {
            descIn = F().text({ value: s.description || '' });
            nameTab = h('div',
              h('div.ps-headline', h('span', { html: PC }), h('div', 'Windows uses the following information to identify your computer on the network.')),
              F().row('Computer description:', descIn, { labelWidth: 130 }),
              h('div', { style: 'padding-left:138px;color:#555;margin-top:-4px' }, 'For example: "IIS Production Server" or "Accounting Server".'),
              F().row('Full computer name:', h('span.full'), { labelWidth: 130 }),
              F().row(h('span.memberLabel'), h('span.member'), { labelWidth: 130 }),
              h('div', { style: 'display:flex;gap:10px;align-items:center;margin-top:18px' },
                h('div', { style: 'flex:1' }, 'To rename this computer or change its domain or workgroup, click Change.'),
                F().button('Change...', async () => { if (await nameDialog()) { restartNeeded = true; paintName(); } })),
              h('div.pending', { style: 'display:none;margin-top:22px;gap:8px;align-items:center' }, h('span', { html: I.eventWarning, style: 'display:inline-block;width:16px;vertical-align:middle;margin-right:6px' }), 'Changes will take effect after you restart this computer.'));
            setTimeout(paintName, 0);
            return nameTab;
          },
          apply: () => { if ((WS.sys.view().description || '') !== descIn.value) WS.sys.update({ description: descIn.value }); return null; }
        },
        {
          label: 'Hardware',
          render: () => h('div',
            F().group('Device Manager', h('p', 'The Device Manager lists all the hardware devices installed on your computer. Use the Device Manager to change the properties of any device.'), h('div', { style: 'text-align:right' }, F().button('Device Manager', () => WS.apps.notImplemented('Device Manager')))),
            F().group('Device Installation Settings', h('p', 'Choose whether Windows downloads manufacturers\' apps and custom icons available for your devices.'), h('div', { style: 'text-align:right' }, F().button('Device Installation Settings', stub('Device Installation Settings')))))
        },
        {
          label: 'Advanced',
          render: () => h('div',
            h('p', { style: 'margin-top:0' }, 'You must be logged on as an Administrator to make most of these changes.'),
            F().group('Performance', h('p', 'Visual effects, processor scheduling, memory usage, and virtual memory'), h('div', { style: 'text-align:right' }, F().button('Settings...', stub('Performance Options')))),
            F().group('User Profiles', h('p', 'Desktop settings related to your sign-in'), h('div', { style: 'text-align:right' }, F().button('Settings...', stub('User Profiles')))),
            F().group('Startup and Recovery', h('p', 'System startup, system failure, and debugging information'), h('div', { style: 'text-align:right' }, F().button('Settings...', stub('Startup and Recovery')))),
            h('div', { style: 'text-align:right' }, F().button('Environment Variables...', () => environmentVariables(args.identity))))
        },
        {
          label: 'Remote',
          render: () => {
            rdpNone = F().radio('rdp', "Don't allow remote connections to this computer", !s.rdpEnabled);
            rdpAllow = F().radio('rdp', 'Allow remote connections to this computer', s.rdpEnabled);
            nla = F().checkbox('Allow connections only from computers running Remote Desktop with Network Level Authentication (recommended)', s.rdpNla !== false, { disabled: !s.rdpEnabled });
            const sync = () => { nla.input.disabled = !rdpAllow.checked; nla.classList.toggle('disabled', !rdpAllow.checked); };
            rdpNone.input.addEventListener('change', sync); rdpAllow.input.addEventListener('change', sync);
            return h('div',
              F().group('Remote Assistance', F().checkbox('Allow Remote Assistance connections to this computer', false), h('div', { style: 'text-align:right' }, F().button('Advanced...', stub('Remote Assistance Settings')))),
              F().group('Remote Desktop', h('div', { style: 'margin-bottom:4px' }, 'Choose an option, and then specify who can connect.'), rdpNone, rdpAllow, h('div', { style: 'padding-left:20px' }, nla),
                h('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-top:8px' }, F().link('Help me choose', stub('Help')), F().button('Select Users...', rdpUsers))));
          },
          apply: () => {
            const want = rdpAllow.checked;
            if (want !== !!s.rdpEnabled || nla.checked !== (s.rdpNla !== false)) WS.sys.setRemoteDesktop(want, nla.checked);
            return null;
          }
        }
      ]
    });
    open = false;
    if (restartNeeded) {
      const c = await WS.ui.msgbox({ title: 'Microsoft Windows', icon: 'warning', message: 'You must restart your computer to apply these changes', detail: 'Before restarting, save any open files and close all programs.', buttons: ['Restart Now', 'Restart Later'] });
      if (c === 'Restart Now') WS.shell.restart();
    }
    return r;
  }

  /** "Computer Name/Domain Changes". Resolves true when something changed (a restart is then required). */
  async function nameDialog() {
    const s = WS.sys.view();
    const isDC = WS.sys.isDC();
    if (isDC) {
      const ok = await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'warning', message: 'Changing the name of a domain controller may cause it to become temporarily unavailable to users and computers.', detail: 'For information about renaming domain controllers, including alternate renaming methods, see Help.', buttons: ['OK', 'Cancel'] });
      if (ok !== 'OK') return false;
    }
    const nameIn = F().text({ value: s.pendingComputerName || s.computerName, maxLength: 63 });
    const full = h('div', { style: 'padding:2px 0' });
    const domIn = F().text({ value: s.domain || '', disabled: isDC });
    const wgIn = F().text({ value: s.workgroup || '', disabled: isDC });
    const rDom = F().radio('memb', 'Domain:', isDC || !!s.domain, { disabled: isDC });
    const rWg = F().radio('memb', 'Workgroup:', !isDC && !s.domain, { disabled: isDC });
    const sync = () => { if (isDC) return; domIn.disabled = !rDom.checked; wgIn.disabled = !rWg.checked; };
    rDom.input.addEventListener('change', sync); rWg.input.addEventListener('change', sync); sync();
    const updateFull = () => { full.textContent = nameIn.value.trim().toUpperCase() + (s.domain ? '.' + s.domain : ''); };
    nameIn.addEventListener('input', updateFull); updateFull();
    const content = h('div.w32',
      h('div', { style: 'margin-bottom:10px' }, 'You can change the name and the membership of this computer. Changes might affect access to network resources.'),
      F().stack('Computer name:', nameIn),
      h('div', 'Full computer name:'), full,
      h('div', { style: 'text-align:right' }, F().button('More...', () => WS.ui.msgbox({ title: 'DNS Suffix and NetBIOS Computer Name', message: `Primary DNS suffix of this computer:\n${s.domain || ''}\n\nNetBIOS computer name:\n${(s.pendingComputerName || s.computerName).slice(0, 15)}` }))),
      F().group('Member of', rDom, h('div', { style: 'padding-left:20px' }, domIn), rWg, h('div', { style: 'padding-left:20px' }, wgIn)));
    for (;;) {
      const r = await WS.ui.dialog({ title: 'Computer Name/Domain Changes', content, width: 380, className: 'w32-dlg', buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] });
      if (r !== 'OK') return false;
      const newName = nameIn.value.trim();
      const nameChanged = newName.toUpperCase() !== (s.pendingComputerName || s.computerName);
      const newWg = isDC ? '' : wgIn.value.trim().toUpperCase();
      const joiningDomain = !isDC && rDom.checked && !s.domain;
      const leavingDomain = !isDC && rWg.checked && !!s.domain;
      const changingDomain = !isDC && rDom.checked && !!s.domain && domIn.value.trim().toLowerCase() !== s.domain.toLowerCase();
      const wgChanged = !isDC && rWg.checked && !s.domain && newWg && newWg !== s.workgroup;
      if ((joiningDomain || leavingDomain) && nameChanged) {
        await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'warning',
          message: 'Change the computer name and domain membership in separate operations.',
          detail: 'Apply the computer name change and restart before joining or leaving a domain.' });
        continue;
      }
      if (changingDomain) {
        await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'warning',
          message: 'This computer is already joined to ' + s.domain + '.',
          detail: 'Leave the current domain and restart the computer before joining another domain.' });
        continue;
      }
      if (joiningDomain) {
        const d = domIn.value.trim();
        if (!d) { await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'error', message: 'The domain name cannot be blank.' }); continue; }
        if (!((WS.directory.available()))) {
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'error',
            message: 'Domain membership is available only when this Windows Machine is connected to the Hosted Directory.' });
          continue;
        }
        const username = F().text(), password = F().text({ password: true });
        // These are simulated Windows credentials, not browser account fields.
        // Disable password-manager autofill so it cannot replace the typed identity.
        username.autocomplete = 'off';
        password.autocomplete = 'new-password';
        const credentials = await WS.ui.dialog({ title: 'Windows Security', width: 390, className: 'w32-dlg',
          content: h('div.w32', h('p', 'Enter an account authorized to join computers to ' + d + '.'),
            F().row('User name:', username), F().row('Password:', password)),
          buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] });
        if (credentials !== 'OK') continue;
        if (!username.value.trim() || !password.value) {
          await WS.ui.msgbox({ title: 'Windows Security', icon: 'error', message: 'Enter a domain user name and password.' });
          continue;
        }
        try {
          await WS.domain.joinDomain({ domainName: d, username: username.value.trim(), password: password.value });
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'info',
            message: 'Welcome to the ' + d + ' domain.',
            detail: 'The computer must restart before the domain membership change takes effect.' });
          return true;
        } catch (cause) {
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'error',
            message: cause && cause.message ? cause.message : 'The computer could not join the selected domain.',
            detail: cause && cause.code ? 'Error: ' + cause.code : '' });
          continue;
        }
      }
      if (leavingDomain) {
        if (!((WS.directory.available()))) {
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'error',
            message: 'Domain leave requires an active Directory connection.' });
          continue;
        }
        const username = F().text(), password = F().text({ password: true });
        // These are simulated Windows credentials, not browser account fields.
        // Disable password-manager autofill so it cannot replace the typed identity.
        username.autocomplete = 'off';
        password.autocomplete = 'new-password';
        const credentials = await WS.ui.dialog({ title: 'Windows Security', width: 390, className: 'w32-dlg',
          content: h('div.w32', h('p', 'Enter Domain credentials authorized to remove this computer from ' + s.domain + '.'),
            F().row('User name:', username), F().row('Password:', password)),
          buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] });
        if (credentials !== 'OK') continue;
        if (!username.value.trim() || !password.value) {
          await WS.ui.msgbox({ title: 'Windows Security', icon: 'error', message: 'Enter a domain user name and password.' });
          continue;
        }
        try {
          await WS.domain.leaveDomain({ username: username.value.trim(), password: password.value, workgroup: newWg || 'WORKGROUP' });
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes',
            message: 'This computer has left the ' + s.domain + ' domain and joined the ' + (newWg || 'WORKGROUP') + ' workgroup.',
            detail: 'The computer must restart before the membership change takes effect.' });
          return true;
        } catch (cause) {
          await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', icon: 'error',
            message: cause && cause.message ? cause.message : 'The computer could not leave the domain.',
            detail: cause && cause.code ? 'Error: ' + cause.code : '' });
          continue;
        }
      }
      if (!nameChanged && !wgChanged) return false;
      if (nameChanged) {
        const res = WS.sys.rename(newName);
        if (!res.ok) { await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', message: res.error, icon: 'error' }); continue; }
      }
      if (wgChanged) {
        const res = WS.sys.setWorkgroup(newWg);
        if (!res.ok) { await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', message: res.error, icon: 'error' }); continue; }
        await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', message: `Welcome to the ${newWg} workgroup.` });
      }
      await WS.ui.msgbox({ title: 'Computer Name/Domain Changes', message: 'You must restart your computer to apply these changes.', detail: 'Before restarting, save any open files and close all programs.' });
      return true;
    }
  }

  /** "Remote Desktop Users": members of the (local or domain Builtin) Remote Desktop Users group. */
  async function rdpUsers() {
    const dc = WS.sys.isDC();
    const D = WS.directory;
    const groupName = 'Remote Desktop Users';
    let rows = [];
    async function domainGroup() {
      const group = await D.findIdentityWithRevision('S-1-5-32-555', 'group');
      if (!group) throw new Error(groupName + ' was not found in the directory.');
      return group;
    }
    async function refreshMembers() {
      if (!dc) {
        await WS.sam.refresh();
        const group = WS.sam.group(groupName);
        rows = (group?.members || []).map(name => ({
          id: name, label: name.includes('\\') ? name : WS.sys.name + '\\' + name
        })).concat((group?.domainMembers || []).map(member => ({ id: member.sid, label: member.name })));
        return;
      }
      const { object } = await domainGroup();
      const { result } = await D.members(object.id);
      rows = result.members.map(({ object: member }) => ({
        id: member.id,
        label: WS.sys.netbiosDomain() + '\\' + (D.attribute(member, 'sAMAccountName')[0] || member.rdnValue)
      }));
    }
    const report = error => WS.ui.msgbox({ title: groupName, icon: 'error', message: error.message });
    try { await refreshMembers(); } catch (error) { return report(error); }
    const lv = WS.ui.listView({ columns: [{ key: 'label', label: 'Name', width: 300 }], rows: () => rows, getId: row => row.id, multi: true, icon: () => I.adUser });
    lv.el.style.height = '150px';
    async function changeMembers(picks, add) {
      try {
        for (const pick of picks || []) {
          if (dc) {
            const { object, directoryRevision } = await domainGroup();
            await D[add ? 'addMember' : 'removeMember'](object.id, pick.id, directoryRevision);
          } else {
            const result = await WS.sam[add ? 'addMember' : 'removeMember'](groupName, add ? pick.name : pick.id);
            if (!result.ok) throw new Error(result.error);
          }
        }
      } catch (error) { await report(error); }
      try { await refreshMembers(); lv.refresh(); } catch (error) { await report(error); }
    }
    const add = async () => changeMembers(await WS.ui.objectPicker({ types: ['user', 'group'] }), true);
    const remove = () => changeMembers(lv.selected(), false);
    // Trailing space: dialog title translates, the group name does not.
    await WS.ui.dialog({ title: 'Remote Desktop Users ', width: 380, className: 'w32-dlg',
      content: h('div.w32', h('div', { style: 'margin-bottom:6px' }, 'The users listed below can connect to this computer, and any members of the Administrators group can connect even if they are not listed.'), lv.el,
        h('div', { style: 'margin:6px 0' }, `${dc ? WS.sys.netbiosDomain() : WS.sys.name}\\Administrator already has access.`),
        h('div', { style: 'display:flex;gap:8px' }, F().button('Add...', add), F().button('Remove', remove))),
      buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] });
  }

  /* ================================================================ Date and Time */
  async function timedate() {
    const tzLabel = h('div', WS.sys.view().timeZone);
    const now = h('div', { style: 'font-size:14px;margin:6px 0' });
    const tick = () => { const d = WS.sys.now(); now.textContent = ''; now.appendChild(h('span', `Date: ${WS.util.fmtLongDate(d)}\nTime: ${WS.util.fmtTime(d, true)}`)); };
    tick();
    const timer = setInterval(tick, 1000);
    await WS.ui.propertySheet({
      title: 'Date and Time', width: 420,
      tabs: [
        { label: 'Date and Time', render: () => h('div',
          h('div', { style: 'white-space:pre-line' }, now),
          h('div', { style: 'text-align:right' }, F().button('Change date and time...', () => WS.ui.msgbox({ title: 'Date and Time', message: 'The system clock follows the host computer in the lab simulator.' }))),
          F().group('Time zone', tzLabel, h('div', { style: 'text-align:right;margin-top:6px' }, F().button('Change time zone...', async () => { if (await timeZoneDialog()) { tzLabel.textContent = WS.sys.view().timeZone; tick(); } })))) },
        { label: 'Additional Clocks', render: () => h('div', F().note('Additional clocks can display the time in other time zones.'), F().checkbox('Show this clock', false, { disabled: true })) },
        { label: 'Internet Time', render: () => h('div', h('p', WS.sys.isDC() ? 'This computer is set to automatically synchronize its time using the domain hierarchy.' : "This computer is set to automatically synchronize with 'time.windows.com'."), h('div', { style: 'text-align:right' }, F().button('Change settings...', () => WS.ui.msgbox({ title: 'Internet Time Settings', message: 'Time synchronization is not modelled in the lab simulator.' })))) }
      ]
    });
    clearInterval(timer);
  }
  async function timeZoneDialog() {
    const sel = F().select(WS.sys.timeZones.map(t => ({ value: t.id, label: t.display })), WS.sys.view().timeZoneId, { width: 360 });
    const r = await WS.ui.dialog({ title: 'Time Zone Settings', width: 420, className: 'w32-dlg',
      content: h('div.w32', h('div', { style: 'margin-bottom:6px' }, 'Set the time zone:'), F().row('Time zone:', sel, { labelWidth: 70 }), F().checkbox('Automatically adjust clock for Daylight Saving Time', true)),
      buttons: [{ label: 'OK', primary: true, value: 'ok' }, { label: 'Cancel', cancel: true, value: null }] });
    if (r !== 'ok') return false;
    WS.sys.setTimeZone(sel.value);
    return true;
  }

  /* Environment Variables editor: User variables (HKCU\Environment)
   * and System variables (HKLM Session Manager\Environment), one
   * registry state behind GUI/reg/setx/[Environment]. System edits
   * require an elevated administrator token, as on real Windows. */
  async function environmentVariables(launchIdentity) {
    const identity = launchIdentity || (WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session || {};
    const user = identity.principalName || identity.user || 'Administrator';
    const elevated = !!(identity.uac && identity.uac.currentToken && identity.uac.currentToken.isElevated);
    const lists = {};
    const section = (scope, title) => {
      const sel = document.createElement('select');
      sel.className = 'env-var-list'; sel.size = 7; sel.style.width = '100%';
      sel.setAttribute('aria-label', title);
      lists[scope] = sel;
      const refresh = () => {
        const values = WS.env.persistent(scope, identity);
        sel.innerHTML = '';
        for (const name of Object.keys(values).sort((a, b) => a.localeCompare(b))) {
          const opt = document.createElement('option');
          opt.value = name; opt.textContent = name + ' = ' + values[name].data;
          sel.appendChild(opt);
        }
      };
      refresh();
      const canEdit = scope === 'User' || elevated;
      const edit = async (isNew) => {
        const current = isNew ? '' : sel.value;
        if (!isNew && !current) return;
        const values = WS.env.persistent(scope, identity);
        const nameIn = F().text({ value: current, disabled: !isNew });
        nameIn.classList.add('env-var-name');
        const valueIn = F().text({ value: current && values[current] ? values[current].data : '' });
        valueIn.classList.add('env-var-value');
        const r = await WS.ui.dialog({ title: isNew ? 'New ' + (scope === 'User' ? 'User' : 'System') + ' Variable' : 'Edit ' + (scope === 'User' ? 'User' : 'System') + ' Variable',
          width: 460, className: 'w32-dlg',
          content: h('div.w32', F().stack('Variable name:', nameIn), F().stack('Variable value:', valueIn)),
          buttons: [{ label: 'OK', primary: true, value: 'ok' }, { label: 'Cancel', cancel: true, value: null }] });
        if (r !== 'ok' || !nameIn.value.trim()) return;
        try {
          WS.env.setPersistent(nameIn.value.trim(), valueIn.value, scope, identity, { source: 'gui' });
          refresh();
        } catch (e) { await WS.ui.msgbox({ title: 'Environment Variables', icon: 'error', message: 'Access is denied.' }); }
      };
      const del = async () => {
        if (!sel.value) return;
        try { WS.env.setPersistent(sel.value, null, scope, identity, { source: 'gui' }); refresh(); }
        catch (e) { await WS.ui.msgbox({ title: 'Environment Variables', icon: 'error', message: 'Access is denied.' }); }
      };
      const newBtn = F().button('New...', () => edit(true), { disabled: !canEdit });
      newBtn.classList.add('env-new-' + scope.toLowerCase());
      const editBtn = F().button('Edit...', () => edit(false), { disabled: !canEdit });
      const delBtn = F().button('Delete', del, { disabled: !canEdit });
      return F().group(title, sel,
        h('div', { style: 'display:flex;gap:8px;justify-content:flex-end;margin-top:6px' }, newBtn, editBtn, delBtn));
    };
    await WS.ui.dialog({ title: 'Environment Variables', width: 560, className: 'w32-dlg',
      content: h('div.w32', section('User', 'User variables for ' + user), section('Machine', 'System variables')),
      buttons: [{ label: 'OK', primary: true, value: 'ok' }, { label: 'Cancel', cancel: true, value: null }] });
    if (WS.env) WS.env.publish();
  }

  WS.apps.register({ id: 'sysdm', name: 'System Properties', icon: I.computer, launch: sysdm, keywords: ['sysdm.cpl', 'rename', 'computer name', 'remote desktop', 'environment variables', 'edit the system environment variables', 'edit environment variables for your account'] });
  WS.apps.register({ id: 'timedate', name: 'Date and Time', icon: I.task, launch: timedate, keywords: ['timedate.cpl', 'time zone', 'clock'] });
  WS.cpl = { sysdm, nameDialog, rdpUsers, timedate, timeZoneDialog, environmentVariables };
})();
