/* Registry Editor (regedit.exe): tree of the five hives on the left,
 * Name/Type/Data value list on the right, address bar, New/Modify/Delete,
 * Permissions (key DACL with UAC elevation retry, like Explorer's
 * security tab), Export/Import .reg. All reads/writes go through
 * WS.registry with { user: true }, so the GUI, reg.exe and the
 * PowerShell registry provider share one state and one access check. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, R = () => WS.registry;
  const ICON = WS.icons.gear;
  const HIVES = ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG'];
  const U = { user: true };

  function displayData(v) {
    if (!v) return '(value not set)';
    if (v.type === 'REG_DWORD' || v.type === 'REG_DWORD_BIG_ENDIAN')
      return '0x' + Number(v.data).toString(16).padStart(8, '0') + ' (' + v.data + ')';
    if (v.type === 'REG_QWORD') return '0x' + BigInt(v.data).toString(16).padStart(16, '0') + ' (' + v.data + ')';
    if (v.type === 'REG_BINARY') return (v.data || []).map(b => b.toString(16).padStart(2, '0')).join(' ');
    if (v.type === 'REG_MULTI_SZ') return (v.data || []).join(' ');
    return String(v.data);
  }

  function launch(args = {}) {
    const win = WS.wm.create({ app: 'regedit', title: 'Registry Editor', icon: ICON, width: 980, height: 620 });
    let current = args.path || 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';
    let selectedValue = null;
    const expanded = new Set(['', 'HKEY_LOCAL_MACHINE', 'HKEY_LOCAL_MACHINE\\SOFTWARE']);
    const addr = h('input.re-addr', { value: current, spellcheck: false });
    const tree = h('div.re-tree');
    const list = h('div.re-list');
    const status = h('div.re-status');

    const err = m => WS.ui.msgbox({ title: 'Registry Editor', icon: 'error', message: m });
    async function withElevation(fn) {
      try { return fn(); } catch (e) {
        if (e.code !== 'AccessDenied') throw e;
        const identity = WS.sec && WS.sec.requestElevation
          ? await WS.sec.requestElevation('Registry Editor') : null;
        if (!identity) throw e;
        return WS.fs.withIdentity(identity, fn);
      }
    }
    async function mutate(fn) {
      try { await withElevation(fn); refresh(); return true; }
      catch (e) { err(e.code === 'AccessDenied' ? 'Cannot edit ' + current + ': Error writing the value\'s new contents.' : e.message); return false; }
    }

    function treeNode(path, label, depth) {
      const kids = (() => { try { return R().listSubKeys(path || 'HKLM', U); } catch (e) { return []; } })();
      const hasKids = path === '' ? true : kids.length > 0;
      const open = expanded.has(path);
      // Key names are data (a key named 'System' is not 系统); only the
      // root 'Computer' label is interface text.
      const labelEl = h('span.re-node-label', path === '' ? label : { 'data-i18n-exclude': '' });
      if (path !== '') labelEl.textContent = label;
      const row = h('div.re-node' + (path === current ? '.sel' : ''),
        { style: { paddingLeft: (6 + depth * 16) + 'px' } },
        h('span.re-toggle', hasKids ? (open ? '▾' : '▸') : ''),
        labelEl);
      row.addEventListener('click', e => {
        if (e.target.classList.contains('re-toggle')) {
          open ? expanded.delete(path) : expanded.add(path);
          renderTree(); return;
        }
        if (path) { current = path; selectedValue = null; refresh(); }
      });
      row.addEventListener('dblclick', () => {
        open ? expanded.delete(path) : expanded.add(path);
        renderTree();
      });
      row.addEventListener('contextmenu', e => {
        e.preventDefault();
        if (path) { current = path; refresh(); }
        WS.ui.contextMenu(e.clientX, e.clientY, keyMenu());
      });
      const frag = [row];
      if (open) {
        const children = path === '' ? HIVES : kids.map(k => path + '\\' + k);
        for (const child of children) {
          frag.push(...treeNode(child, child.split('\\').pop(), depth + 1));
        }
      }
      return frag;
    }
    function renderTree() {
      tree.replaceChildren(...treeNode('', 'Computer', 0));
    }
    function renderList() {
      addr.value = current;
      let values = [];
      try { values = R().listValues(current, U); }
      catch (e) { status.textContent = e.message; }
      const rows = [h('div.re-row.re-head',
        h('span.re-c-name', 'Name'), h('span.re-c-type', 'Type'), h('span.re-c-data', 'Data'))];
      const all = values.some(v => v.name === '') ? values
        : [{ name: '', type: 'REG_SZ', data: null }, ...values];
      for (const v of all) {
        // Value names and data are registry content, not interface text;
        // only '(Default)' / '(value not set)' translate.
        const dataText = displayData(v.data === null && v.name === '' ? null : v);
        const nameCell = h('span.re-c-name', v.name ? { 'data-i18n-exclude': '' } : '(Default)');
        if (v.name) nameCell.textContent = v.name;
        const dataCell = h('span.re-c-data',
          dataText === '(value not set)' ? dataText : { 'data-i18n-exclude': '' });
        if (dataText !== '(value not set)') dataCell.textContent = dataText;
        const row = h('div.re-row' + (selectedValue === v.name ? '.sel' : ''),
          nameCell, h('span.re-c-type', v.type), dataCell);
        row.addEventListener('click', () => { selectedValue = v.name; renderList(); });
        row.addEventListener('dblclick', () => modifyValue(v));
        row.addEventListener('contextmenu', e => {
          e.preventDefault(); selectedValue = v.name; renderList();
          WS.ui.contextMenu(e.clientX, e.clientY, valueMenu(v));
        });
        rows.push(row);
      }
      list.replaceChildren(...rows);
      status.textContent = current;
    }
    function refresh() { renderTree(); renderList(); }

    async function newKey() {
      const name = await WS.ui.inputBox({ title: 'New Key', prompt: 'Key name:', value: WS.i18n && WS.i18n.lang() === 'zh' ? '新项 #1' : 'New Key #1' });
      if (!name) return;
      if (await mutate(() => R().createKey(current + '\\' + name, U))) {
        expanded.add(current); current = current + '\\' + name; refresh();
      }
    }
    async function newValue(type) {
      const name = await WS.ui.inputBox({ title: 'New Value', prompt: 'Value name:', value: WS.i18n && WS.i18n.lang() === 'zh' ? '新值 #1' : 'New Value #1' });
      if (!name) return;
      const data = type === 'REG_DWORD' || type === 'REG_QWORD' ? 0
        : type === 'REG_BINARY' ? [] : type === 'REG_MULTI_SZ' ? [] : '';
      if (await mutate(() => R().setValue(current, name, type, data, U))) selectedValue = name;
      refresh();
    }
    async function modifyValue(v) {
      const value = v || R().getValue(current, selectedValue || '', U)
        || { name: selectedValue || '', type: 'REG_SZ', data: '' };
      const initial = value.type === 'REG_DWORD' ? String(value.data)
        : value.type === 'REG_BINARY' ? (value.data || []).map(b => b.toString(16).padStart(2, '0')).join(' ')
        : value.type === 'REG_MULTI_SZ' ? (value.data || []).join('\n')
        : String(value.data == null ? '' : value.data);
      const input = await WS.ui.inputBox({
        title: 'Edit ' + (value.type === 'REG_SZ' || value.type === 'REG_EXPAND_SZ' ? 'String' : 'Value'),
        prompt: 'Value name: ' + (value.name || '(Default)') + '\nValue data:', value: initial
      });
      if (input == null) return;
      let data = input;
      if (value.type === 'REG_DWORD') data = /^0x/i.test(input.trim()) ? parseInt(input, 16) : Number(input);
      else if (value.type === 'REG_QWORD') data = input.trim();
      else if (value.type === 'REG_BINARY') data = input.trim() ? input.trim().split(/[\s,]+/).map(x => parseInt(x, 16)) : [];
      else if (value.type === 'REG_MULTI_SZ') data = input.split('\n').filter(Boolean);
      await mutate(() => R().setValue(current, value.name, value.type, data, U));
    }
    async function deleteSelected() {
      if (selectedValue == null) return;
      const ok = await WS.ui.msgbox({ title: 'Confirm Value Delete', icon: 'warning',
        message: 'Are you sure you want to delete this value?', buttons: ['Yes', 'No'] });
      if (ok !== 'Yes') return;
      await mutate(() => R().deleteValue(current, selectedValue, U));
      selectedValue = null; refresh();
    }
    async function deleteKey() {
      const ok = await WS.ui.msgbox({ title: 'Confirm Key Delete', icon: 'warning',
        message: 'Are you sure you want to permanently delete this key and all of its subkeys?', buttons: ['Yes', 'No'] });
      if (ok !== 'Yes') return;
      const parent = current.replace(/\\[^\\]+$/, '');
      if (await mutate(() => R().deleteKey(current, true, U))) { current = parent; refresh(); }
    }
    async function permissions() {
      let sec;
      try { sec = R().getSecurity(current, U); } catch (e) { err(e.message); return; }
      const aces = sec.aces.map(a => ({ ...a, rights: [...a.rights] }));
      const listEl = h('div.re-perm-list');
      let selected = -1;
      const render = () => {
        listEl.replaceChildren(...aces.map((a, i) => {
          const sidCell = h('span.re-c-name', { 'data-i18n-exclude': '' });
          sidCell.textContent = WS.fs.sidName(a.sid);
          const row = h('div.re-row' + (i === selected ? '.sel' : ''),
            sidCell,
            h('span.re-c-type', a.type === 'deny' ? 'Deny' : 'Allow'),
            h('span.re-c-data', a.rights.join(', ') + (a.inherited ? ' (inherited)' : '')));
          row.addEventListener('click', () => { selected = i; render(); });
          return row;
        }));
      };
      render();
      const addBtn = h('button', 'Add...');
      const removeBtn = h('button', 'Remove');
      addBtn.addEventListener('click', async () => {
        const name = await WS.ui.inputBox({ title: 'Select Users or Groups', prompt: 'Enter the object name to select:', value: '' });
        if (!name) return;
        const user = WS.sam && WS.sam.user ? WS.sam.user(name) : null;
        const group = WS.sam && WS.sam.group ? WS.sam.group(name) : null;
        const sid = (user && user.sid) || (group && group.sid)
          || (/^S-\d-/i.test(name) ? name : null);
        if (!sid) { err('The object "' + name + '" cannot be found.'); return; }
        const rights = await WS.ui.inputBox({ title: 'Permissions', prompt: 'Rights (FullControl, ReadKey, SetValue, CreateSubKey):', value: 'SetValue' });
        if (!rights) return;
        aces.push({ sid, type: 'allow', rights: rights.split(/[,\s]+/).filter(Boolean), inherited: false });
        render();
      });
      removeBtn.addEventListener('click', () => {
        if (selected >= 0 && !aces[selected].inherited) { aces.splice(selected, 1); selected = -1; render(); }
      });
      const content = h('div.re-perm',
        h('div', 'Permissions for ' + current.split('\\').pop()),
        h('div', 'Owner: ' + WS.fs.sidName(sec.owner)),
        listEl, h('div.re-perm-btns', addBtn, removeBtn));
      const answer = await WS.ui.dialog({ title: 'Permissions', width: 560, className: 'w32-dlg',
        content, buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }] });
      if (answer !== 'OK') return;
      await mutate(() => R().setSecurity(current, { aces }, U));
    }
    async function exportKey() {
      const path = await WS.ui.inputBox({ title: 'Export Registry File', prompt: 'File name:', value: 'C:\\Users\\Public\\export.reg' });
      if (!path) return;
      try { WS.fs.writeFile(path, R().exportReg(current, U)); }
      catch (e) { err(e.message); }
    }
    async function importKey() {
      const path = await WS.ui.inputBox({ title: 'Import Registry File', prompt: 'File name:', value: '' });
      if (!path) return;
      try {
        const text = WS.fs.readFile(path);
        await mutate(() => R().importReg(text, U));
      } catch (e) { err(e.message); }
    }
    const newMenu = () => [
      { label: '&Key', action: newKey }, { separator: true },
      { label: '&String Value', action: () => newValue('REG_SZ') },
      { label: '&Binary Value', action: () => newValue('REG_BINARY') },
      { label: '&DWORD (32-bit) Value', action: () => newValue('REG_DWORD') },
      { label: '&QWORD (64-bit) Value', action: () => newValue('REG_QWORD') },
      { label: '&Multi-String Value', action: () => newValue('REG_MULTI_SZ') },
      { label: '&Expandable String Value', action: () => newValue('REG_EXPAND_SZ') }
    ];
    const keyMenu = () => [
      { label: '&New', items: newMenu }, { separator: true },
      { label: '&Permissions...', action: permissions },
      { label: '&Export', action: exportKey }, { separator: true },
      { label: '&Delete', action: deleteKey },
      { label: 'Copy Key &Name', action: () => { status.textContent = current; } }
    ];
    const valueMenu = v => [
      { label: '&Modify...', action: () => modifyValue(v) },
      { label: '&Delete', action: deleteSelected }
    ];
    const bar = WS.ui.menuBar([
      { label: '&File', items: () => [
        { label: '&Import...', action: importKey },
        { label: '&Export...', action: exportKey }, { separator: true },
        { label: 'E&xit', action: () => win.close() }] },
      { label: '&Edit', items: () => [
        { label: '&New', items: newMenu },
        { label: '&Modify...', action: () => modifyValue() },
        { label: '&Delete', action: deleteSelected }, { separator: true },
        { label: '&Permissions...', action: permissions }] },
      { label: '&View', items: () => [{ label: '&Refresh', shortcut: 'F5', action: refresh }] },
      { label: '&Help', items: () => [{ label: '&About Registry Editor',
        action: () => WS.ui.msgbox({ title: 'About Registry Editor', icon: 'info',
          message: 'Microsoft Windows\nRegistry Editor',
          detail: 'WinLab training simulator - not affiliated with Microsoft.' }) }] }
    ]);
    addr.addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      const target = addr.value.trim().replace(/^Computer\\/i, '');
      if (R().keyExists(target, U)) {
        current = target; selectedValue = null;
        const parts = target.split('\\');
        for (let i = 1; i <= parts.length; i++) expanded.add(parts.slice(0, i).join('\\'));
        refresh();
      } else err('Cannot find ' + target + '.');
    });
    win.body.appendChild(h('div.re', bar.el,
      h('div.re-addrbar', h('span', 'Computer\\'), addr),
      h('div.re-main', tree, list), status));
    refresh();
    win.regedit = { path: () => current, goto: p => { current = p; refresh(); }, refresh };
    return win;
  }

  WS.apps.register({ id: 'regedit', name: 'Registry Editor', icon: ICON, launch,
    keywords: ['regedit', 'registry editor', '注册表'] });
})();
