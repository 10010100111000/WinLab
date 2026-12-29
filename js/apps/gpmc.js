/* Group Policy Management console backed by Directory and SYSVOL. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, F = WS.ui.f, G = WS.gpo;
  const TITLE = 'Group Policy Management';
  const s16 = body => '<svg viewBox="0 0 16 16">' + body + '</svg>';
  const scroll = '<path d="M4 2.5h8.5v11H5.5A1.5 1.5 0 0 1 4 12z" fill="#fff" stroke="#6b7c8f"/><path d="M6 5h5M6 7h5M6 9h3.5" stroke="#8a97a6"/><path d="M2.5 12a1.5 1.5 0 0 0 3 0V4a1.5 1.5 0 0 0-3 0z" fill="#e3e9f1" stroke="#6b7c8f"/>';
  const ICON = { gpmc: s16(scroll), gpo: s16(scroll) };
  const list = options => WS.ui.listView({ multi: false, ...options });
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
    frame.onEnter = e => { if (!(e && e.target && e.target.tagName === 'TEXTAREA')) submit(); };
    frame.onEscape = () => frame.close(null);
    if (o.onCreate) o.onCreate(frame);
    WS.ui.focusFirst(frame);
    return frame.promise;
  }

  async function launch(opts = {}) {
    const D = WS.directory;
    if (!D || !D.available()) {
      WS.ui.msgbox({ title: TITLE, icon: 'warning', message: 'The Directory connection is not ready. Sign in to the Domain Controller Runtime and try again.' });
      return null;
    }
    // GPMC is an MMC console window, not a blocking dialog. It must be
    // possible to keep ADUC open beside it and switch between both consoles.
    let closed = false;
    let unsubscribe = () => {};
    const state = { domain: null, scopes: [], inventory: [], selected: null, busy: false };
    const scopeSelect = F.select([], '', { width: 340 });
    const rows = () => state.inventory.map(entry => ({
      id: entry.object.id,
      name: D.attribute(entry.object, 'displayName')[0] || entry.object.rdnValue,
      guid: entry.object.objectGuid,
      version: D.attribute(entry.object, 'versionNumber')[0] ?? 0,
      flags: D.attribute(entry.object, 'flags')[0] ?? 0,
      userDisabled: ((D.attribute(entry.object, 'flags')[0] ?? 0) & 1) !== 0,
      computerDisabled: ((D.attribute(entry.object, 'flags')[0] ?? 0) & 2) !== 0,
      links: entry.links.length,
      files: entry.sysvolFiles.length,
      entry
    }));
    const lv = list({ columns: [
      { key: 'name', label: 'Group Policy Object', width: 300 },
      { key: 'version', label: 'Version', width: 90, type: 'num' },
      { key: 'userDisabled', label: 'User Config', width: 100, value: row => row.userDisabled ? 'Disabled' : 'Enabled' },
      { key: 'computerDisabled', label: 'Computer Config', width: 120, value: row => row.computerDisabled ? 'Disabled' : 'Enabled' },
      { key: 'links', label: 'Links', width: 70, type: 'num' },
      { key: 'files', label: 'GPT Files', width: 80, type: 'num' },
      { key: 'guid', label: 'GPO GUID', width: 300 }
    ], rows, getId: row => row.id, icon: () => ICON.gpo, onSelect: selected => {
      state.selected = selected[0] || null;
    } });
    const status = h('div.gpmc-hosted-status', 'Connecting to Host Directory…');
    const refresh = async () => {
      if (closed || state.busy) return;
      state.busy = true;
      status.textContent = 'Refreshing from Host Directory…';
      try {
        const [domainResponse, inventory, objects] = await Promise.all([
          D.domain(), D.gpos(), D.searchAll({ pageSize: 500 })
        ]);
        state.domain = domainResponse.result;
        state.inventory = inventory.result || [];
        const root = objects.objects.find(object => object.id === state.domain.rootObjectId);
        state.scopes = objects.objects.filter(object =>
          object.lifecycle === 'live' && (object.objectClasses || []).some(name =>
            ['domaindns', 'organizationalunit'].includes(name.toLowerCase())));
        if (root && !state.scopes.some(scope => scope.id === root.id)) state.scopes.unshift(root);
        const options = state.scopes.map(scope => ({
          value: scope.id,
          label: ((scope.objectClasses || []).some(name => name.toLowerCase() === 'domaindns')
            ? state.domain.dnsName + ' (Domain)' : (scope.attributes.ou?.[0]?.value || scope.rdnValue))
            + (((scope.attributes.gPOptions?.[0]?.value ?? 0) & 1) !== 0 ? ' (Block Inheritance)' : '')
        }));
        const previousScope = scopeSelect.value;
        scopeSelect.replaceChildren(...options.map(option => h('option', { value: option.value }, option.label)));
        if (options.some(option => option.value === previousScope)) scopeSelect.value = previousScope;
        else if (root && options.some(option => option.value === root.id)) scopeSelect.value = root.id;
        else if (options.length) scopeSelect.value = options[0].value;
        lv.refresh();
        status.textContent = state.domain.dnsName + ' · ' + state.inventory.length + ' GPO(s) · Directory Revision ' + domainResponse.directoryRevision;
      } catch (cause) {
        status.textContent = cause.message || 'Unable to read GPO data from Host Directory.';
      } finally { state.busy = false; }
    };
    const selectedGpo = () => {
      const selected = lv.selected()[0] || state.selected;
      const selectedId = selected?.id || lv.el.querySelector('.lv-row.sel')?.dataset.id;
      return rows().find(row => row.id === selectedId) || null;
    };
    const action = async callback => {
      if (state.busy) return;
      state.busy = true;
      try {
        const result = await callback();
        if (result && result.ok === false) await error(result);
        state.busy = false;
        await refresh();
      } catch (cause) {
        status.textContent = cause.message || 'The Host rejected the GPO operation.';
        status.dataset.error = cause.code || 'HOSTED_GPO_OPERATION_FAILED';
        await WS.ui.msgbox({ title: TITLE, icon: 'error', message: status.textContent });
      } finally { state.busy = false; }
    };
    const create = async () => {
      const name = field('name', F.text({ value: 'New Group Policy Object', width: 330 }));
      const result = await formDialog({ title: 'New Group Policy Object', width: 430,
        content: h('div', F.stack('Name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.createGpo({ displayName: name.value }, domain.directoryRevision);
        } });
      if (result) await refresh();
    };
    const copySelected = async () => {
      const selected = selectedGpo();
      if (!selected) return;
      const name = field('name', F.text({ value: 'Copy of ' + selected.name, width: 330 }));
      const result = await formDialog({
        title: 'Copy Group Policy Object',
        width: 430,
        content: h('div', F.note('Copies the GPO settings and SYSVOL files into a new, unlinked GPO.'), F.stack('New GPO name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.copyGpo({
            sourceGpoObjectId: selected.id,
            displayName: name.value
          }, domain.directoryRevision);
        }
      });
      if (result) await refresh();
    };
    const renameSelected = async () => {
      const selected = selectedGpo();
      if (!selected) return;
      const name = field('name', F.text({ value: selected.name, width: 330 }));
      const result = await formDialog({ title: 'Rename Group Policy Object', width: 430,
        content: h('div', F.stack('Name:', name)),
        submit: async () => {
          const domain = await D.domain();
          return D.update(selected.id, { displayName: [{ type: 'string', value: name.value.trim() }] },
            domain.directoryRevision);
        } });
      if (result) await refresh();
    };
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
    const linkSelected = () => action(async () => {
      const selected = selectedGpo();
      const domain = await D.domain();
      const scopeId = scopeSelect.value || state.domain?.rootObjectId || domain.result?.rootObjectId;
      if (!selected) throw Object.assign(new Error('Select a GPO before linking it.'), { code: 'GPO_SELECTION_REQUIRED' });
      if (!scopeId) throw Object.assign(new Error('No Domain or OU scope is available for this GPO link.'), { code: 'GPO_SCOPE_REQUIRED' });
      const result = await D.mutateGpoLink({
        action: 'link', scopeObjectId: scopeId,
        gpoObjectId: selected.id, expectedRevision: domain.directoryRevision
      }, domain.directoryRevision);
      status.dataset.error = '';
      return result;
    });
    const deleteSelected = async () => {
      const selected = selectedGpo();
      if (!selected) return;
      if (await ask('Delete this GPO, all its links and its SYSVOL files?', { icon: 'warning' }) !== 'OK') return;
      await action(async () => {
        const domain = await D.domain();
        return D.deleteGpo(selected.id, domain.directoryRevision);
      });
    };
    const toggleBlockInheritance = () => action(async () => {
      const scopeId = scopeSelect.value;
      const scope = state.scopes.find(item => item.id === scopeId);
      if (!scope) return { ok: false, error: 'Select a Domain or OU scope first.' };
      const currentOptions = D.attribute(scope, 'gPOptions')[0] ?? 0;
      const domain = await D.domain();
      return D.setGpoBlockInheritance(scope.id, (currentOptions & 1) === 0, domain.directoryRevision);
    });
    const changeGpoStatus = side => action(async () => {
      const selected = selectedGpo();
      if (!selected) return { ok: false, error: 'Select a GPO before changing its status.' };
      const domain = await D.domain();
      const userDisabled = side === 'user'
        ? !selected.userDisabled : selected.userDisabled;
      const computerDisabled = side === 'computer'
        ? !selected.computerDisabled : selected.computerDisabled;
      return D.updateGpoStatus({
        gpoObjectId: selected.id,
        userDisabled,
        computerDisabled
      }, domain.directoryRevision);
    });
    const changeLink = enabled => action(async () => {
      const selected = selectedGpo();
      const entry = selected && state.inventory.find(item => item.object.id === selected.id);
      const scopeId = scopeSelect.value;
      const link = entry?.links.find(item => item.sourceObject.id === scopeId);
      if (!link) return { ok: false, error: 'The selected GPO is not linked to the selected Domain / OU.' };
      const domain = await D.domain();
      return D.mutateGpoLink({
        action: 'update', scopeObjectId: scopeId, gpoObjectId: selected.id,
        ...(enabled ? { enabled: ((link.options || 0) & 1) !== 0 } : { enforced: ((link.options || 0) & 2) === 0 }),
        expectedRevision: domain.directoryRevision
      }, domain.directoryRevision);
    });
    const editSelected = () => {
      const selected = selectedGpo();
      if (selected) return WS.gpme.openDirectoryGpo(selected.id, { onChanged: refresh });
    };
    const toolbar = h('div.gpmc-hosted-toolbar',
      F.button('New GPO', create), F.button('Edit GPO', editSelected), F.button('Copy GPO', copySelected), F.button('Rename GPO', renameSelected),
      F.button('Link Existing', linkSelected),
      F.button('Link Enabled', () => changeLink(true)),
      F.button('Enforced', () => changeLink(false)),
      F.button('Toggle Block Inheritance', toggleBlockInheritance),
      F.button('Toggle User Config', () => changeGpoStatus('user')),
      F.button('Toggle Computer Config', () => changeGpoStatus('computer')),
      F.button('Delete GPO', deleteSelected), F.button('Policy Results', showResults), F.button('Refresh', refresh));
    const content = h('div.gpmc-hosted',
      h('div.gpmc-hosted-body',
        h('div.gpmc-hosted-domain', h('b', 'Active Domain: '), status),
        h('div.gpmc-hosted-scope', F.row('Target scope:', scopeSelect, { labelWidth: 100 })),
        toolbar, lv.el,
        F.note('All displayed GPOs and operations are read from and written to the Host Directory and SYSVOL. ')));
    const rootView = {
      render(host) {
        host.appendChild(content);
        return { refresh: () => lv.refresh() };
      }
    };
    const mmc = WS.mmc.create({
      app: 'gpmc', title: TITLE, icon: ICON.gpmc, width: 980, height: 640,
      showTree: false, showActions: false,
      nodes: [{ id: 'gpmc-hosted-root', label: TITLE, icon: ICON.gpmc, view: rootView }],
      select: 'gpmc-hosted-root',
      onRefresh: refresh,
      onClose: () => { closed = true; unsubscribe(); }
    });
    mmc.win.body.classList.add('gpmc-hosted-window');
    unsubscribe = D.subscribe(() => { if (!closed && mmc.win.el.isConnected) refresh(); });
    await refresh();
    if (opts.onCreate) opts.onCreate({ hosted: true, frame: mmc.win, mmc, refresh });
    return mmc.win;
  }

  WS.gpmc = { launch, icons: ICON };
  WS.apps.register({ id: 'gpmc', name: TITLE, icon: ICON.gpmc, launch,
    keywords: ['gpmc', 'gpmc.msc', 'group policy management'] });
})();
