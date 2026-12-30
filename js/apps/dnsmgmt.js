/* DNS Manager (dnsmgmt.msc) uses the machine DNS protocol client for all
 * administration. Presentation follows the real console: scope tree
 * (DNS -> server -> Forward/Reverse Lookup Zones -> zones), record list
 * in the result pane, operations on context menus / the Actions pane. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, U = WS.util, I = WS.icons, F = WS.ui.f;
  const TITLE = 'DNS Manager';
  const confirm = async message => (await WS.ui.msgbox({ title: TITLE, message, buttons: ['Yes', 'No'] })) === 'Yes';

  const s16 = body => '<svg viewBox="0 0 16 16">' + body + '</svg>';
  const recordIcon = type => s16(
    '<rect x="2.5" y="1.5" width="11" height="13" rx="1" fill="#fff" stroke="#8a97a6"/>' +
    '<rect x="2.5" y="1.5" width="11" height="4" fill="' +
    ({ A: '#2b579a', AAAA: '#2b579a', CNAME: '#7a5aa6', NS: '#1f7a4d', SOA: '#1f7a4d',
       SRV: '#b35c00', MX: '#8a6d00', PTR: '#5b6b7d', TXT: '#5b6b7d' })[type] + '"/>' +
    '<text x="8" y="11.8" font-size="4.6" font-weight="bold" text-anchor="middle" fill="#333" font-family="Segoe UI">' + type + '</text>');
  const TYPE_LABEL = {
    A: 'Host (A)', AAAA: 'IPv6 Host (AAAA)', CNAME: 'Alias (CNAME)', NS: 'Name Server (NS)',
    SOA: 'Start of Authority (SOA)', SRV: 'Service Location (SRV)', MX: 'Mail Exchanger (MX)',
    PTR: 'Pointer (PTR)', TXT: 'Text (TXT)'
  };
  function recordData(record) {
    const d = record.data || {};
    switch (record.type) {
      case 'A': case 'AAAA': return d.address || '';
      case 'CNAME': case 'NS': case 'PTR': return d.target || '';
      case 'MX': return '[' + (d.preference ?? 10) + '] ' + (d.exchange || '');
      case 'SRV': return '[' + (d.priority ?? 0) + '][' + (d.weight ?? 0) + '][' + (d.port ?? 0) + '] ' + (d.target || '');
      case 'TXT': return (d.strings || []).join(' ');
      case 'SOA': return '[' + (d.serial ?? 0) + '], ' + (d.primaryServer || '') + ', ' + (d.responsibleParty || '');
      default: return Object.values(d).join(', ');
    }
  }
  const isReverse = zone => /\.in-addr\.arpa$/i.test(zone.name) || /\.ip6\.arpa$/i.test(zone.name);

  function formDialog(o) {
    const frame = WS.ui.modal({ title: o.title, width: o.width || 440, className: 'w32-dlg dns-dlg', closeValue: null });
    frame.body.appendChild(h('div.w32.dns-form', o.content));
    let busy = false;
    const submit = async () => {
      if (busy) return;
      busy = true;
      try {
        const r = await o.submit();
        if (r !== false) frame.close(r || true);
      } catch (cause) {
        await WS.ui.msgbox({ title: TITLE, icon: 'error', message: cause.message });
      } finally { busy = false; }
    };
    frame.footer.append(h('button.btn.primary', { onClick: submit }, o.okLabel || 'Add Host'),
      h('button.btn', { onClick: () => frame.close(null) }, 'Cancel'));
    frame.onEnter = submit;
    frame.onEscape = () => frame.close(null);
    WS.ui.focusFirst(frame);
    return frame.promise;
  }

  function launch() {
    const api = WS.protocol.dns;
    let closed = false;
    const state = { service: null, zones: [], records: new Map(), error: null, busy: false };

    const refresh = async () => {
      if (closed || state.busy) return;
      state.busy = true;
      try {
        const service = (await api.listServices()).find(item => item.serviceType === 'dns');
        if (!service) throw new Error('The DNS Server role has no registered service on this machine.');
        if (service.status !== 'running') throw new Error('The DNS Server service is stopped.');
        state.service = service;
        state.zones = await api.listZones(service.id);
        state.records = new Map();
        await Promise.all(state.zones.map(async zone => {
          state.records.set(zone.id, await api.listRecords(service.id, zone.id));
        }));
        state.error = null;
      } catch (cause) {
        state.error = cause.message;
      } finally {
        state.busy = false;
        if (!closed && mmc) {
          mmc.refresh();
          mmc.setStatus(state.error || (WS.sys.name + ' · ' + state.zones.length + ' zone(s)'));
        }
      }
    };
    const run = async action => {
      try { await action(); }
      catch (cause) { await WS.ui.msgbox({ title: TITLE, icon: 'error', message: cause.message }); }
      finally { await refresh(); }
    };

    /* ---------------- operations (same protocol calls as before) ---------------- */
    const newZone = async reverse => {
      const name = h('input.inp', { placeholder: reverse ? 'e.g. 10.168.192.in-addr.arpa' : 'e.g. contoso.local', spellcheck: false });
      name.dataset.field = 'zoneName';
      const result = await formDialog({ title: 'New Zone Wizard', okLabel: 'Finish',
        content: h('div', F.note('Zone type: Primary zone'), F.stack('Zone name:', name),
          F.note('The zone file will be created with this name.')),
        submit: async () => {
          if (!name.value.trim()) throw new Error('Enter a zone name.');
          return api.createZone(state.service.id, name.value.trim());
        } });
      if (result) await refresh();
    };
    const newHost = async zone => {
      const name = h('input.inp', { placeholder: '(uses parent domain if blank)', spellcheck: false });
      name.dataset.field = 'ownerName';
      const address = h('input.inp', { placeholder: 'IPv4 address', spellcheck: false });
      address.dataset.field = 'address';
      const fqdn = h('div.fvalue', zone.name);
      name.addEventListener('input', () => {
        fqdn.textContent = (name.value.trim() ? name.value.trim() + '.' : '') + zone.name;
      });
      const result = await formDialog({ title: 'New Host',
        content: h('div', F.stack('Name (uses parent domain if blank):', name),
          F.row('Fully qualified domain name (FQDN):', fqdn, { labelWidth: 220 }),
          F.stack('IP address:', address)),
        submit: async () => {
          if (!address.value.trim()) throw new Error('Enter an IP address.');
          const ipv6 = address.value.includes(':');
          return api.addRecord(state.service.id, zone.id, {
            ownerName: name.value.trim() || '@', ttl: 3600,
            type: ipv6 ? 'AAAA' : 'A', data: { address: address.value.trim() }
          });
        } });
      if (result) await refresh();
    };
    const newRecord = async (zone, type) => {
      const name = h('input.inp', { spellcheck: false });
      name.dataset.field = 'ownerName';
      const target = h('input.inp', { spellcheck: false });
      target.dataset.field = 'target';
      const extra = h('input.inp.num', { type: 'number', value: type === 'MX' ? 10 : 0 });
      const labels = { CNAME: ['Alias name:', 'Fully qualified domain name (FQDN) for target host:'],
        NS: ['Name server:', 'Fully qualified domain name (FQDN) of name server:'],
        PTR: ['Host IP address:', 'Host name:'],
        MX: ['Host or child domain:', 'Fully qualified domain name (FQDN) of mail server:'],
        TXT: ['Record name:', 'Text:'] }[type] || ['Name:', 'Value:'];
      const result = await formDialog({ title: 'New Resource Record', okLabel: 'OK',
        content: h('div', F.note(TYPE_LABEL[type] || type), F.stack(labels[0], name), F.stack(labels[1], target),
          type === 'MX' ? F.row('Mail server priority:', extra, { labelWidth: 160 }) : null),
        submit: async () => {
          if (!target.value.trim()) throw new Error('Enter a value for the record.');
          const data = type === 'MX' ? { preference: Number(extra.value) || 10, exchange: target.value.trim() }
            : type === 'TXT' ? { strings: [target.value.trim()] }
            : { target: target.value.trim() };
          return api.addRecord(state.service.id, zone.id, {
            ownerName: name.value.trim() || '@', ttl: 3600, type, data });
        } });
      if (result) await refresh();
    };
    const deleteRecord = record => run(async () => {
      const zone = state.zones.find(item => (state.records.get(item.id) || []).some(r => r.id === record.id));
      if (!zone) return;
      if (await confirm('Are you sure you want to delete this record?')) {
        await api.removeRecord(state.service.id, zone.id, record.id);
      }
    });
    const togglePause = zone => run(() =>
      zone.paused ? api.resumeZone(state.service.id, zone.id) : api.pauseZone(state.service.id, zone.id));
    const deleteZone = zone => run(async () => {
      if (await confirm('Are you sure you want to delete zone ' + zone.name + ' from the server?')) {
        await api.deleteZone(state.service.id, zone.id);
      }
    });

    /* ---------------- menus ---------------- */
    const zoneMenu = zone => [
      { label: 'New &Host (A or AAAA)...', icon: I.newItem, action: () => newHost(zone) },
      { label: 'New &Alias (CNAME)...', action: () => newRecord(zone, 'CNAME') },
      { label: 'New Mail E&xchanger (MX)...', action: () => newRecord(zone, 'MX') },
      { label: 'Other New &Records...', items: () => [
        { label: 'Name Server (NS)...', action: () => newRecord(zone, 'NS') },
        { label: 'Pointer (PTR)...', action: () => newRecord(zone, 'PTR') },
        { label: 'Text (TXT)...', action: () => newRecord(zone, 'TXT') }
      ] },
      { separator: true },
      { label: zone.paused ? 'Resu&me' : '&Pause', icon: zone.paused ? I.play : I.pause, action: () => togglePause(zone) },
      { label: '&Delete', icon: I.delete, action: () => deleteZone(zone) }
    ];
    const recordMenu = rows => rows.length ? [
      { label: '&Delete', icon: I.delete, action: () => deleteRecord(rows[0]) }
    ] : [];

    /* ---------------- result-pane views ---------------- */
    const zoneView = zone => ({
      columns: [
        { key: 'name', label: 'Name', width: 240, value: r => r.ownerName === '@' ? '(same as parent folder)' : r.ownerName },
        { key: 'type', label: 'Type', width: 200, value: r => TYPE_LABEL[r.type] || r.type },
        { key: 'data', label: 'Data', width: 340, value: r => recordData(r) },
        { key: 'timestamp', label: 'Timestamp', width: 140, value: () => 'static' }
      ],
      rows: () => (state.records.get(zone.id) || []).slice()
        .sort((a, b) => a.ownerName.localeCompare(b.ownerName) || a.type.localeCompare(b.type)),
      getId: r => r.id, icon: r => recordIcon(r.type), multi: false,
      emptyText: 'There are no records in this zone.',
      menu: rows => rows.length ? recordMenu(rows) : zoneMenu(zone),
      delete: rows => rows.length && deleteRecord(rows[0]),
      itemLabel: r => (r.ownerName === '@' ? zone.name : r.ownerName + '.' + zone.name),
      status: () => (state.records.get(zone.id) || []).length + ' record(s)' + (zone.paused ? ' · Paused' : '')
    });
    const folderView = reverse => ({
      columns: [
        { key: 'name', label: 'Name', width: 320 },
        { key: 'type', label: 'Type', width: 160, value: () => 'Primary' },
        { key: 'status', label: 'Status', width: 120, value: zone => zone.paused ? 'Paused' : 'Running' }
      ],
      rows: () => state.zones.filter(zone => isReverse(zone) === reverse),
      getId: zone => zone.id, icon: () => I.zone, multi: false,
      emptyText: 'There are no zones to show in this view.',
      menu: rows => rows.length ? zoneMenu(rows[0])
        : [{ label: 'New &Zone...', icon: I.newItem, action: () => newZone(reverse) }],
      onActivate: zone => mmc.select('zone:' + zone.id),
      itemLabel: zone => zone.name
    });
    const serverView = {
      render(host) {
        if (state.error) {
          host.appendChild(h('div.dns-down.w32', h('div', { html: I.dnsServer }),
            h('div', h('h3', WS.sys.name), F.note(state.error), F.button('Refresh', refresh))));
          return {};
        }
        const lv = WS.ui.listView({
          columns: [
            { key: 'name', label: 'Name', width: 320 },
            { key: 'type', label: 'Type', width: 160, value: () => 'Primary' },
            { key: 'status', label: 'Status', width: 120, value: zone => zone.paused ? 'Paused' : 'Running' }
          ],
          rows: () => state.zones, getId: zone => zone.id, icon: () => I.zone, multi: false,
          menu: rows => rows.length ? zoneMenu(rows[0]) : [{ label: 'New &Zone...', icon: I.newItem, action: () => newZone(false) }],
          onActivate: zone => mmc.select('zone:' + zone.id),
          itemLabel: zone => zone.name
        });
        host.appendChild(lv.el);
        return { refresh: () => lv.refresh() };
      },
      status: () => state.zones.length + ' zone(s)'
    };

    /* ---------------- scope tree ---------------- */
    const zoneNode = zone => ({
      id: 'zone:' + zone.id, label: zone.name, icon: I.zone,
      menu: () => zoneMenu(zone), view: () => zoneView(zone)
    });
    const nodes = () => [{
      id: 'dns-root', label: 'DNS', icon: I.dns, expanded: true,
      view: () => serverView,
      children: () => [{
        id: 'dns-server', label: WS.sys.name, icon: I.dnsServer, expanded: true,
        menu: () => [{ label: 'New &Zone...', icon: I.newItem, action: () => newZone(false) }],
        view: () => serverView,
        children: () => [
          { id: 'dns-forward', label: 'Forward Lookup Zones', icon: I.folder, expanded: true,
            menu: () => [{ label: 'New &Zone...', icon: I.newItem, action: () => newZone(false) }],
            view: () => folderView(false),
            children: () => state.zones.filter(zone => !isReverse(zone)).map(zoneNode) },
          { id: 'dns-reverse', label: 'Reverse Lookup Zones', icon: I.folder, expanded: true,
            menu: () => [{ label: 'New &Zone...', icon: I.newItem, action: () => newZone(true) }],
            view: () => folderView(true),
            children: () => state.zones.filter(isReverse).map(zoneNode) },
          { id: 'dns-conditional', label: 'Conditional Forwarders', icon: I.folder,
            view: () => ({ render(host) {
              host.appendChild(h('div.w32', { style: 'padding:12px' },
                F.note('There are no conditional forwarders configured on this server.')));
              return {};
            } }) }
        ]
      }]
    }];

    const mmc = WS.mmc.create({
      app: 'dnsmgmt', title: TITLE, icon: I.dns, width: 1080, height: 680,
      showTree: true, showActions: true, actionsPane: 'full', treeWidth: 280,
      nodes, select: 'dns-server',
      onRefresh: refresh,
      onClose: () => { closed = true; }
    });
    mmc.win.body.classList.add('dnsmgmt');
    refresh().then(() => {
      const first = state.zones.find(zone => !isReverse(zone)) || state.zones[0];
      if (first && !closed) mmc.selectPath(['dns-root', 'dns-server', isReverse(first) ? 'dns-reverse' : 'dns-forward', 'zone:' + first.id]);
    });
    return mmc.win;
  }

  WS.dnsmgmt = { launch };
  WS.apps.register({ id: 'dnsmgmt', name: TITLE, icon: I.dns, launch, keywords: ['dns', 'dnsmgmt.msc', 'dns manager', 'zones'] });
})();
