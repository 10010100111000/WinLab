/* DNS Manager uses the machine DNS protocol client for all administration. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h, U = WS.util, F = WS.ui.f;
  const TITLE = 'DNS Manager';
  const icon = '<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6.5" fill="url(#wsg-blue)"/><path d="M1.5 8h13M8 1.5c-2.6 2-2.6 11 0 13M8 1.5c2.6 2 2.6 11 0 13M2.7 4.6h10.6M2.7 11.4h10.6" fill="none" stroke="#cfe4ff" stroke-width=".8"/></svg>';
  const confirm = async message => (await WS.ui.msgbox({ title: TITLE, message, buttons: ['Yes', 'No'] })) === 'Yes';

  function launch() {
    const win = WS.wm.create({ app: 'dnsmgmt', title: TITLE, icon: icon, width: 940, height: 650 });
    const api = WS.protocol.dns;
    const body = h('div.dns-down.w32');
    win.body.appendChild(body);
    let selected = '';
    async function refresh() {
      const service = (await api.listServices()).find(item => item.serviceType === 'dns');
      if (!service) throw new Error('The DNS Server role has no registered service on this machine.');
      if (service.status !== 'running') throw new Error('The DNS Server service is stopped.');
      const zones = await api.listZones(service.id);
      const zone = zones.find(item => item.id === selected) || zones[0];
      selected = zone?.id || '';
      const records = zone ? await api.listRecords(service.id, zone.id) : [];
      const pick = h('select', { onChange: e => { selected = e.target.value; run(refresh); } },
        ...zones.map(item => h('option', { value: item.id, selected: item.id === selected }, item.name)));
      const zoneName = h('input', { placeholder: 'Zone name' });
      const owner = h('input', { placeholder: 'Record owner' });
      const address = h('input', { placeholder: 'IPv4 address' });
      U.clear(body);
      body.append(h('h2', WS.sys.name), F.button('Refresh', () => run(refresh)),
        h('div', pick, zoneName, F.button('New zone', () => run(async () => {
          const created = await api.createZone(service.id, zoneName.value.trim());
          selected = created?.id || '';
          await refresh();
        }))),
        ...(zone ? [h('div',
          F.button(zone.paused ? 'Resume zone' : 'Pause zone', () => run(async () => {
            await (zone.paused ? api.resumeZone(service.id, zone.id) : api.pauseZone(service.id, zone.id));
            await refresh();
          })),
          F.button('Delete zone', () => run(async () => {
            if (await confirm('Delete zone ' + zone.name + '?')) {
              await api.deleteZone(service.id, zone.id);
              await refresh();
            }
          })),
          owner, address, F.button('Add A record', () => run(async () => {
            await api.addRecord(service.id, zone.id, { ownerName: owner.value.trim() || '@', ttl: 3600,
              type: 'A', data: { address: address.value.trim() } });
            await refresh();
          }))),
          ...records.map(record => h('div', record.ownerName + '  ' + record.type + '  ' + JSON.stringify(record.data),
            F.button('Delete', () => run(async () => {
              if (await confirm('Delete ' + record.ownerName + '?')) {
                await api.removeRecord(service.id, zone.id, record.id);
                await refresh();
              }
            }))))]
          : []));
    }
    async function run(action) {
      try { await action(); }
      catch (error) {
        if (!body.childNodes.length) body.append(F.button('Refresh', () => run(refresh)));
        await WS.ui.msgbox({ title: TITLE, icon: 'error', message: error.message });
      }
    }
    run(refresh);
    return win;
  }

  WS.dnsmgmt = { launch };
  WS.apps.register({ id: 'dnsmgmt', name: TITLE, icon: icon, launch, keywords: ['dns', 'dnsmgmt.msc', 'dns manager', 'zones'] });
})();
