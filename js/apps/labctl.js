/* WinLab teaching controller (Lab 25/26): injects and restores real
 * faults (DNS record, service state, firewall rule, bind address,
 * share ACL) and shows the SMB stage observer. This is a WinLab
 * teaching tool, not a Windows component; the observer shows the
 * simulated protocol stages, not a packet capture. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const TITLE = 'WinLab Teaching Controller';
  const state = () => {
    const m = WS.kvm.machine();
    let s = m.getVolatile('lab.controller');
    if (!s) { s = { fault: null, at: 0, history: [] }; m.setVolatile('lab.controller', s); }
    return s;
  };
  const note = fault => {
    const s = state();
    s.fault = fault; s.at = Date.now();
    s.history.push({ fault, at: s.at });
    WS.sys.recordQuery('lab-controller', fault || 'restore', WS.session, true);
  };

  async function dnsRecord(ip) {
    await WS.protocol.dns.syncService();
    const services = await WS.protocol.dns.listServices();
    const svc = (services || []).find(x => x.machineId === WS.kvm.machine().id) || (services || [])[0];
    if (!svc) return { ok: false, error: 'No DNS service on this machine. Open the controller on DNS01.' };
    const zones = await WS.protocol.dns.listZones(svc.id);
    const zone = (zones || []).find(z => z.name === 'lab.test');
    if (!zone) return { ok: false, error: 'Zone lab.test not found on this machine.' };
    const records = await WS.protocol.dns.listRecords(svc.id, zone.id);
    const rec = (records || []).find(r => (r.ownerName || r.name) === 'server01' && r.type === 'A');
    if (!rec) return { ok: false, error: 'Record server01 not found.' };
    await WS.protocol.dns.updateRecord(svc.id, zone.id, rec.id, { data: { address: ip } });
    return { ok: true };
  }

  const icmpRules = () => WS.fw.rules().filter(r =>
    /ICMPv4/i.test(r.protocol || '') && /Echo Request/i.test(r.displayName || '') && r.direction === 'Inbound');
  const smbRules = () => WS.fw.rules().filter(r =>
    /File and Printer Sharing \(SMB-In\)/i.test(r.displayName || ''));

  async function setBind(addr) {
    const ext = WS.store.machineDomain('winlabHttp');
    ext.bindAddress = addr; ext.port = ext.port || 8080;
    WS.store.changed('winlabHttp');
    if (WS.svc.get('WinLabHttp')) await WS.svc.restart('WinLabHttp');
    return { ok: true };
  }

  const FAULTS = {
    'dns-wrong': {
      label: 'DNS record wrong (server01 -> 192.168.50.99)',
      apply: () => dnsRecord('192.168.50.99'),
      restore: () => dnsRecord('192.168.50.10')
    },
    'service-stop': {
      label: 'Teaching HTTP service stopped',
      apply: async () => WS.svc.stop('WinLabHttp'),
      restore: async () => WS.svc.start('WinLabHttp')
    },
    'icmp-block': {
      label: 'ICMP Echo blocked only',
      apply: async () => { icmpRules().forEach(r => WS.fw.setEnabled(r.displayName, false)); return { ok: true }; },
      restore: async () => { icmpRules().forEach(r => WS.fw.setEnabled(r.displayName, true)); return { ok: true }; }
    },
    'loopback-bind': {
      label: 'HTTP bound to 127.0.0.1 only',
      apply: () => setBind('127.0.0.1'),
      restore: () => setBind('0.0.0.0')
    },
    'fw-disable': {
      label: 'WinLab HTTP 8080 firewall rule disabled',
      apply: async () => WS.fw.setEnabled('WinLab HTTP 8080', false),
      restore: async () => WS.fw.setEnabled('WinLab HTTP 8080', true)
    },
    'smb-fw-block': {
      label: 'SMB-In (445) firewall rule disabled',
      apply: async () => { smbRules().forEach(r => WS.fw.setEnabled(r.displayName, false)); return { ok: true }; },
      restore: async () => { smbRules().forEach(r => WS.fw.setEnabled(r.displayName, true)); return { ok: true }; }
    },
    'share-missing': {
      label: 'Public share removed',
      apply: async () => WS.smb.removeShare('Public'),
      restore: async () => WS.smb.get('Public') ? { ok: true } : WS.smb.newShare({
        name: 'Public', path: 'C:\\WinLab\\Public', description: 'WinLab Lab 26 public share',
        access: [{ account: 'SERVER01\\Alice', right: 'Read', type: 'Allow' },
          { account: 'SERVER01\\Bob', right: 'Read', type: 'Allow' },
          { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] })
    },
    'no-read': {
      label: 'Alice removed from Public share permissions',
      apply: async () => {
        const s = WS.smb.get('Public');
        if (!s) return { ok: false, error: 'Public share not found.' };
        return WS.smb.setAccess('Public', s.access.filter(a => !/alice/i.test(a.account)));
      },
      restore: async () => WS.smb.setAccess('Public', [
        { account: 'SERVER01\\Alice', right: 'Read', type: 'Allow' },
        { account: 'SERVER01\\Bob', right: 'Read', type: 'Allow' },
        { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }])
    }
  };

  async function inject(id) {
    const f = FAULTS[id];
    if (!f) return { ok: false, error: 'Unknown fault.' };
    const r = await f.apply();
    if (r && r.ok === false) return r;
    note(id);
    return { ok: true };
  }
  async function restore() {
    const s = state();
    if (s.fault && FAULTS[s.fault]) {
      const r = await FAULTS[s.fault].restore();
      if (r && r.ok === false) return r;
    }
    note(null);
    return { ok: true };
  }
  async function injectRandom(pool) {
    const id = pool[Math.floor(Math.random() * pool.length)];
    return inject(id);
  }

  function launch() {
    const win = WS.wm.create({ app: 'labctl', title: TITLE, icon: WS.icons.share, width: 640, height: 560 });
    const status = h('div.labctl-status');
    const stages = h('div.labctl-stages');
    const paint = () => {
      const s = state();
      status.textContent = s.fault ? `Active fault: ${FAULTS[s.fault].label}` : 'No fault injected.';
      const client = WS.kvm.machine().getVolatile('lab.smbClient');
      const server = WS.kvm.machine().getVolatile('lab.smbServer');
      const rows = [...(client?.stages || []), ...(server?.stages || [])]
        .sort((a, b) => a.at - b.at).slice(-40);
      stages.replaceChildren(
        h('div.labctl-head', 'SMB observer (simulated stages, not a packet capture)'),
        ...(rows.length ? rows.map(r => h('div.labctl-row',
          `${new Date(r.at).toLocaleTimeString()}  ${r.stage}  ${r.ok ? 'OK' : 'FAIL'}  ${r.detail || ''}`))
          : [h('div.labctl-row', 'No SMB stages yet on this machine.')]));
    };
    const btn = (label, fn) => h('button.btn', { onClick: async () => {
      const r = await fn();
      if (r && r.ok === false) WS.ui.msgbox({ title: TITLE, icon: 'error', message: r.error || 'Failed.' });
      paint();
    } }, label);
    const lab25 = WS.context.labId === 'windows-network';
    win.body.appendChild(h('div.labctl',
      h('p', 'WinLab teaching tool. Faults change real machine state; fix them with normal tools, then restore here only if the task says so.'),
      status,
      h('div.labctl-btns',
        ...(lab25 ? [
          btn('Bind HTTP to 127.0.0.1', () => inject('loopback-bind')),
          btn('Bind HTTP to 0.0.0.0', () => FAULTS['loopback-bind'].restore()),
          btn('Stop DHCP service', async () => WS.svc.stop('DHCPServer')),
          btn('Start DHCP service', async () => WS.svc.start('DHCPServer')),
          btn('Inject: DNS record wrong', () => inject('dns-wrong')),
          btn('Inject: service stopped', () => inject('service-stop')),
          btn('Inject: ICMP blocked', () => inject('icmp-block')),
          btn('Inject random fault (Task 10)', () =>
            injectRandom(['dns-wrong', 'loopback-bind', 'service-stop', 'fw-disable']))
        ] : [
          btn('Inject random fault (Task 10)', () =>
            injectRandom(['dns-wrong', 'smb-fw-block', 'share-missing', 'no-read']))
        ]),
        btn('Restore injected fault', () => restore()),
        btn('Refresh observer', async () => ({ ok: true }))),
      stages));
    paint();
    win.labctl = { inject, restore, injectRandom, state, paint };
    return win;
  }

  WS.labctl = { launch, inject, restore, injectRandom, state, FAULTS };
  WS.apps.register({ id: 'labctl', name: TITLE, icon: WS.icons.share, launch,
    keywords: ['labctl', 'teaching controller', 'smb observer'] });
})();
