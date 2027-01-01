/* Machine network configuration and protocol client. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;

  const net = () => (machineView());
  const hooks = [];
  function changed(a) { WS.store.changed('network'); for (const fn of hooks) { try { fn(a); } catch (e) { console.error(e); } } }

  function adapter(nameOrIndex) {
    const list = net().adapters;
    if (nameOrIndex == null) return list[0];
    return list.find(a => a.interfaceId === nameOrIndex || a.ifIndex === +nameOrIndex || a.name.toLowerCase() === String(nameOrIndex).toLowerCase()) || null;
  }

  const BINDINGS = [
    ['ms_msclient', 'Client for Microsoft Networks', 'Allows your computer to access resources on a Microsoft network.', 'client'],
    ['ms_server', 'File and Printer Sharing for Microsoft Networks', 'Allows other computers to access resources on your computer using a Microsoft network.', 'service'],
    ['ms_pacer', 'QoS Packet Scheduler', 'Provides network traffic control, including rate-of-flow and prioritization services.', 'service'],
    ['ms_tcpip', 'Internet Protocol Version 4 (TCP/IPv4)', 'Transmission Control Protocol/Internet Protocol. The default wide area network protocol that provides communication across diverse interconnected networks.', 'protocol'],
    ['ms_implat', 'Microsoft Network Adapter Multiplexor Protocol', 'Protocol driver used to team network adapters.', 'protocol', false],
    ['ms_lldp', 'Microsoft LLDP Protocol Driver', 'Microsoft Link Layer Discovery Protocol driver.', 'protocol'],
    ['ms_tcpip6', 'Internet Protocol Version 6 (TCP/IPv6)', 'TCP/IP version 6. The latest version of the internet protocol that provides communication across diverse interconnected networks.', 'protocol'],
    ['ms_rspndr', 'Link-Layer Topology Discovery Responder', 'Allows this PC to be discovered and located on the network.', 'protocol'],
    ['ms_lltdio', 'Link-Layer Topology Discovery Mapper I/O Driver', 'Used to discover and locate other PCs, devices, and network infrastructure components on the network, and also to determine network bandwidth.', 'protocol'],
    // listed only once Hyper-V is installed; bound when the adapter carries an external virtual switch
    ['vms_pp', 'Hyper-V Extensible Virtual Switch', 'Hyper-V Extensible Virtual Switch', 'service', false]
  ];
  /** Is a component bound to the adapter? (TCP/IPv6 follows the older a.ipv6 flag.) */
  function bound(a, id) {
    if (id === 'ms_tcpip6') return a.ipv6 !== false;
    const def = BINDINGS.find(b => b[0] === id);
    return a.bindings && id in a.bindings ? !!a.bindings[id] : !!def && def[4] !== false;
  }
  function bindings(which) {
    const a = adapter(which);
    const hv = WS.features && WS.features.isInstalled('Hyper-V');
    return a ? BINDINGS.filter(b => b[0] !== 'vms_pp' || hv).map(([id, name, description, kind]) => ({ id, name, description, kind, enabled: bound(a, id) })) : [];
  }
  /** Enable-/Disable-NetAdapterBinding: unbinding TCP/IPv4 stops IPv4 traffic on the adapter (ping: "General failure"). */
  function setBinding(which, id, enabled) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    const def = BINDINGS.find(b => b[0].toLowerCase() === String(id).toLowerCase() || b[1].toLowerCase() === String(id).toLowerCase());
    if (!def) return { ok: false, code: 'NotFound', error: `No MSFT_NetAdapterBindingSettingData objects found with property 'ComponentID' equal to '${id}'.` };
    return { ok: false, error: 'MachineKernel does not support changing protocol bindings.' };
  }
  /** Set-DnsClient / Advanced TCP/IP Settings > DNS: { suffix (connection-specific; '' = from DHCP), register } */
  function setDnsClient(which, o = {}) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    if ('suffix' in o) {
      const s = String(o.suffix || '').trim().replace(/\.$/, '');
      if (s && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(s)) return { ok: false, error: `The DNS suffix ${s} is not valid. It can contain only letters, digits, hyphens and periods.` };
      return configure(a, { searchSuffixes: s ? [s] : [] });
    }
    return { ok: false, error: 'MachineKernel does not support changing DNS registration settings.' };
  }
  /** IPv4 Properties > Alternate Configuration: null = Automatic private IP address, or { ip, prefix | mask, gateway, dns[] }. */
  function setAlternate(which, cfg) {
    throw new Error('This adapter operation is unavailable in MachineKernel.');
  }

  /** The address actually in use (a duplicate static address is not used, like real Windows). */
  function status(a) {
    a = a || adapter();
    if (!a.enabled) return 'Disabled';
    if (!a.connected) return 'Disconnected';
    if (!a.dhcp && net().peers.some(p => p.ip === a.ip)) return 'Duplicate';
    return 'Up';
  }
  const usable = a => status(a) === 'Up' && bound(a, 'ms_tcpip');
  const isApipa = ip => /^169\.254\./.test(ip || '');

  /* ---------------- configuration (used by ncpa.cpl, New-NetIPAddress, netsh, sconfig) ---------------- */
  function configure(a, patch) {
    try { WS.kvm.machine().net.configureNic(a.interfaceId, patch); }
    catch (error) { return { ok: false, code: error.code, error: error.message }; }
    changed(adapter(a.interfaceId));
    return { ok: true };
  }

  function machineView() {
    const nics = WS.kvm.machine()?.net.listNics() || [];
    return { peers: [], lan: {}, adapters: nics.map((nic, i) => ({
      interfaceId: nic.id, id: nic.id, name: nic.name, ifIndex: i + 1,
      mac: nic.macAddress, description: 'WinLab Virtual Ethernet Adapter', enabled: nic.enabled,
      connected: Boolean(nic.segmentId), dhcp: nic.dhcp, ip: nic.ip, prefix: nic.prefixLength,
      gateway: nic.gateway, dnsServers: [...nic.dnsServers], dnsDhcp: nic.dhcp && !nic.dnsServers.length,
      dnsSuffix: nic.searchSuffixes[0] || '', ipv6: false, registerDns: true,
      interfaceMetric: nic.interfaceMetric ?? 15,
      dhcpServer: nic.dhcpServer || null,
      leaseObtained: nic.leaseObtained || null,
      leaseExpires: nic.leaseExpires || null,
      segmentId: nic.segmentId
    })) };
  }

  /** setStatic(adapter, { ip, prefix | mask, gateway }) -> { ok, error?, warnings[] } */
  function setStatic(which, cfg) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    const chk = checkStatic(cfg);
    if (!chk.ok) return chk;
    const { ip, prefix, gateway: gw, warnings } = chk;
    return { ...configure(a, { dhcp: false, ip, prefixLength: prefix, gateway: gw || null }), warnings };
  }
  /** Validate a static configuration without applying it (IPv4 Properties checks before OK closes it). */
  function checkStatic(cfg) {
    const ip = String(cfg.ip || '').trim();
    if (!U.isValidIp(ip)) return { ok: false, error: `The IP address ${ip || '(blank)'} is not valid.` };
    let prefix = cfg.prefix != null ? +cfg.prefix : U.maskToPrefix(cfg.mask);
    if (!(prefix >= 1 && prefix <= 32)) return { ok: false, error: 'The subnet mask is not valid. Enter a valid subnet mask.' };
    const first = +ip.split('.')[0];
    if (first === 0 || first === 127 || first >= 224) return { ok: false, error: `The IP address ${ip} is not valid. ${first === 127 ? 'Addresses beginning with 127 are reserved for loopback addresses.' : 'Specify a value between 1 and 223 for the first field.'}` };
    if (prefix < 31 && (ip === U.networkOf(ip, prefix) || ip === U.broadcastOf(ip, prefix))) {
      return { ok: false, error: 'The combination of IP address and subnet mask is invalid. All of the bits in the host address portion of the IP address are set to ' + (ip === U.networkOf(ip, prefix) ? '0' : '1') + '. Please enter a valid combination of IP address and subnet mask.' };
    }
    const gw = cfg.gateway ? String(cfg.gateway).trim() : '';
    if (gw && !U.isValidIp(gw)) return { ok: false, error: `The default gateway ${gw} is not valid.` };
    const warnings = [];
    if (gw && !U.inSubnet(gw, ip, prefix)) warnings.push('The default gateway is not on the same network segment (subnet) that is defined by the IP address and subnet mask. Do you want to save this configuration?');
    return { ok: true, ip, prefix, gateway: gw, warnings };
  }
  function setDhcp(which) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    const applied = configure(a, { dhcp: true, ip: null, gateway: null, dhcpServer: null, leaseObtained: null, leaseExpires: null });
    if (applied.ok) {
      // Selecting "Obtain an IP address automatically" starts DORA;
      // the lease (or APIPA fallback) lands when the request returns.
      renew(a.interfaceId).catch(() => {});
    }
    return applied;
  }
  /** servers: array of IPs, or null to get DNS servers from DHCP again (Set-DnsClientServerAddress -ResetServerAddresses). */
  function setDnsServers(which, servers) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    return configure(a, { dnsServers: servers == null ? [] : [].concat(servers) });
  }
  function setEnabled(which, enabled) {
    const a = adapter(which); if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    return configure(a, { enabled: !!enabled });
  }
  function renameAdapter(which, newName) {
    const a = adapter(which); if (!a) return { ok: false, error: `No MSFT_NetAdapter objects found with property 'Name' equal to '${which}'.` };
    newName = String(newName || '').trim();
    if (!newName) return { ok: false, error: 'The connection name cannot be blank.' };
    if (net().adapters.some(x => x.name !== a.name && x.name.toLowerCase() === newName.toLowerCase())) return { ok: false, error: 'Cannot rename this connection. A connection with the name you specified already exists. Specify a different name.' };
    return configure(a, { name: newName });
  }
  async function renew(which) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No adapter found matching '${which}'.` };
    const response = await WS.runtime.requestEngine({
      engine: 'protocol',
      operation: 'dhcp.lease.request',
      target: { machineId: WS.kvm.machine().id },
      arguments: { interfaceId: a.interfaceId }
    });
    if (!response?.ok) return { ok: false, code: response?.error?.code, error: response?.error?.message || 'DHCP renewal failed.' };
    changed(adapter(a.interfaceId));
    return { ok: true, ...response.result };
  }
  async function release(which) {
    const a = adapter(which);
    if (!a) return { ok: false, error: `No adapter found matching '${which}'.` };
    const response = await WS.runtime.requestEngine({
      engine: 'protocol',
      operation: 'dhcp.lease.release',
      target: { machineId: WS.kvm.machine().id },
      arguments: { interfaceId: a.interfaceId }
    });
    if (!response?.ok) return { ok: false, code: response?.error?.code, error: response?.error?.message || 'DHCP release failed.' };
    changed(adapter(a.interfaceId));
    return { ok: true, ...response.result };
  }

  /* ---------------- name resolution ---------------- */
  function hostsEntries() {
    let text = '';
    try { text = WS.fs ? WS.fs.readFile('C:\\Windows\\System32\\drivers\\etc\\hosts') : ''; } catch (e) { text = ''; }
    const out = [];
    for (const line of text.split(/\r?\n/)) {
      const t = line.replace(/#.*/, '').trim();
      if (!t) continue;
      const [ip, ...names] = t.split(/\s+/);
      if (U.isValidIp(ip)) names.forEach(n => out.push({ ip, name: n.toLowerCase() }));
    }
    return out;
  }

  const ownIps = () => net().adapters.filter(usable).map(a => a.ip).filter(Boolean);
  const isLocalAddr = ip => ip === '127.0.0.1' || ip === '::1' || ownIps().includes(ip);

  function dnsServers() {
    const a = net().adapters.find(usable);
    return a ? a.dnsServers.slice() : [];
  }
  function localAddress(name) {
    const raw = String(name || '').trim().replace(/\.$/, '');
    const lower = raw.toLowerCase();
    if (U.isValidIp(raw) || lower === '::1') return { ip: raw, addresses: [raw], name: raw };
    if (lower === 'localhost') return { ip: '127.0.0.1', addresses: ['127.0.0.1'], name: raw };
    if ([WS.sys.name.toLowerCase(), WS.sys.fqdn().toLowerCase()].includes(lower)) {
      const ip = ownIps()[0] || '127.0.0.1';
      return { ip, addresses: [ip], name: raw };
    }
    const matches = hostsEntries().filter(entry => entry.name === lower);
    return matches.length ? { ip: matches[0].ip, addresses: matches.map(entry => entry.ip), name: raw } : null;
  }

  function cacheDns(name, addresses, ttlSeconds) {
    const netStack = WS.kvm.machine()?.net;
    if (!netStack?.setDnsCacheEntry || !addresses.length) return;
    netStack.setDnsCacheEntry({
      name: String(name).replace(/\.$/, ''), type: 'A',
      value: addresses.join(','),
      expiresAt: Date.now() + (ttlSeconds || 3600) * 1000
    });
  }
  async function resolve(name, o = {}) {
    if (!o.dnsOnly) {
      const local = localAddress(name);
      if (local) {
        if (!U.isValidIp(name) && String(name).toLowerCase() !== 'localhost') cacheDns(name, local.addresses, 3600);
        return { ok: true, ...local, source: 'hosts' };
      }
      const cached = WS.kvm.machine()?.net?.getDnsCacheEntry?.(String(name).replace(/\.$/, ''), 'A');
      if (cached) {
        const addresses = cached.value.split(',').filter(Boolean);
        return { ok: addresses.length > 0, name, ip: addresses[0], addresses, source: 'cache' };
      }
    }
    // Single-label names search the connection-specific DNS suffix.
    let queryName = String(name);
    if (!queryName.includes('.') && !U.isValidIp(queryName)) {
      const suffix = net().adapters.map(a => a.dnsSuffix).find(Boolean);
      if (suffix) queryName = `${queryName}.${suffix}`;
    }
    let result;
    try { result = await WS.protocol.dns.resolve(queryName, 'A', o.server); }
    catch (e) { return { ok: false, name, addresses: [], source: 'dns', error: e.message, code: e.code }; }
    const answers = (result.answers || []).filter(record => record.type === 'A');
    const addresses = answers.map(record => record.data.address);
    if (result.responseCode === 0 && addresses.length) cacheDns(name, addresses, answers[0].ttl);
    return { ok: result.responseCode === 0 && addresses.length > 0, name, ip: addresses[0], addresses, source: 'dns', responseCode: result.responseCode };
  }

  function isLocalHost(name) {
    return isLocalAddr(localAddress(name)?.ip);
  }

  function ipconfig() {
    const s = WS.sys.view();
    return {
      hostName: s.computerName, primarySuffix: s.domain || '', nodeType: 'Hybrid', ipRouting: false, winsProxy: false,
      searchList: [...new Set([s.domain, ...WS.kvm.machine().net.listNics().flatMap(nic => nic.searchSuffixes)].filter(Boolean))],
      // an adapter with no IP protocol bound (the physical NIC under an external virtual switch) is not listed
      adapters: net().adapters.filter(a => bound(a, 'ms_tcpip') || a.ipv6 !== false).map(a => ({ ...a, status: status(a), mask: U.prefixToMask(a.prefix) }))
    };
  }

  WS.sys.on('boot', () => {
    return;
  });

  /* ---------------- adapters added and removed by other models (Hyper-V's vEthernet adapters) ---------------- */
  /** addAdapter({ name, description, mac, index (position; 0 = the primary), segment, ...config }) -> adapter */
  function addAdapter(o) {
    throw new Error('This adapter operation is unavailable in MachineKernel.');
  }
  function removeAdapter(name) {
    throw new Error('This adapter operation is unavailable in MachineKernel.');
  }
  /** The IP settings a vEthernet adapter takes over from the physical one (and gives back). */
  const IP_FIELDS = ['dhcp', 'ip', 'prefix', 'gateway', 'dhcpServer', 'leaseObtained', 'leaseExpires', 'dnsDhcp', 'dnsServers', 'dnsSuffix', 'suffixConfigured', 'registerDns', 'altConfig'];
  function moveIpConfig(from, to) {
    throw new Error('This adapter operation is unavailable in MachineKernel.');
  }

  /* Shared Network Engine facade bound to the active MachineKernel. */
  function sharedRequest(operation, args = {}) {
    if (!WS.runtime.requestEngine) {
      return Promise.reject(new Error('The shared Network Engine is unavailable.'));
    }
    const identity = WS.runtime.initPayload;
    if (!identity || !identity.machineId) {
      return Promise.reject(new Error('The runtime has no bound Machine identity.'));
    }
    return WS.runtime.requestEngine({
      engine: 'network',
      operation,
      target: { machineId: identity.machineId },
      arguments: args
    }).then(response => {
      if (!response.ok) {
        throw Object.assign(new Error(response.error.message), { code: response.error.code });
      }
      return response.result;
    });
  }

  async function configureSharedNic(interfaceId, patch) {
    const machine = WS.kvm.machine();
    const { interfaces } = await shared.listInterfaces();
    const position = (interfaces.find(entry => entry.definition.id === interfaceId)?.configuration?.interfaceIndex ?? 0) - 1;
    const nic = machine.net.listNics().find(entry => entry.id === interfaceId) ?? machine.net.listNics()[position];
    if (!nic) throw new Error('The selected network adapter is unavailable.');
    const applied = configure(adapter(nic.id), patch);
    if (!applied.ok) throw Object.assign(new Error(applied.error), { code: applied.code });
  }

  /** Route table from the kernel stack: connected routes, NIC default
   *  gateways and explicit static routes, with effective metrics.
   *  This is the same table resolveRoute() forwards with. */
  function routes() {
    const machine = WS.kvm.machine();
    if (!machine) return [];
    const out = [];
    for (const a of net().adapters) {
      if (!a.enabled || !a.ip) continue;
      out.push({
        destination: U.networkOf(a.ip, a.prefix), prefixLength: a.prefix,
        nextHop: '0.0.0.0', interfaceId: a.interfaceId, ifIndex: a.ifIndex,
        interfaceAlias: a.name, routeMetric: 256, interfaceMetric: a.interfaceMetric,
        metric: 256 + a.interfaceMetric, origin: 'connected'
      });
      out.push({
        destination: a.ip, prefixLength: 32, nextHop: '0.0.0.0',
        interfaceId: a.interfaceId, ifIndex: a.ifIndex, interfaceAlias: a.name,
        routeMetric: 256, interfaceMetric: a.interfaceMetric,
        metric: 256 + a.interfaceMetric, origin: 'connected'
      });
      if (a.gateway) out.push({
        destination: '0.0.0.0', prefixLength: 0, nextHop: a.gateway,
        interfaceId: a.interfaceId, ifIndex: a.ifIndex, interfaceAlias: a.name,
        routeMetric: 10, interfaceMetric: a.interfaceMetric,
        metric: 10 + a.interfaceMetric, origin: 'gateway'
      });
    }
    for (const route of machine.net.listRoutes()) {
      const a = adapter(route.interfaceId);
      if (!a) continue;
      out.push({
        id: route.id, destination: route.destination, prefixLength: route.prefixLength,
        nextHop: route.gateway || '0.0.0.0', interfaceId: route.interfaceId,
        ifIndex: a.ifIndex, interfaceAlias: a.name, routeMetric: route.metric,
        interfaceMetric: a.interfaceMetric, metric: route.metric + a.interfaceMetric,
        origin: 'static'
      });
    }
    return out.sort((x, y) => y.prefixLength - x.prefixLength || x.metric - y.metric);
  }
  function resolveRoute(ip) {
    const machine = WS.kvm.machine();
    const route = machine?.net.resolveRoute(ip);
    if (!route) return null;
    const a = route.interfaceId ? adapter(route.interfaceId) : null;
    return { ...route, ifIndex: a ? a.ifIndex : 1, interfaceAlias: a ? a.name : 'Loopback Pseudo-Interface 1' };
  }
  function arpEntries() {
    const machine = WS.kvm.machine();
    if (!machine) return [];
    return machine.net.listArpCache().map(entry => {
      const a = adapter(entry.interfaceId);
      return {
        ip: entry.ip, mac: entry.macAddress, interfaceId: entry.interfaceId,
        ifIndex: a ? a.ifIndex : 0, interfaceAlias: a ? a.name : '',
        state: Date.now() - entry.updatedAt < 20000 ? 'Reachable' : 'Stale',
        type: 'dynamic'
      };
    });
  }
  function dnsCacheEntries() {
    const machine = WS.kvm.machine();
    return (machine?.net.listDnsCache?.() || []).map(entry => ({
      name: entry.name, type: entry.type, data: entry.value.split(',')[0],
      addresses: entry.value.split(','),
      ttl: Math.max(0, Math.round((entry.expiresAt - Date.now()) / 1000))
    }));
  }
  /** Listening endpoints from kernel port bindings (real bind address). */
  function listenEndpoints() {
    const machine = WS.kvm.machine();
    if (!machine) return [];
    return machine.ports.list().map(binding => ({
      protocol: binding.protocol.toUpperCase(),
      localAddress: binding.address, localPort: binding.port,
      serviceName: binding.serviceName
    }));
  }

  const shared = {
    available: () => !!((WS.runtime.status === 'ready')),
    listInterfaces: () => sharedRequest('interface.list'),
    async addressSummary() {
      const { interfaces } = await shared.listInterfaces();
      if (interfaces.some(item => !item.configuration)) throw new Error('Adapter configuration unavailable');
      return interfaces.flatMap(({ configuration }) => configuration.adminState === 'up'
        ? configuration.addresses.map(item => item.address) : []).join(', ');
    },
    setAdminState: (interfaceId, adminState) => configureSharedNic(interfaceId, { enabled: adminState === 'up' }),
    setDns: (interfaceId, settings) => configureSharedNic(interfaceId, settings),
    addAddress: (interfaceId, address, prefixLength) => sharedRequest('address.add', { interfaceId, address, prefixLength }),
    removeAddress: (interfaceId, address) => sharedRequest('address.remove', { interfaceId, address }),
    listRoutes: async () => ({ routes: routes().map(r => ({
      id: r.id || `kernel-${r.interfaceId}-${r.destination}/${r.prefixLength}`,
      destination: `${r.destination}/${r.prefixLength}`,
      nextHop: r.nextHop === '0.0.0.0' ? undefined : r.nextHop,
      interface: { kind: 'machine-nic', interfaceId: r.interfaceId },
      metric: r.metric, routeMetric: r.routeMetric, origin: r.origin === 'static' ? 'static' : 'connected'
    })) }),
    addRoute: async route => {
      const machine = WS.kvm.machine();
      const [destination, prefix] = String(route.destination).split('/');
      const entry = machine.net.addRoute({
        id: route.id || WS.util.uid('route'), destination,
        prefixLength: Number(prefix ?? 32),
        gateway: route.nextHop || null,
        interfaceId: route.interface.interfaceId,
        metric: route.metric ?? 256
      });
      changed(adapter(entry.interfaceId));
      return { route: entry };
    },
    removeRoute: async routeId => {
      const machine = WS.kvm.machine();
      if (!machine.net.removeRoute(routeId)) {
        throw Object.assign(new Error('The route specified was not found.'), { code: 'NotFound' });
      }
      changed(adapter());
      return { removed: true };
    },
    lookupRoute: destination => sharedRequest('route.lookup', { destination }),
    resolveArp: (interfaceId, address) => sharedRequest('arp.resolve', { interfaceId, address }),
    listArp: async interfaceId => ({ entries: arpEntries()
      .filter(e => !interfaceId || e.interfaceId === interfaceId)
      .map(e => ({ address: e.ip, macAddress: e.mac, interfaceId: e.interfaceId, type: e.type })) }),
    removeArp: async (interfaceId, address) => {
      const removed = WS.kvm.machine().net.removeArpEntry(address);
      return { removed };
    },
    clearArp: async interfaceId => ({ removed: WS.kvm.machine().net.clearArpCache(interfaceId) }),
    ping: (destination, count = 4) => sharedRequest('icmp.echo', { destination, count }),
    validateTopology: () => sharedRequest('topology.validate')
  };

  WS.net = {
    machineView, view: net,
    addAdapter, removeAdapter, moveIpConfig,
    adapter, adapters: () => net().adapters, status, setStatic, setDhcp, setDnsServers, setEnabled, rename: renameAdapter,
    bindings, setBinding, bound, setDnsClient, setAlternate, usable, checkStatic,
    renew, release, resolve, isLocalHost, dnsServers, ipconfig, ownIps,
    routes, resolveRoute, arpEntries, dnsCacheEntries, listenEndpoints, hostsEntries, localAddress,
    shared,
    primaryIp: () => ownIps()[0] || null,
    isStatic: () => !adapter().dhcp,
    onChange: fn => hooks.push(fn)
  };
})();
