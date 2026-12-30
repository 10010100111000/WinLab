import { describe, expect, it, vi } from 'vitest';
import { MachineEventBus } from './MachineEventBus';
import { PortAlreadyInUseError, PortBindingTable } from './PortBindingTable';
import { ServiceManager } from './ServiceManager';
import { MachineNetworkStack } from './MachineNetworkStack';
import { MachineKernel, type RolePluginDefinition } from './MachineKernel';

describe('MachineEventBus', () => {
  it('supports typed on, once, onAny, and unsubscribe', () => {
    const bus = new MachineEventBus();
    const seen: string[] = [];
    const anySeen: string[] = [];

    const off = bus.on('power:changed', e => seen.push(`${e.from}->${e.to}`));
    bus.once('power:changed', e => seen.push(`once:${e.to}`));
    const offAny = bus.onAny(topic => anySeen.push(topic));

    bus.emit('power:changed', { machineId: 'dc01', from: 'stopped', to: 'booting' });
    bus.emit('power:changed', { machineId: 'dc01', from: 'booting', to: 'running' });

    off();
    offAny();
    bus.emit('power:changed', { machineId: 'dc01', from: 'running', to: 'stopped' });

    expect(seen).toEqual(['stopped->booting', 'once:booting', 'booting->running']);
    expect(anySeen).toEqual(['power:changed', 'power:changed']);
    expect(bus.listenerCount()).toBe(0);
  });
});

describe('PortBindingTable', () => {
  it('detects conflicts for exact and wildcard bindings and prefers exact IP match', async () => {
    const events = new MachineEventBus();
    const ports = new PortBindingTable('dc01', events);

    ports.bind(
      { protocol: 'udp', port: 53, address: '192.168.10.10', serviceName: 'DNS' },
      () => ({ answer: 'exact' })
    );

    // Conflict with wildcard on same port
    expect(() =>
      ports.bind({ protocol: 'udp', port: 53, address: '0.0.0.0', serviceName: 'Other' }, () => null)
    ).toThrow(PortAlreadyInUseError);

    // Different IP on same port is allowed
    ports.bind(
      { protocol: 'udp', port: 53, address: '10.0.0.10', serviceName: 'DNS-Alt' },
      () => ({ answer: 'alt' })
    );

    const res = await ports.dispatch({
      protocol: 'udp',
      srcMachineId: 'ws01',
      srcIp: '192.168.10.20',
      srcPort: 50000,
      dstMachineId: 'dc01',
      dstIp: '192.168.10.10',
      dstPort: 53,
      payload: 'A contoso.local'
    });
    expect(res).toEqual({ accepted: true, response: { answer: 'exact' } });

    const closed = await ports.dispatch({
      protocol: 'tcp',
      srcMachineId: 'ws01',
      srcIp: '192.168.10.20',
      srcPort: 50001,
      dstMachineId: 'dc01',
      dstIp: '192.168.10.10',
      dstPort: 445,
      payload: null
    });
    expect(closed.accepted).toBe(false);
    expect(closed.code).toBe('PORT_CLOSED');

    expect(ports.unbindByService('dns')).toBe(1);
    expect(ports.isListening('udp', 53, '192.168.10.10')).toBe(false);
  });
});

describe('ServiceManager', () => {
  it('starts dependencies topologically, stops dependents in reverse, and releases ports', async () => {
    const events = new MachineEventBus();
    const ports = new PortBindingTable('dc01', events);
    const services = new ServiceManager('dc01', ports, events);
    const order: string[] = [];

    services.register({
      name: 'RpcSs',
      displayName: 'RPC',
      defaultStartupType: 'auto',
      onStart: () => { order.push('start:RpcSs'); },
      onStop: () => { order.push('stop:RpcSs'); },
      ports: [{ protocol: 'tcp', port: 135, handler: () => 'epmap' }]
    });

    services.register({
      name: 'NTDS',
      displayName: 'Active Directory Domain Services',
      defaultStartupType: 'auto',
      dependsOn: ['RpcSs'],
      onStart: () => { order.push('start:NTDS'); },
      onStop: () => { order.push('stop:NTDS'); },
      ports: [{ protocol: 'tcp', port: 389, handler: () => 'ldap' }]
    });

    await services.start('NTDS');
    expect(order).toEqual(['start:RpcSs', 'start:NTDS']);
    expect(ports.isListening('tcp', 135)).toBe(true);
    expect(ports.isListening('tcp', 389)).toBe(true);

    // Stopping RpcSs automatically stops dependent NTDS first and unbinds both ports
    await services.stop('RpcSs');
    expect(order).toEqual(['start:RpcSs', 'start:NTDS', 'stop:NTDS', 'stop:RpcSs']);
    expect(ports.isListening('tcp', 135)).toBe(false);
    expect(ports.isListening('tcp', 389)).toBe(false);
  });

  it('rolls back partially bound ports on start failure and never swallows errors', async () => {
    const events = new MachineEventBus();
    const ports = new PortBindingTable('dc01', events);
    const services = new ServiceManager('dc01', ports, events);

    ports.bind({ protocol: 'tcp', port: 80, serviceName: 'ExistingWeb' }, () => 'ok');

    services.register({
      name: 'IIS',
      displayName: 'IIS',
      defaultStartupType: 'manual',
      ports: [
        { protocol: 'tcp', port: 443, handler: () => 'tls' },
        { protocol: 'tcp', port: 80, handler: () => 'conflict' }
      ]
    });

    await expect(services.start('IIS')).rejects.toThrow(PortAlreadyInUseError);
    expect(services.get('IIS')?.status).toBe('failed');
    // Port 443 bound before the conflict on 80 must be rolled back
    expect(ports.isListening('tcp', 443)).toBe(false);
    // Original owner of port 80 remains intact
    expect(ports.isListening('tcp', 80)).toBe(true);
  });

  it('detects circular dependencies and blocks starting disabled services', async () => {
    const events = new MachineEventBus();
    const ports = new PortBindingTable('dc01', events);
    const services = new ServiceManager('dc01', ports, events);

    services.register({ name: 'A', displayName: 'A', defaultStartupType: 'manual', dependsOn: ['B'] });
    services.register({ name: 'B', displayName: 'B', defaultStartupType: 'manual', dependsOn: ['A'] });
    services.register({ name: 'C', displayName: 'C', defaultStartupType: 'disabled' });

    await expect(services.start('A')).rejects.toThrow(/Circular service dependency/);
    await expect(services.start('C')).rejects.toThrow(/disabled/);
  });
});

describe('MachineNetworkStack', () => {
  it('resolves routes using Longest Prefix Match and supports firewall hooks', () => {
    const events = new MachineEventBus();
    const net = new MachineNetworkStack('srv01', events);

    net.addNic({
      id: 'eth0',
      name: 'Ethernet0',
      macAddress: '02-AD-00-00-00-01',
      segmentId: 'seg-lan',
      enabled: true,
      dhcp: false,
      ip: '192.168.10.10',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: ['contoso.local']
    });

    net.addRoute({
      id: 'route-corp',
      destination: '10.20.0.0',
      prefixLength: 16,
      gateway: '192.168.10.254',
      interfaceId: 'eth0',
      metric: 10
    });

    expect(net.resolveRoute('127.0.0.1')?.kind).toBe('loopback');
    expect(net.resolveRoute('192.168.10.10')?.kind).toBe('local');
    expect(net.resolveRoute('192.168.10.55')).toMatchObject({ kind: 'on-link', nextHopIp: '192.168.10.55' });
    expect(net.resolveRoute('10.20.5.8')).toMatchObject({ kind: 'gateway', nextHopIp: '192.168.10.254', routeId: 'route-corp' });
    expect(net.resolveRoute('8.8.8.8')).toMatchObject({ kind: 'gateway', nextHopIp: '192.168.10.1' });

    net.registerHook({
      id: 'block-smb',
      onInbound: pkt => (pkt.dstPort === 445 ? { allowed: false, reason: 'Firewall blocks 445' } : { allowed: true })
    });

    const decision = net.evaluateInbound({
      protocol: 'tcp',
      srcMachineId: 'ws01',
      srcIp: '192.168.10.20',
      srcPort: 51000,
      dstMachineId: 'srv01',
      dstIp: '192.168.10.10',
      dstPort: 445,
      payload: null
    });
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toContain('445');
  });
});

describe('MachineKernel', () => {
  it('mounts role plugins, boots auto services, wipes RAM volatile state on shutdown, and preserves persistent snapshot', async () => {
    const machine = new MachineKernel({
      id: 'dc01',
      kind: 'windows-server',
      osProfileId: 'windows-server-2025',
      computerName: 'DC01'
    });

    const onInstall = vi.fn();
    const dnsRole: RolePluginDefinition = {
      id: 'dns',
      displayName: 'DNS Server',
      onInstall,
      services: [
        {
          name: 'DNS',
          displayName: 'DNS Server',
          defaultStartupType: 'auto',
          ports: [{ protocol: 'udp', port: 53, handler: () => 'dns-ok' }]
        }
      ]
    };

    await machine.installRole(dnsRole);
    expect(onInstall).toHaveBeenCalledOnce();
    expect(machine.hasRole('DNS')).toBe(true);
    // Machine is still stopped so port is not yet bound
    expect(machine.ports.isListening('udp', 53)).toBe(false);

    await machine.boot();
    expect(machine.powerState).toBe('running');
    expect(machine.services.get('DNS')?.status).toBe('running');
    expect(machine.ports.isListening('udp', 53)).toBe(true);

    // Put volatile RAM state + persistent extension state
    machine.setVolatile('lsass.sessions', [{ user: 'Administrator' }]);
    machine.net.setArpEntry({
      ip: '192.168.10.20',
      macAddress: '02-AD-00-00-00-02',
      interfaceId: 'eth0',
      updatedAt: Date.now()
    });
    machine.setExtensionState('dns.zones', ['contoso.local']);

    const snap = machine.exportPersistentSnapshot();
    expect(snap.installedRoles).toEqual(['dns']);
    expect(snap.services['dns']).toEqual({ startupType: 'auto' });
    expect(snap.extensions['dns.zones']).toEqual(['contoso.local']);
    // Volatile state must never appear in persistent snapshot
    expect('powerState' in snap).toBe(false);

    await machine.shutdown();
    expect(machine.powerState).toBe('stopped');
    expect(machine.ports.isListening('udp', 53)).toBe(false);
    expect(machine.services.get('DNS')?.status).toBe('stopped');
    expect(machine.getVolatile('lsass.sessions')).toBeUndefined();
    expect(machine.net.listArpCache()).toEqual([]);
    // Persistent extension survives shutdown
    expect(machine.getExtensionState('dns.zones')).toEqual(['contoso.local']);
  });
});
