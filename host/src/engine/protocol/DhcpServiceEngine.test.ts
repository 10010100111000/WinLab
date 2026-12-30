import { describe, expect, it } from 'vitest';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { DhcpServiceEngine, type DhcpServerState } from './DhcpServiceEngine';

describe('DhcpServiceEngine (VirtualNetwork UDP/67-68)', () => {
  it('completes DORA lease exchange and writes lease to server os.dhcp state', async () => {
    registerBuiltinPlugins(hostPlugins);
    const world = new LabWorld({ id: 'dhcp-test', capabilities: ['dhcp'] });
    world.network.addSegment({ id: 'lan', name: 'LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' });

    const server = world.createMachine({
      id: 'dc01',
      displayName: 'DC01',
      kind: 'windows-server',
      osProfileId: 'ws2025',
      computerName: 'DC01'
    });
    server.net.addNic({
      id: 'eth0',
      name: 'Ethernet',
      macAddress: '00:15:5D:00:01:01',
      segmentId: 'lan',
      enabled: true,
      dhcp: false,
      ip: '192.168.10.10',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: ['corp.local']
    });
    const dhcpPlugin = hostPlugins.getRolePlugin('dhcp')!;
    await server.installRole(dhcpPlugin);
    const dhcpState: DhcpServerState = {
      authorized: true,
      configured: true,
      serverOptions: { 3: ['192.168.10.1'], 6: ['192.168.10.10'], 15: 'corp.local' },
      scopes: [
        {
          id: '192.168.10.0',
          name: 'Corporate LAN',
          start: '192.168.10.100',
          end: '192.168.10.120',
          prefix: 24,
          active: true,
          exclusions: [{ start: '192.168.10.100', end: '192.168.10.104' }],
          leases: []
        }
      ]
    };
    server.setExtensionState('os.dhcp', dhcpState);
    await server.boot();

    const dhcpEngine = new DhcpServiceEngine(world);
    dhcpEngine.attachServer(server);

    const client = world.createMachine({
      id: 'cli01',
      displayName: 'CLI01',
      kind: 'windows-workstation',
      osProfileId: 'win11',
      computerName: 'CLI01'
    });
    client.net.addNic({
      id: 'eth0',
      name: 'Ethernet',
      macAddress: '00:15:5D:00:01:55',
      segmentId: 'lan',
      enabled: true,
      dhcp: true,
      ip: null,
      prefixLength: 24,
      gateway: null,
      dnsServers: [],
      searchSuffixes: []
    });
    await client.boot();

    const result = await dhcpEngine.requestLease('cli01', 'eth0');
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.ip).toBe('192.168.10.105');
      expect(result.gateway).toBe('192.168.10.1');
      expect(result.dnsServers).toEqual(['192.168.10.10']);
      expect(result.domainName).toBe('corp.local');
    }

    const clientNic = client.net.listNics()[0];
    expect(clientNic.ip).toBe('192.168.10.105');
    expect(server.getExtensionState<DhcpServerState>('os.dhcp')?.scopes[0].leases).toHaveLength(1);

    const released = await dhcpEngine.releaseLease('cli01', 'eth0');
    expect(released).toBe(true);
    expect(client.net.listNics()[0].ip).toBeNull();
    expect(server.getExtensionState<DhcpServerState>('os.dhcp')?.scopes[0].leases).toHaveLength(0);
  });
});
