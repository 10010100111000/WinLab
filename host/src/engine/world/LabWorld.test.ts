import 'fake-indexeddb/auto';
import { describe, expect, it, vi } from 'vitest';
import {
  IndexedDbPersistenceDriver,
  InMemoryPersistenceDriver,
  PersistenceQueue,
  type PersistenceDriver
} from './PersistenceQueue';
import { LabWorld, type WorldPersistentSnapshot } from './LabWorld';

describe('PersistenceQueue', () => {
  it('coalesces rapid mutations, executes serially, and retains dirty state on failure', async () => {
    const driver = new InMemoryPersistenceDriver<{ count: number }>();
    const queue = new PersistenceQueue(driver, { debounceMs: 10 });

    let count = 0;
    for (let i = 1; i <= 5; i++) {
      count = i;
      queue.schedule('world-1', () => ({ count }));
    }

    await queue.flush();
    expect(queue.totalWrites).toBe(1);
    expect(await driver.load('world-1')).toEqual({ count: 5 });

    // Simulate transient write error
    let failOnce = true;
    const onError = vi.fn();
    const flakyDriver: PersistenceDriver<{ v: number }> = {
      async save(_key, _value) {
        if (failOnce) {
          failOnce = false;
          throw new Error('Disk full');
        }
      },
      async load() { return null; },
      async delete() {}
    };

    const flakyQueue = new PersistenceQueue(flakyDriver, { debounceMs: 0, onError });
    flakyQueue.schedule('k', () => ({ v: 1 }));
    await expect(flakyQueue.flush()).rejects.toThrow('Disk full');
    expect(onError).toHaveBeenCalledOnce();
    // Dirty key was preserved for retry
    expect(flakyQueue.hasPending('k')).toBe(true);
    await expect(flakyQueue.flush()).resolves.toBeUndefined();
    expect(flakyQueue.hasPending('k')).toBe(false);
  });

  it('persists and reloads snapshots through IndexedDbPersistenceDriver', async () => {
    const driver = new IndexedDbPersistenceDriver<{ hello: string }>('winlab-test-world-db');
    await driver.save('lab-1', { hello: 'world' });
    expect(await driver.load('lab-1')).toEqual({ hello: 'world' });
    await driver.delete('lab-1');
    expect(await driver.load('lab-1')).toBeNull();
  });

  it('recovers transparently when IndexedDB connection is closed between or during operations', async () => {
    const driver = new IndexedDbPersistenceDriver<{ step: number }>('winlab-test-idb-close-db');
    await driver.save('lab-close', { step: 1 });
    // Force-close the cached IDBDatabase handle directly to simulate browser closing the connection
    const internal = driver as unknown as { dbPromise: Promise<IDBDatabase> | null };
    const db = await internal.dbPromise;
    db?.close();

    // Subsequent concurrent writes and reads must reopen transparently without throwing InvalidStateError
    await Promise.all([
      driver.save('lab-close', { step: 2 }),
      driver.save('lab-close', { step: 3 })
    ]);
    expect(await driver.load('lab-close')).toEqual({ step: 3 });
    await driver.close();
  });
});

describe('LabWorld + VirtualNetwork end-to-end', () => {
  it('routes packets across same-segment and routed-gateway machines, enforces power/firewall/ports, and restores cleanly from DB', async () => {
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const world = new LabWorld({
      id: 'lab-first-domain',
      name: 'First Domain',
      capabilities: ['ad-ds', 'dns'],
      persistenceDriver: driver,
      persistenceOptions: { debounceMs: 0 }
    });

    world.network.addSegment({
      id: 'seg-lan',
      name: 'LAN',
      cidr: '192.168.10.0/24',
      gateway: '192.168.10.1'
    });
    world.network.addSegment({
      id: 'seg-dmz',
      name: 'DMZ',
      cidr: '10.20.0.0/24',
      gateway: '10.20.0.1'
    });

    const dc01 = world.createMachine({
      id: 'dc01',
      kind: 'windows-server',
      osProfileId: 'windows-server-2025',
      computerName: 'DC01'
    });
    dc01.net.addNic({
      id: 'eth0',
      name: 'Ethernet',
      macAddress: '02-AD-00-00-00-10',
      segmentId: 'seg-lan',
      enabled: true,
      dhcp: false,
      ip: '192.168.10.10',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['127.0.0.1'],
      searchSuffixes: []
    });

    await dc01.installRole({
      id: 'dns',
      displayName: 'DNS Server',
      services: [
        {
          name: 'DNS',
          displayName: 'DNS Server',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'udp',
              port: 53,
              handler: pkt => ({ qname: pkt.payload, ip: '192.168.10.10' })
            }
          ]
        }
      ]
    });

    const ws01 = world.createMachine({
      id: 'ws01',
      kind: 'windows-workstation',
      osProfileId: 'windows-11',
      computerName: 'WS01'
    });
    ws01.net.addNic({
      id: 'eth0',
      name: 'Ethernet',
      macAddress: '02-AD-00-00-00-20',
      segmentId: 'seg-lan',
      enabled: true,
      dhcp: false,
      ip: '192.168.10.20',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: []
    });

    const dmz01 = world.createMachine({
      id: 'dmz01',
      kind: 'linux-host',
      osProfileId: 'ubuntu-24',
      computerName: 'DMZ01'
    });
    dmz01.net.addNic({
      id: 'eth0',
      name: 'eth0',
      macAddress: '02-AD-00-00-00-30',
      segmentId: 'seg-dmz',
      enabled: true,
      dhcp: false,
      ip: '10.20.0.30',
      prefixLength: 24,
      gateway: '10.20.0.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: []
    });

    // KVM active machine switching
    const activeChanges: Array<string | null> = [];
    world.on('active-machine:changed', e => activeChanges.push(e.activeMachineId));
    expect(world.activeMachineId).toBe('dc01');
    world.setActiveMachine('ws01');
    expect(world.getActiveMachine()?.id).toBe('ws01');
    expect(activeChanges).toEqual(['ws01']);

    // Sending while powered off returns MACHINE_OFF
    const offRes = await world.network.send('ws01', '192.168.10.10', 'udp', 53, 'dc01.contoso.local');
    expect(offRes.accepted).toBe(false);
    expect(offRes.code).toBe('MACHINE_OFF');

    // Boot all machines
    await world.bootAll();

    // Same-segment DNS query succeeds and populates ARP cache
    const traces: string[] = [];
    const offTrace = world.network.onTrace(e => traces.push(`${e.packet.srcMachineId}->${e.packet.dstMachineId}:${e.packet.dstPort}`));

    const lanRes = await world.network.send('ws01', '192.168.10.10', 'udp', 53, 'dc01.contoso.local');
    expect(lanRes).toEqual({
      accepted: true,
      response: { qname: 'dc01.contoso.local', ip: '192.168.10.10' }
    });
    expect(ws01.net.getArpEntry('192.168.10.10')?.macAddress).toBe('02-AD-00-00-00-10');

    // Inter-segment gateway routed query from DMZ -> LAN succeeds
    const dmzRes = await world.network.send('dmz01', '192.168.10.10', 'udp', 53, 'contoso.local');
    expect(dmzRes.accepted).toBe(true);
    expect(traces).toEqual(['ws01->dc01:53', 'dmz01->dc01:53']);
    offTrace();

    // Stopping DNS service makes port 53 unreachable immediately
    await dc01.services.stop('DNS');
    const stoppedRes = await world.network.send('ws01', '192.168.10.10', 'udp', 53, 'contoso.local');
    expect(stoppedRes.accepted).toBe(false);
    expect(stoppedRes.code).toBe('PORT_CLOSED');

    // Flush persistence and simulate a full browser page refresh into a brand-new LabWorld
    await world.persistence.flush();
    const persisted = await driver.load('lab-first-domain');
    expect(persisted).not.toBeNull();

    const refreshedWorld = new LabWorld({
      id: 'lab-first-domain',
      persistenceDriver: driver
    });
    await refreshedWorld.restoreFromSnapshot(persisted!);

    const restoredDc01 = refreshedWorld.requireMachine('dc01');
    expect(restoredDc01.powerState).toBe('stopped');
    expect(restoredDc01.net.getNic('eth0')?.ip).toBe('192.168.10.10');
    expect(restoredDc01.hasRole('dns')).toBe(true);
    // Volatile ARP cache from before refresh is NOT present
    expect(refreshedWorld.requireMachine('ws01').net.listArpCache()).toEqual([]);
  });
});
