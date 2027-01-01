import { describe, expect, it } from 'vitest';
import { checkNetworkLab } from './NetworkLabCheck';
import { checkSmbLab } from './SmbLabCheck';

const audit = (entries: Array<[string, string, boolean]>) => ({
  audit: entries.map(([action, detail, ok]) => ({ action, detail, ok }))
});

function fakeWorld(machines: Record<string, {
  volatile?: Record<string, unknown>;
  extensions?: Record<string, unknown>;
  nics?: Array<Record<string, unknown>>;
  arp?: Array<{ ip: string }>;
}>) {
  return {
    getMachine: (id: string) => {
      const m = machines[id];
      if (!m) return undefined;
      return {
        getVolatile: (key: string) => m.volatile?.[key],
        getExtensionState: (key: string) => m.extensions?.[key],
        net: {
          listNics: () => m.nics ?? [],
          listArpCache: () => m.arp ?? []
        }
      };
    }
  } as never;
}

const ctx = (world: never) => ({ world } as never);
const wsNics = [
  { name: 'Ethernet', ip: '192.168.50.20', prefixLength: 24, gateway: '192.168.50.1' },
  { name: 'LabDHCP', ip: '192.168.70.100', prefixLength: 24, gateway: null, dhcp: true }
];

describe('Lab 25 network checker', () => {
  it('fails without evidence and passes interfaces with audit + state', async () => {
    const empty = fakeWorld({ 'ws-01': { nics: wsNics } });
    const before = await checkNetworkLab({ mode: 'interfaces' }, ctx(empty));
    expect(before.passed).toBe(false);

    const world = fakeWorld({
      'ws-01': {
        nics: wsNics,
        volatile: { 'lab.query': audit([
          ['get-netadapter', '', true], ['ipconfig', '/all', true]
        ]) }
      }
    });
    const after = await checkNetworkLab({ mode: 'interfaces' }, ctx(world));
    expect(after.passed).toBe(true);
  });

  it('gateway task requires fail-then-pass sequence and restored gateway', async () => {
    const world = fakeWorld({
      'ws-01': {
        nics: wsNics,
        volatile: { 'lab.query': audit([
          ['route', 'print -4', true],
          ['find-netroute', '192.168.60.10', true],
          ['test-netconnection', '192.168.60.10:8080 tcp=false', true],
          ['test-netconnection', '192.168.50.10:8080 tcp=true', true],
          ['test-netconnection', '192.168.60.10:8080 tcp=true', true]
        ]) }
      }
    });
    expect((await checkNetworkLab({ mode: 'gateway' }, ctx(world))).passed).toBe(true);
  });

  it('arp task requires gateway MAC and no remote MAC', async () => {
    const world = fakeWorld({
      'ws-01': {
        nics: wsNics,
        arp: [{ ip: '192.168.50.10' }, { ip: '192.168.50.1' }],
        volatile: { 'lab.query': audit([
          ['ping', '192.168.50.10 192.168.50.10 recv=2', true],
          ['arp', '-a', true], ['get-netneighbor', '', true]
        ]) }
      }
    });
    expect((await checkNetworkLab({ mode: 'arp' }, ctx(world))).passed).toBe(true);
  });
});

describe('Lab 26 SMB checker', () => {
  const shares = { shares: [
    { name: 'Public', path: 'C:\\WinLab\\Public', access: [] },
    { name: 'Reports', path: 'C:\\WinLab\\Reports', access: [] },
    { name: 'C$', path: 'C:\\', special: true, access: [] },
    { name: 'IPC$', path: '', special: true, access: [] }
  ] };

  it('access task binds to stage traces, not preset shares', async () => {
    const empty = fakeWorld({ 'server-01': { extensions: { 'os.smb': shares } } });
    expect((await checkSmbLab({ mode: 'access' }, ctx(empty))).passed).toBe(false);

    const world = fakeWorld({
      'ws-01': {
        volatile: {
          'lab.query': audit([['test-netconnection', 'SERVER01:445 tcp=true', true]]),
          'lab.smbClient': { stages: [
            { stage: 'tree-connect', ok: true, detail: 'Public', at: 1 },
            { stage: 'read', ok: true, detail: 'Public\\welcome.txt', at: 2 }
          ] }
        }
      },
      'server-01': { extensions: { 'os.smb': shares } }
    });
    expect((await checkSmbLab({ mode: 'access' }, ctx(world))).passed).toBe(true);
  });

  it('create-share requires Alice-only read ACL and a denied write', async () => {
    const world = fakeWorld({
      'ws-01': {
        volatile: { 'lab.smbClient': { stages: [
          { stage: 'read', ok: true, detail: 'Handouts\\lesson.txt', at: 1 },
          { stage: 'write', ok: false, detail: 'Handouts\\test.txt', at: 2 }
        ] } }
      },
      'server-01': {
        volatile: { 'lab.query': audit([['get-smbshareaccess', 'Handouts', true]]) },
        extensions: { 'os.smb': { shares: [...shares.shares, {
          name: 'Handouts', path: 'C:\\WinLab\\Handouts',
          access: [{ account: 'SERVER01\\Alice', right: 'Read', type: 'Allow' },
            { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }]
        }] } }
      }
    });
    expect((await checkSmbLab({ mode: 'create-share' }, ctx(world))).passed).toBe(true);
  });
});
