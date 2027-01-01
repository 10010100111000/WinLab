import { describe, expect, it } from 'vitest';
import { LabWorld } from '../world/LabWorld';
import { WINDOWS_EVENT_VIEWER_LAB } from '../../labs/presets/windows-event-viewer';
import { checkEventViewerLab } from './EventViewerLabCheck';

let seq = 0;
const entry = (action: string, ok = true, extra: Record<string, unknown> = {}) => ({
  id: ++seq, action, detail: null, ok, principalName: 'labadmin', isElevated: true, ...extra
});
const ev = (log: string, record: number, id: number, source: string,
  level = 'Information', data: Record<string, string> | null = null) => ({
  log, record, id, source, level, time: '2027-01-02T00:00:00.000Z',
  message: 'm', task: 'None', user: 'N/A', computer: 'SERVER01', data
});

const base = () => {
  seq = 0;
  return {
    audit: [
      entry('eventvwr-open'),
      entry('get-winevent', true, { listLog: true, logs: ['Application', 'System', 'Security'], count: 3 }),
      entry('get-winevent', true, { logs: ['System'], provider: ['Service Control Manager'], count: 1, records: [40] }),
      entry('get-winevent', true, { logs: ['System'], maxEvents: 1, count: 1, records: [40] }),
      entry('eventcreate', true, { log: 'Application', source: 'WinLab-L31', eventId: 100, record: 101, message: 'WinLab Lab31 marker' }),
      entry('eventcreate', true, { log: 'Application', source: 'WinLab-L31', eventId: 100, record: 102, message: 'WinLab Lab31 second marker' }),
      entry('get-winevent', true, { logs: ['Application'], provider: ['WinLab-L31'], ids: [100], count: 2, records: [102, 101] }),
      entry('get-winevent', true, { logs: ['Application'], ids: [100], provider: null, count: 4, records: [102, 101, 31, 30] }),
      entry('get-winevent', true, { logs: ['Application'], provider: ['WinLab-L31'], ids: [100], count: 2, records: [101, 102],
        startTime: '2027-01-01T22:00:00.000Z', endTime: '2027-01-02T00:00:00.000Z' }),
      entry('get-winevent', true, { logs: ['Application'], provider: ['WinLab-L31'], ids: [100], oldest: true, maxEvents: 1, count: 1, records: [50] }),
      entry('get-winevent', false, { logs: ['Application'], provider: ['WinLab-L31'], ids: [100], count: 0, denied: [],
        startTime: '2026-12-31T00:00:00.000Z', endTime: '2026-12-31T01:00:00.000Z' }),
      entry('wevtutil-el'),
      entry('wevtutil-gl', true, { log: 'Application' }),
      entry('wevtutil-qe', true, { log: 'Application', format: 'text', xpath: "*[System[Provider[@Name='WinLab-L31'] and EventID=100]]", count: 2, records: [102, 101] }),
      entry('wevtutil-qe', true, { log: 'Application', format: 'xml', xpath: "*[System[Provider[@Name='WinLab-L31'] and EventID=100]]", count: 2, records: [102, 101] }),
      entry('get-winevent', true, { logs: ['Security'], provider: ['Microsoft-Windows-Security-Auditing'], ids: [4624], count: 1, records: [60] }),
      entry('get-winevent', true, { logs: ['Security'], xpath: "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='2']]", count: 1, records: [60] }),
      entry('get-winevent', true, { principalName: 'alice', isElevated: false, logs: ['Application'], count: 1, records: [102] }),
      entry('get-winevent', false, { principalName: 'alice', isElevated: false, logs: ['Security'], count: 0, denied: ['Security'] }),
      entry('wevtutil-qe', false, { principalName: 'alice', isElevated: false, log: 'Security', denied: true }),
      entry('custom-view-save', true, { name: 'WinLab Lab31' }),
      entry('wevtutil-epl', true, { log: 'Application', file: 'C:\\WinLab\\Evidence\\Lab31.evtx', count: 2, records: [101, 102] }),
      entry('get-winevent', true, { path: 'C:\\WinLab\\Evidence\\Lab31.evtx', logs: ['Application'], count: 2, records: [102, 101] }),
      entry('get-filehash', true, { path: 'C:\\WinLab\\Evidence\\Lab31.evtx', algorithm: 'SHA256' }),
      entry('eventcreate', true, { log: 'Application', source: 'WinLab-L31', eventId: 100, record: 103, message: 'WinLab Lab31 marker' })
    ],
    events: {
      Application: [
        ev('Application', 30, 100, 'WinLab-Inventory'),
        ev('Application', 31, 100, 'WinLab-Inventory'),
        ev('Application', 32, 101, 'WinLab-Inventory', 'Error'),
        ev('Application', 50, 100, 'WinLab-L31'),
        ev('Application', 101, 100, 'WinLab-L31'),
        ev('Application', 102, 100, 'WinLab-L31'),
        ev('Application', 103, 100, 'WinLab-L31')
      ],
      System: [ev('System', 40, 7036, 'Service Control Manager')],
      Security: [ev('Security', 60, 4624, 'Microsoft-Windows-Security-Auditing',
        'Audit Success', { TargetUserName: 'labadmin', LogonType: '2', TargetLogonId: '0x123' })]
    },
    policies: [{ guid: '0CCE9215-69AE-11D9-BED3-505054503030', name: 'Logon', mode: 3 }],
    customViews: [{ name: 'WinLab Lab31',
      filter: { logs: ['Application'], sources: ['WinLab-L31'], ids: '100' } }],
    seededRecords: [30, 31, 32, 40, 50]
  };
};

async function run(mode: string, snap: unknown) {
  const world = new LabWorld({ id: 'event-viewer-check' });
  const machine = world.createMachine({ id: 'server-01', kind: 'windows-server',
    osProfileId: 'windows-server-2025', computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.eventViewer', snap);
  machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
    winlab: { type: 'dir', name: 'WinLab', children: {
      evidence: { type: 'dir', name: 'Evidence', children: {
        'lab31-investigation.txt': { type: 'file', name: 'lab31-investigation.txt',
          content: 'Provider WinLab-L31 Id 100 RecordId 101 and 102 via Get-WinEvent window 2h. Cannot prove intent.' }
      } }
    } }
  } } } });
  return checkEventViewerLab({ machineId: 'server-01', mode },
    { world } as Parameters<typeof checkEventViewerLab>[1]);
}
const modes = WINDOWS_EVENT_VIEWER_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 31 event viewer checker', () => {
  it('has 10 tasks with doc and cheatsheet sections', () => {
    expect(modes).toHaveLength(10);
    for (const t of WINDOWS_EVENT_VIEWER_LAB.tasks) {
      expect(t.docHtml, t.title).toBeTruthy();
      expect(t.cheatsheetHtml, t.title).toBeTruthy();
    }
  });
  it('full operation evidence passes every mode', async () => {
    for (const mode of modes) {
      const r = await run(mode, base());
      expect(r.passed, mode + ': ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('no snapshot passes nothing', async () => {
    for (const mode of modes) expect((await run(mode, null)).passed).toBe(false);
  });
  it('seeded history alone does not pass marker or investigate', async () => {
    const snap = base();
    snap.audit = snap.audit.filter(a => a.action !== 'eventcreate');
    expect((await run('marker', snap)).passed).toBe(false);
    expect((await run('investigate', snap)).passed).toBe(false);
  });
  it('clearing a log fails the guard items', async () => {
    const snap = base();
    snap.audit.push(entry('log-clear', true, { log: 'Application' }));
    expect((await run('open-logs', snap)).passed).toBe(false);
    expect((await run('investigate', snap)).passed).toBe(false);
  });
});
