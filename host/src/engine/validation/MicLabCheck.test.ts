import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_MIC_LAB } from '../../labs/presets/windows-mic';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const LABADMIN = 'S-1-5-21-111-222-333-1002';
const ADMIN = 'S-1-5-32-544';
const entry = (action: string, name: string, detail: string, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: name,
  principalSid: name === 'alice' ? ALICE : name === 'bob' ? BOB : LABADMIN,
  denyOnlySids: [] as string[], integrityLevel: 'Medium', integrityRid: 8192,
  isElevated: false, ...extra
});
const ace = (sid: string, rights: string) =>
  ({ sid, type: 'allow', rights, oi: false, ci: false, io: false, np: false, inherited: false });
const sec = (aliceRights: string, integrity?: string, integrityPolicy?: number) => ({
  owner: LABADMIN, protected: true,
  aces: [ace(ADMIN, 'F'), ace('S-1-5-18', 'F'), ace(ALICE, aliceRights)],
  saclProtected: true, sacl: [],
  ...(integrity ? { integrity, integrityPolicy } : {})
});
const B = 'c:\\winlab-mic';
const tree: Record<string, unknown> = {
  [`${B}\\low.txt`]: sec('M', 'Low', 1),
  [`${B}\\medium.txt`]: sec('M', 'Medium', 1),
  [`${B}\\high.txt`]: sec('M', 'High', 1),
  [`${B}\\private.txt`]: sec('M', 'High', 3),
  [`${B}\\unlabeled.txt`]: sec('M'),
  [`${B}\\denied-low.txt`]: sec('R', 'Low', 1),
  [`${B}\\report-a.txt`]: sec('M', 'High', 1),
  [`${B}\\report-b.txt`]: sec('R', 'Low', 1),
  [`${B}\\report-c.txt`]: sec('M', 'Medium', 1)
};
const P = 'C:\\WinLab-MIC\\';
const probeEntry = (action: string, file: string, ok: boolean, probe = 'alice-Low') =>
  entry(action, probe === 'bob-High' ? 'bob' : 'alice', P + file, ok, {
    probe, integrityLevel: probe === 'bob-High' ? 'High' : 'Low',
    integrityRid: probe === 'bob-High' ? 12288 : 4096, isElevated: probe === 'bob-High'
  });
const base = {
  audit: [
    entry('whoami', 'labadmin', '/user', true, { denyOnlySids: [ADMIN] }),
    entry('whoami', 'labadmin', '/groups', true, { denyOnlySids: [ADMIN] }),
    entry('whoami', 'labadmin', '/all', true, { denyOnlySids: [ADMIN] }),
    entry('whoami', 'labadmin', '/user', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    entry('whoami', 'labadmin', '/groups', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    entry('get-process', 'labadmin', 'powershell.exe', true,
      { processes: [{ pid: 4120, image: 'powershell.exe', user: 'labadmin', sessionId: 1 }] }),
    entry('token-inspector', 'labadmin', 'open', true),
    entry('get-acl', 'labadmin', P + 'low.txt', true),
    entry('get-acl', 'labadmin', P + 'medium.txt', true),
    entry('get-acl', 'labadmin', P + 'private.txt', true),
    entry('get-acl', 'labadmin', P + 'unlabeled.txt', true),
    entry('get-acl', 'labadmin', P + 'report-a.txt', true),
    entry('get-acl', 'labadmin', P + 'report-b.txt', true),
    entry('get-acl', 'labadmin', P + 'report-c.txt', true),
    entry('whoami', 'labadmin', '/all', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    entry('get-acl', 'labadmin', P + 'high.txt', true),
    entry('read', 'alice', P + 'high.txt', true),
    entry('write', 'alice', P + 'high.txt', false),
    entry('write', 'labadmin', P + 'high.txt', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    probeEntry('probe-read', 'low.txt', true),
    probeEntry('probe-read', 'medium.txt', true),
    probeEntry('probe-read', 'high.txt', true),
    probeEntry('probe-read', 'private.txt', false),
    probeEntry('probe-read', 'unlabeled.txt', true),
    probeEntry('probe-write', 'low.txt', true),
    probeEntry('probe-write', 'medium.txt', false),
    probeEntry('probe-write', 'high.txt', false),
    probeEntry('probe-write', 'unlabeled.txt', false),
    entry('read', 'alice', P + 'private.txt', false),
    entry('read', 'labadmin', P + 'private.txt', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    entry('security-edit', 'alice', P + 'medium.txt', false, { right: 'WRITE_OWNER' }),
    entry('security-edit', 'labadmin', P + 'medium.txt', true,
      { integrityLevel: 'High', isElevated: true, integrity: 'Low', integrityPolicy: 1 }),
    probeEntry('probe-write', 'medium.txt', true),
    entry('security-edit', 'labadmin', P + 'medium.txt', true,
      { integrityLevel: 'High', isElevated: true, integrity: 'Medium', integrityPolicy: 1 }),
    probeEntry('probe-write', 'medium.txt', false),
    entry('write', 'alice', P + 'denied-low.txt', false),
    entry('write', 'alice', P + 'low.txt', true),
    probeEntry('probe-read', 'low.txt', false, 'bob-High'),
    probeEntry('probe-write', 'low.txt', false, 'bob-High'),
    entry('read', 'alice', P + 'report-a.txt', true),
    entry('write', 'alice', P + 'report-a.txt', false),
    entry('read', 'alice', P + 'report-b.txt', true),
    entry('write', 'alice', P + 'report-b.txt', false),
    entry('read', 'alice', P + 'report-c.txt', true),
    entry('write', 'alice', P + 'report-c.txt', true),
    entry('write', 'labadmin', P + 'report-a.txt', true,
      { integrityLevel: 'High', integrityRid: 12288, isElevated: true }),
    entry('read', 'alice', P + 'medium.txt', true)
  ] as unknown[],
  users: [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB }, { name: 'labadmin', sid: LABADMIN }],
  groups: [],
  tree,
  contents: {
    [`${B}\\medium.txt`]: 'Medium report\r\n',
    [`${B}\\report-c.txt`]: 'Report C\r\nalice test\r\n'
  },
  demos: {
    execute: { nwMedium: true, nxMedium: false, nxLow: false, nxHigh: true },
    tokens: [
      { name: 'alice', sid: ALICE, integrityLevel: 'Low', integrityRid: 4096 },
      { name: 'alice', sid: ALICE, integrityLevel: 'Medium', integrityRid: 8192 },
      { name: 'labadmin', sid: LABADMIN, integrityLevel: 'Medium', integrityRid: 8192 }
    ],
    uipi: { lowToHighMessageBlocked: true, highToLowMessageBlocked: false }
  }
};

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_MIC_LAB);
  const world = new LabWorld({ id: 'mic-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.mic', snapshot);
  const t = WINDOWS_MIC_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('MicLabCheck', () => {
  it('identity passes with Medium deny-only and High same SID', async () => {
    expect((await checkMode('identity', base)).passed).toBe(true);
  });
  it('no-write-up passes with the Low probe matrix', async () => {
    expect((await checkMode('no-write-up', base)).passed).toBe(true);
  });
  it('set-label passes with Low then Medium sequence', async () => {
    expect((await checkMode('set-label', base)).passed).toBe(true);
  });
  it('investigate passes for MIC/DACL/allow reports', async () => {
    expect((await checkMode('investigate', base)).passed).toBe(true);
  });
  it('passes every mode on the completed snapshot', async () => {
    for (const mode of ['identity', 'processes', 'label-location', 'no-write-up',
      'no-read-execute', 'set-label', 'mic-vs-dacl', 'uac-uipi', 'investigate', 'restore']) {
      const result = await checkMode(mode, structuredClone(base));
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });
  it('set-label fails without the alice WRITE_OWNER denial', async () => {
    const broken = structuredClone(base);
    broken.audit = broken.audit.filter((a: any) =>
      !(a.action === 'security-edit' && a.principalName === 'alice'));
    expect((await checkMode('set-label', broken)).passed).toBe(false);
  });
  it('identity fails on bare whoami without /user and /groups', async () => {
    const broken = structuredClone(base);
    broken.audit = broken.audit.map((a: any) =>
      a.action === 'whoami' ? { ...a, detail: '(none)' } : a);
    expect((await checkMode('identity', broken)).passed).toBe(false);
  });
  it('label-location fails when private loses NR', async () => {
    const broken = { ...base, tree: { ...tree, [`${B}\\private.txt`]: sec('M', 'High', 1) } };
    expect((await checkMode('label-location', broken)).passed).toBe(false);
  });
});
