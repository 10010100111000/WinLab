/* secpol Advanced Audit Policy GUI authority + simulator .evtx format.
 * Model-level: loads js/model/events.js and js/model/gpo-catalog.js in a
 * stubbed WS, the same way tests/plugins-test.mjs loads guest scripts. */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const run = (rel, ctx) => vm.runInContext(fs.readFileSync(path.join(root, rel), 'utf8'), ctx, { filename: rel });

function createSandbox() {
  const state = {};
  const sandbox = { console, setTimeout, clearTimeout };
  sandbox.window = sandbox;
  sandbox.WS = {
    util: { guid: () => '11111111-2222-3333-4444-555555555555' },
    features: { isInstalled: () => false },
    session: { user: 'labadmin', principalName: 'labadmin', principalSid: 'S-1-5-21-1-1001' },
    sys: {
      name: 'SERVER01',
      instant: () => new Date('2027-01-02T00:00:00.000Z'),
      fqdn: () => 'SERVER01.contoso.local',
      isDC: () => false,
      netbiosDomain: () => 'CONTOSO',
      view: () => ({ installDate: '2026-01-01T00:00:00.000Z' }),
      on: () => {}
    },
    store: {
      init: (name, fn) => { if (!state[name]) { state[name] = {}; fn(state); } },
      machineDomain: name => state[name],
      changed: () => {}
    }
  };
  sandbox.__state = state;
  return vm.createContext(sandbox);
}

test('advanced audit subcategories: apply writes the auditpol authority and emits 4719', () => {
  const ctx = createSandbox();
  run('js/model/events.js', ctx);
  const E = ctx.WS.evt;
  const fsGuid = '0CCE921D-69AE-11D9-BED3-505054503030'; // File System

  assert.equal(E.auditSubcategoryMode(fsGuid), 0);
  assert.equal(E.auditSubcategoryConfigured(fsGuid), false);

  const r = E.applyAuditSubcategory(ctx.WS.session, fsGuid, 3);
  assert.equal(r.before, 0);
  assert.equal(r.after, 3);
  assert.equal(r.configured, true);
  // Same GUID-keyed machine state auditpol /get and the host read.
  assert.equal(ctx.__state.events.auditSubcategories[fsGuid], 3);
  assert.equal(E.auditSubcategoryMode('File System'), 3);
  assert.equal(E.auditSubcategoryConfigured(fsGuid), true);
  assert.ok(r.record4719 > 0);
  const ev4719 = E.list('Security', { id: 4719 })[0];
  assert.equal(ev4719.data.SubcategoryGuid, '{' + fsGuid + '}');
  assert.equal(ev4719.data.AuditPolicyChanges, 'Success added, Failure added');
  assert.equal(ev4719.data.SubjectUserName, 'labadmin');

  // No effective change -> no second 4719.
  const again = E.applyAuditSubcategory(ctx.WS.session, fsGuid, 3);
  assert.equal(again.record4719, null);
  assert.equal(E.list('Security', { id: 4719 }).length, 1);

  // Unconfigure (secpol Configure unchecked): explicit entry removed,
  // legacy category applies again.
  ctx.__state.events.auditPolicy = { AuditObjectAccess: 1 };
  const cleared = E.applyAuditSubcategory(ctx.WS.session, fsGuid, null);
  assert.equal(cleared.configured, false);
  assert.equal(E.auditSubcategoryConfigured(fsGuid), false);
  assert.equal(E.auditSubcategoryMode(fsGuid), 1);
  assert.equal(cleared.after, 1);

  assert.equal(E.applyAuditSubcategory(ctx.WS.session, 'No Such Subcategory', 3), null);
});

test('gpo catalog exposes the secpol advanced audit tree', () => {
  const ctx = createSandbox();
  run('js/model/gpo-catalog.js', ctx);
  const CAT = ctx.WS.gpoCatalog;
  const aapc = CAT.node('c.sec.aapc');
  assert.equal(aapc.label, 'Advanced Audit Policy Configuration');
  assert.equal(aapc.kind, 'folder');
  const sys = CAT.node('c.sec.aapc.sys');
  assert.equal(sys.label, 'System Audit Policies - Local Group Policy Object');
  const cats = sys.children.map(n => [n.label, n.kind, n.auditCategory]);
  assert.equal(JSON.stringify(cats), JSON.stringify([
    ['Account Logon', 'advanced-audit', 'Account Logon'],
    ['Detailed Tracking', 'advanced-audit', 'Detailed Tracking'],
    ['Logon/Logoff', 'advanced-audit', 'Logon/Logoff'],
    ['Object Access', 'advanced-audit', 'Object Access'],
    ['Policy Change', 'advanced-audit', 'Policy Change']
  ]));
});

test('simulator .evtx: labelled v2 format round-trips and validates', () => {
  const ctx = createSandbox();
  run('js/model/events.js', ctx);
  const E = ctx.WS.evt;
  E.write('Application', { id: 100, source: 'WinLab-L31', message: 'marker one' });
  E.write('Application', { id: 101, source: 'WinLab-L31', message: 'marker two' });
  const entries = E.list('Application', { source: 'WinLab-L31' }).slice().reverse();

  const text = E.serialize('Application', entries);
  assert.ok(text.startsWith('WinLab-EVTX-Simulator/2\r\n'));
  assert.ok(!text.startsWith('ElfFile')); // never mimics the native header
  const payload = JSON.parse(text.split('\r\n')[1]);
  assert.equal(payload.format, 'winlab-evtx-simulator');
  assert.equal(payload.nativeEvtx, false);
  assert.equal(payload.count, entries.length);

  const parsed = E.parseFile(text);
  assert.equal(parsed.log, 'Application');
  assert.equal(parsed.events.map(e => e.id).join(','), '100,101');
  assert.equal(parsed.events.map(e => e.record).join(','), entries.map(e => e.record).join(','));

  // Tampered payload, wrong count and truncated files are rejected.
  assert.equal(E.parseFile(text.replace('marker one', 'marker 0ne')), null);
  assert.equal(E.parseFile(text.replace('"count":2', '"count":3')), null);
  assert.equal(E.parseFile(text.slice(0, text.length - 20)), null);
  assert.equal(E.parseFile('ElfFile\0<binary native evtx>'), null);
  assert.equal(E.parseFile('not an event log'), null);
  assert.equal(E.parseFile(''), null);
});

test('legacy ElfFile+JSON exports still read back, labelled as simulator format', () => {
  const ctx = createSandbox();
  run('js/model/events.js', ctx);
  const E = ctx.WS.evt;
  const legacy = 'ElfFile\r\n' + JSON.stringify({
    log: 'Security', computer: 'SERVER01', saved: '2026-12-01T00:00:00.000Z',
    events: [{ record: 7, id: 4624, level: 'Audit Success', source: 'Microsoft-Windows-Security-Auditing',
      time: '2026-12-01T00:00:00.000Z', message: 'An account was successfully logged on.',
      task: 'Logon', user: 'N/A', computer: 'SERVER01', data: null, processId: null }]
  });
  const parsed = E.parseFile(legacy);
  assert.equal(parsed.nativeEvtx, false);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.events[0].id, 4624);
  // Malformed legacy events are rejected too.
  assert.equal(E.parseFile('ElfFile\r\n{"log":"Security","events":[{"id":"x"}]}'), null);
});

test('Chinese strings exist for the advanced audit GUI and evtx labelling', () => {
  const i18n = fs.readFileSync(path.join(root, 'js/core/i18n.js'), 'utf8');
  for (const key of [
    'System Audit Policies - Local Group Policy Object',
    'Audit File System', 'Audit Logon', 'Audit Process Creation',
    'Configure the following audit events:',
    'WinLab simulator format: this .evtx file is not a native Windows EVTX binary.'
  ]) assert.ok(i18n.includes(`'${key}'`), key);
});
